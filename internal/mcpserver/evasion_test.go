package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/evasion"
)

type fakeLoaderBuilder struct {
	calls   []evasion.BuildOptions
	err     error
	onBuild func(evasion.BuildOptions) error
}

func (f *fakeLoaderBuilder) Build(_ context.Context, options evasion.BuildOptions) (evasion.BuildResult, error) {
	f.calls = append(f.calls, options)
	if f.onBuild != nil {
		if err := f.onBuild(options); err != nil {
			return evasion.BuildResult{}, err
		}
	}
	if f.err != nil {
		return evasion.BuildResult{}, f.err
	}
	if options.PayloadURL == "" {
		options.PayloadURL = evasion.DefaultPayloadURL(options.CallbackIP)
	}
	result := evasion.BuildResult{
		RemoteLoader: filepath.Join(options.OutputDir, "loader_remote.exe"),
		LocalLoader:  filepath.Join(options.OutputDir, "loader_local.exe"),
		RemoteSource: filepath.Join(options.OutputDir, "loader_remote.nim"),
		LocalSource:  filepath.Join(options.OutputDir, "loader_local.nim"),
		PayloadURL:   options.PayloadURL,
	}
	for path, data := range map[string][]byte{
		result.RemoteLoader: []byte("remote"), result.LocalLoader: []byte("local"),
		result.RemoteSource: []byte("remote source"), result.LocalSource: []byte("local source"),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			return evasion.BuildResult{}, err
		}
	}
	return result, nil
}

func evasionTestService(t *testing.T, backend Backend, builder evasion.LoaderBuilder) *Service {
	t.Helper()
	return &Service{
		backend: backend,
		workDir: t.TempDir(),
		evasion: &evasion.Engine{Loaders: builder, GOOS: "windows"},
	}
}

func TestEvasionEncryptShellcodeToolWritesRawCiphertextAndKeys(t *testing.T) {
	service := evasionTestService(t, nil, &fakeLoaderBuilder{})
	inputPath := filepath.Join(t.TempDir(), "shellcode.bin")
	if err := os.WriteFile(inputPath, []byte{1, 2, 3, 4, 5}, 0o600); err != nil {
		t.Fatal(err)
	}
	result, _, err := service.encryptShellcode(context.Background(), nil, encryptShellcodeInput{ShellcodePath: inputPath})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("encrypt failed: %s", resultText(t, result))
	}
	var output encryptShellcodeOutput
	if err := json.Unmarshal([]byte(resultText(t, result)), &output); err != nil {
		t.Fatal(err)
	}
	realWorkDir, err := filepath.EvalSymlinks(service.workDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{output.PayloadEnc, output.CryptoKeysNim, output.KeysReference} {
		if !strings.HasPrefix(path, filepath.Join(realWorkDir, "evasion")+string(filepath.Separator)) {
			t.Errorf("artifact escaped evasion work directory: %s", path)
		}
		info, err := os.Stat(path)
		if err != nil || info.Size() == 0 {
			t.Errorf("artifact %s missing/empty: %v", path, err)
		}
	}
	ciphertext, err := os.ReadFile(output.PayloadEnc)
	if err != nil {
		t.Fatal(err)
	}
	if len(ciphertext) != 16 {
		t.Fatalf("raw padded ciphertext length = %d, want 16", len(ciphertext))
	}
	module, err := os.ReadFile(output.CryptoKeysNim)
	if err != nil || !strings.Contains(string(module), "decryptPayload") {
		t.Fatalf("key module is not a real decryptor: %v", err)
	}
}

func TestEvasionBuildLoadersToolUsesDefaultURL(t *testing.T) {
	builder := &fakeLoaderBuilder{}
	service := evasionTestService(t, nil, builder)
	result, _, err := service.buildLoaders(context.Background(), nil, buildLoadersInput{CallbackIP: "192.0.2.20", EnablePatches: true})
	if err != nil || result.IsError {
		t.Fatalf("build result/error = %s/%v", resultText(t, result), err)
	}
	if len(builder.calls) != 1 {
		t.Fatalf("build calls = %d", len(builder.calls))
	}
	call := builder.calls[0]
	if call.PayloadURL != "" || !call.EnablePatches {
		t.Fatalf("builder options = %+v", call)
	}
	var output buildLoadersOutput
	if err := json.Unmarshal([]byte(resultText(t, result)), &output); err != nil {
		t.Fatal(err)
	}
	if output.PayloadURL != "https://192.0.2.20:443/payload.enc" {
		t.Fatalf("payload URL = %q", output.PayloadURL)
	}
}

func TestEvasionPipelineCompletesWithTypedStages(t *testing.T) {
	rpc := &executionRPC{}
	backend := &inventoryBackend{rpc: rpc}
	builder := &fakeLoaderBuilder{}
	service := evasionTestService(t, backend, builder)
	result, _, err := service.evasionPipeline(context.Background(), nil, evasionPipelineInput{
		C2URL: "https://192.0.2.30:443", CallbackIP: "192.0.2.30", HostLabel: "host-a",
	})
	if err != nil || result.IsError {
		t.Fatalf("pipeline result/error = %s/%v", resultText(t, result), err)
	}
	var output evasionPipelineOutput
	if err := json.Unmarshal([]byte(resultText(t, result)), &output); err != nil {
		t.Fatal(err)
	}
	if output.Status != "complete" || len(output.Steps) != 4 || len(builder.calls) != 1 {
		t.Fatalf("pipeline output = %+v, builds=%d", output, len(builder.calls))
	}
	for _, path := range []string{output.Shellcode, output.PayloadEnc, output.RemoteLoader, output.LocalLoader} {
		if info, err := os.Stat(path); err != nil || info.Size() == 0 {
			t.Errorf("pipeline output %s missing/empty: %v", path, err)
		}
	}
	if rpc.generateReq == nil || rpc.generateReq.Config.Format.String() != "SHELLCODE" {
		t.Fatalf("generate request = %+v", rpc.generateReq)
	}
}

func TestEvasionPipelineValidatesLoaderConnectionBeforeGenerate(t *testing.T) {
	for _, test := range []struct {
		name       string
		callbackIP string
		payloadURL string
		wantError  string
	}{
		{name: "invalid IP", callbackIP: "not-an-ip", wantError: "callback_ip"},
		{name: "non HTTPS URL", callbackIP: "192.0.2.30", payloadURL: "http://example.test/payload.enc", wantError: "payload_url"},
		{name: "relative URL", callbackIP: "192.0.2.30", payloadURL: "/payload.enc", wantError: "payload_url"},
		{name: "missing URL host", callbackIP: "192.0.2.30", payloadURL: "https:///payload.enc", wantError: "payload_url"},
	} {
		t.Run(test.name, func(t *testing.T) {
			rpc := &executionRPC{}
			backend := &inventoryBackend{rpc: rpc}
			builder := &fakeLoaderBuilder{}
			service := evasionTestService(t, backend, builder)
			result, _, err := service.evasionPipeline(context.Background(), nil, evasionPipelineInput{
				C2URL: "https://192.0.2.30:443", CallbackIP: test.callbackIP, PayloadURL: test.payloadURL,
			})
			if err != nil || !result.IsError || !strings.Contains(resultText(t, result), test.wantError) {
				t.Fatalf("validation result/error = %q / %v", resultText(t, result), err)
			}
			if backend.doCalls != 0 || rpc.generateReq != nil || len(builder.calls) != 0 {
				t.Fatalf("invalid input caused side effects: RPC=%d generate=%#v builds=%d", backend.doCalls, rpc.generateReq, len(builder.calls))
			}
			entries, readErr := os.ReadDir(service.workDir)
			if readErr != nil || len(entries) != 0 {
				t.Fatalf("invalid input created artifacts: entries=%v error=%v", entries, readErr)
			}
		})
	}
}

func TestEvasionPipelineStopsAtFirstFailedStage(t *testing.T) {
	builder := &fakeLoaderBuilder{}
	service := evasionTestService(t, &inventoryBackend{doErr: errors.New("generate unavailable")}, builder)
	result, _, err := service.evasionPipeline(context.Background(), nil, evasionPipelineInput{C2URL: "https://192.0.2.30:443", CallbackIP: "192.0.2.30"})
	if err != nil || !result.IsError {
		t.Fatalf("generation failure result/error = %#v/%v", result, err)
	}
	var failure evasionPipelineOutput
	if json.Unmarshal([]byte(resultText(t, result)), &failure) != nil || failure.FailedAt != "generate" || len(builder.calls) != 0 {
		t.Fatalf("failure did not stop at generate: %s, builds=%d", resultText(t, result), len(builder.calls))
	}

	rpc := &executionRPC{}
	backend := &inventoryBackend{rpc: rpc}
	builder = &fakeLoaderBuilder{err: errors.New("compiler exploded")}
	service = evasionTestService(t, backend, builder)
	result, _, _ = service.evasionPipeline(context.Background(), nil, evasionPipelineInput{C2URL: "https://192.0.2.30:443", CallbackIP: "192.0.2.30"})
	if !result.IsError || !strings.Contains(resultText(t, result), `"failed_at": "build"`) || !strings.Contains(resultText(t, result), "compiler exploded") {
		t.Fatalf("build failure = %s", resultText(t, result))
	}
	if len(builder.calls) != 1 {
		t.Fatalf("build calls = %d", len(builder.calls))
	}
}

func TestEvasionPipelineRenameFailureIsNotComplete(t *testing.T) {
	rpc := &executionRPC{}
	backend := &inventoryBackend{rpc: rpc}
	builder := &fakeLoaderBuilder{}
	builder.onBuild = func(options evasion.BuildOptions) error {
		return os.Mkdir(filepath.Join(options.OutputDir, "target1_remote.exe"), 0o700)
	}
	service := evasionTestService(t, backend, builder)
	result, _, err := service.evasionPipeline(context.Background(), nil, evasionPipelineInput{C2URL: "https://192.0.2.30:443", CallbackIP: "192.0.2.30"})
	if err != nil || !result.IsError {
		t.Fatalf("rename failure result/error = %#v/%v", result, err)
	}
	text := resultText(t, result)
	var failure evasionPipelineOutput
	if err := json.Unmarshal([]byte(text), &failure); err != nil {
		t.Fatal(err)
	}
	if failure.Status == "complete" || failure.FailedAt != "rename_remote" {
		t.Fatalf("rename failure was hidden: %s", text)
	}
}

func writeEvasionTestKeys(t *testing.T, directory string) {
	t.Helper()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		t.Fatal(err)
	}
	encrypted, err := evasion.EncryptShellcode([]byte("symlink fixture"), strings.NewReader(strings.Repeat("k", 48)))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "crypto_keys.nim"), []byte(encrypted.NimModule), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestEvasionBuildRejectsDirectorySymlinkEscape(t *testing.T) {
	runner := &fakeMCPCommandRunner{writeOutputs: true}
	service := evasionTestService(t, nil, &evasion.Compiler{Runner: runner, NimPath: "nim"})
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(service.workDir, "evasion")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	keysDir := t.TempDir()
	writeEvasionTestKeys(t, keysDir)
	_, err := service.buildLoaderArtifacts(context.Background(), buildLoadersInput{CallbackIP: "192.0.2.10", KeysDir: keysDir})
	if err == nil {
		t.Fatal("evasion directory symlink was accepted")
	}
	if _, statErr := os.Stat(filepath.Join(outside, "loader_remote.nim")); !os.IsNotExist(statErr) {
		t.Fatalf("directory symlink target was written: %v", statErr)
	}
}

func TestEvasionBuildRejectsFinalSourceSymlink(t *testing.T) {
	runner := &fakeMCPCommandRunner{writeOutputs: true}
	service := evasionTestService(t, nil, &evasion.Compiler{Runner: runner, NimPath: "nim"})
	outputDir := filepath.Join(service.workDir, "evasion")
	writeEvasionTestKeys(t, outputDir)
	outside := filepath.Join(t.TempDir(), "outside.nim")
	if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outputDir, "loader_remote.nim")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	_, err := service.buildLoaderArtifacts(context.Background(), buildLoadersInput{CallbackIP: "192.0.2.10"})
	if err == nil {
		t.Fatal("final Nim source symlink was accepted")
	}
	data, readErr := os.ReadFile(outside)
	if readErr != nil || string(data) != "original" {
		t.Fatalf("final source symlink target changed: %q, %v", data, readErr)
	}
}

func TestEvasionBuildCannotWriteThroughFinalExecutableSymlink(t *testing.T) {
	runner := &fakeMCPCommandRunner{writeOutputs: true}
	service := evasionTestService(t, nil, &evasion.Compiler{Runner: runner, NimPath: "nim"})
	outputDir := filepath.Join(service.workDir, "evasion")
	writeEvasionTestKeys(t, outputDir)
	outside := filepath.Join(t.TempDir(), "outside.exe")
	if err := os.WriteFile(outside, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(outputDir, "loader_remote.exe")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	if _, err := service.buildLoaderArtifacts(context.Background(), buildLoadersInput{CallbackIP: "192.0.2.10"}); err != nil {
		t.Fatalf("safe removal of output symlink should allow a fresh regular output: %v", err)
	}
	data, readErr := os.ReadFile(outside)
	if readErr != nil || string(data) != "original" {
		t.Fatalf("final executable symlink target changed: %q, %v", data, readErr)
	}
	info, statErr := os.Lstat(filepath.Join(outputDir, "loader_remote.exe"))
	if statErr != nil || !info.Mode().IsRegular() {
		t.Fatalf("remote output is not a regular file: %v, %v", info, statErr)
	}
}

func TestEvasionDefenderToolReturnsDetectedAndRejectsOtherFailures(t *testing.T) {
	runner := &fakeMCPCommandRunner{result: evasion.CommandResult{ExitCode: 2, Stdout: "threat"}}
	service := evasionTestService(t, nil, &fakeLoaderBuilder{})
	service.evasion.Commands = runner
	result, _, err := service.preflightDefender(context.Background(), nil, preflightDefenderInput{FilePath: `C:\loader.exe`})
	if err != nil || result.IsError || !strings.Contains(resultText(t, result), `"status": "DETECTED"`) {
		t.Fatalf("detected result/error = %s/%v", resultText(t, result), err)
	}
	runner.result.ExitCode = 7
	result, _, _ = service.preflightDefender(context.Background(), nil, preflightDefenderInput{FilePath: `C:\loader.exe`})
	if !result.IsError || strings.Contains(resultText(t, result), "CLEAN") {
		t.Fatalf("nonzero scan became CLEAN: %s", resultText(t, result))
	}
}

type fakeMCPCommandRunner struct {
	result       evasion.CommandResult
	err          error
	calls        []evasion.Command
	writeOutputs bool
}

func (f *fakeMCPCommandRunner) Run(_ context.Context, command evasion.Command) (evasion.CommandResult, error) {
	f.calls = append(f.calls, command)
	if f.err == nil && f.result.ExitCode == 0 && f.writeOutputs {
		for _, arg := range command.Args {
			if strings.HasPrefix(arg, "-o:") {
				if err := os.WriteFile(strings.TrimPrefix(arg, "-o:"), []byte("compiled"), 0o600); err != nil {
					return f.result, err
				}
			}
		}
	}
	return f.result, f.err
}

var _ evasion.LoaderBuilder = (*fakeLoaderBuilder)(nil)
