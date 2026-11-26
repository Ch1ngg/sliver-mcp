package mcpserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
)

type workflowRPC struct {
	rpcpb.SliverRPCClient

	executeFunc func(*sliverpb.ExecuteReq) (*sliverpb.Execute, error)
	executeReqs []*sliverpb.ExecuteReq

	sessions    *clientpb.Sessions
	sessionsErr error
	jobs        *clientpb.Jobs
	jobsErr     error

	screenshotResult *sliverpb.Screenshot
	screenshotErr    error
	downloads        map[string]*sliverpb.Download
	downloadErrs     map[string]error
	downloadReqs     []*sliverpb.DownloadReq

	psResult      *sliverpb.Ps
	psErr         error
	psReqs        []*sliverpb.PsReq
	psNilResponse bool

	rmReqs           []*sliverpb.RmReq
	rmErrs           map[string]error
	rmResponseErrs   map[string]string
	rmNilResponses   map[string]bool
	killSessionErrs  map[string]error
	killJobErrs      map[uint32]error
	killedSessionIDs []string
	killedJobIDs     []uint32
}

func (f *workflowRPC) Execute(_ context.Context, req *sliverpb.ExecuteReq, _ ...grpc.CallOption) (*sliverpb.Execute, error) {
	f.executeReqs = append(f.executeReqs, req)
	if f.executeFunc != nil {
		return f.executeFunc(req)
	}
	return &sliverpb.Execute{Stdout: []byte("ok"), Response: &commonpb.Response{}}, nil
}

func (f *workflowRPC) GetSessions(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Sessions, error) {
	if f.sessionsErr != nil {
		return nil, f.sessionsErr
	}
	if f.sessions != nil {
		return f.sessions, nil
	}
	return &clientpb.Sessions{}, nil
}

func (f *workflowRPC) GetJobs(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Jobs, error) {
	if f.jobsErr != nil {
		return nil, f.jobsErr
	}
	if f.jobs != nil {
		return f.jobs, nil
	}
	return &clientpb.Jobs{}, nil
}

func (f *workflowRPC) Screenshot(context.Context, *sliverpb.ScreenshotReq, ...grpc.CallOption) (*sliverpb.Screenshot, error) {
	if f.screenshotErr != nil {
		return nil, f.screenshotErr
	}
	if f.screenshotResult != nil {
		return f.screenshotResult, nil
	}
	return &sliverpb.Screenshot{Data: []byte("png"), Response: &commonpb.Response{}}, nil
}

func (f *workflowRPC) Download(_ context.Context, req *sliverpb.DownloadReq, _ ...grpc.CallOption) (*sliverpb.Download, error) {
	f.downloadReqs = append(f.downloadReqs, req)
	if err := f.downloadErrs[req.Path]; err != nil {
		return nil, err
	}
	if result := f.downloads[req.Path]; result != nil {
		return result, nil
	}
	return &sliverpb.Download{Response: &commonpb.Response{}}, nil
}

func (f *workflowRPC) Ps(_ context.Context, req *sliverpb.PsReq, _ ...grpc.CallOption) (*sliverpb.Ps, error) {
	f.psReqs = append(f.psReqs, req)
	if f.psErr != nil {
		return nil, f.psErr
	}
	if f.psNilResponse {
		return nil, nil
	}
	if f.psResult != nil {
		return f.psResult, nil
	}
	return &sliverpb.Ps{Response: &commonpb.Response{}}, nil
}

func (f *workflowRPC) Rm(_ context.Context, req *sliverpb.RmReq, _ ...grpc.CallOption) (*sliverpb.Rm, error) {
	f.rmReqs = append(f.rmReqs, req)
	if err := f.rmErrs[req.Path]; err != nil {
		return nil, err
	}
	if f.rmNilResponses[req.Path] {
		return nil, nil
	}
	return &sliverpb.Rm{Response: &commonpb.Response{Err: f.rmResponseErrs[req.Path]}}, nil
}

func (f *workflowRPC) Kill(_ context.Context, req *sliverpb.KillReq, _ ...grpc.CallOption) (*commonpb.Empty, error) {
	f.killedSessionIDs = append(f.killedSessionIDs, req.Request.SessionID)
	return &commonpb.Empty{}, f.killSessionErrs[req.Request.SessionID]
}

func (f *workflowRPC) KillJob(_ context.Context, req *clientpb.KillJobReq, _ ...grpc.CallOption) (*clientpb.KillJob, error) {
	f.killedJobIDs = append(f.killedJobIDs, req.ID)
	return &clientpb.KillJob{ID: req.ID, Success: true}, f.killJobErrs[req.ID]
}

func discoveryFixture(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
	output := "fixture output"
	switch req.Path {
	case "whoami":
		output = `USER INFORMATION
----------------

User Name    SID
============ =============================================
CORP\alice   S-1-5-21-1180699209-877415012-3182924384-1001


GROUP INFORMATION
-----------------

Group Name               Type  SID          Attributes
======================== ===== ============ ==================================================
BUILTIN\Administrators   Alias S-1-5-32-544 Enabled by default, Enabled group, Group owner
`
	case "hostname":
		output = "HOST01\n"
	case "systeminfo":
		output = "Host Name: HOST01\nOS Name: Microsoft Windows 11 Pro\nOS Version: 10.0.22631\nDomain: corp.local\nSystem Type: x64-based PC\n"
	case "ipconfig":
		output = "IPv4 Address. . . . . : 10.20.30.40\nIPv4 Address. . . . . : 169.254.1.2\n"
	case "net":
		if reflect.DeepEqual(req.Args, []string{"localgroup", "administrators"}) {
			output = "Alias name administrators\nMembers\n\nalice\n"
		}
	}
	return &sliverpb.Execute{Stdout: []byte(output), Response: &commonpb.Response{}}, nil
}

var expectedDiscoveryCommands = []struct {
	label string
	exe   string
	args  []string
}{
	{"User Context", "whoami", []string{"/all"}},
	{"Hostname", "hostname", []string{}},
	{"System Info", "systeminfo", []string{}},
	{"Network Config", "ipconfig", []string{"/all"}},
	{"ARP Table", "arp", []string{"-a"}},
	{"Active Connections", "netstat", []string{"-ano"}},
	{"Local Users", "net", []string{"user"}},
	{"Local Administrators", "net", []string{"localgroup", "administrators"}},
	{"Shares", "net", []string{"share"}},
	{"Domain Info", "net", []string{"view", "/domain"}},
	{"Running Processes", "tasklist", []string{"/v"}},
	{"Scheduled Tasks", "schtasks", []string{"/query", "/fo", "LIST"}},
}

func assertDiscoverySequence(t *testing.T, requests []*sliverpb.ExecuteReq, sessionID string) {
	t.Helper()
	if len(requests) != len(expectedDiscoveryCommands) {
		t.Fatalf("execute calls = %d, want %d", len(requests), len(expectedDiscoveryCommands))
	}
	for i, expected := range expectedDiscoveryCommands {
		req := requests[i]
		if req.Path != expected.exe || !reflect.DeepEqual(req.Args, expected.args) || !req.Output || req.Request.SessionID != sessionID {
			t.Errorf("call %d (%s) = path %q args %#v output %v session %q", i, expected.label, req.Path, req.Args, req.Output, req.Request.SessionID)
		}
	}
}

func TestDiscoverySequenceSummaryAndState(t *testing.T) {
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	rpc := &workflowRPC{executeFunc: discoveryFixture}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_discovery", map[string]any{"session_id": "session-123456789"}))
	assertDiscoverySequence(t, rpc.executeReqs, "session-123456789")
	summary := output["summary"].(map[string]any)
	if summary["hostname"] != "HOST01" || summary["domain"] != "CORP" || summary["username"] != "alice" || summary["is_admin"] != true || summary["access_level"] != "admin" {
		t.Fatalf("discovery summary = %#v", summary)
	}
	if got := summary["ip_addresses"].([]any); len(got) != 1 || got[0] != "10.20.30.40" {
		t.Fatalf("IP summary = %#v", got)
	}
	sections := output["sections"].(map[string]any)
	if len(sections) != 12 || sections["Hostname"] != "HOST01\n" {
		t.Fatalf("discovery sections = %#v", sections)
	}
	stateActions := output["state_db"].(map[string]any)
	if stateActions["error"] != nil || stateActions["finding_id"].(float64) == 0 || stateActions["access_log_id"].(float64) == 0 {
		t.Fatalf("state actions = %#v", stateActions)
	}
	targets, err := store.ListTargets(context.Background())
	if err != nil || len(targets) != 1 || targets[0].Hostname != "HOST01" || targets[0].IP != "10.20.30.40" || targets[0].AccessLevel != "admin" {
		t.Fatalf("targets = %#v, %v", targets, err)
	}
	findings, err := store.ListFindings(context.Background(), "")
	if err != nil || len(findings) != 1 || findings[0].Title != "Discovery on HOST01" || findings[0].Target == nil || *findings[0].Target != "HOST01" {
		t.Fatalf("findings = %#v, %v", findings, err)
	}
}

func TestDiscoveryContinuesAfterCommandErrorAndExposesStateError(t *testing.T) {
	rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
		if req.Path == "arp" {
			return nil, errors.New("transport lost")
		}
		return discoveryFixture(req)
	}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_discovery", map[string]any{"session_id": "s1"}))
	assertDiscoverySequence(t, rpc.executeReqs, "s1")
	if !strings.Contains(output["sections"].(map[string]any)["ARP Table"].(string), "transport lost") || !strings.Contains(output["errors"].(map[string]any)["ARP Table"].(string), "transport lost") {
		t.Fatalf("command errors hidden: %#v", output)
	}
	if !strings.Contains(output["state_db"].(map[string]any)["error"].(string), "not configured") {
		t.Fatalf("state error hidden: %#v", output["state_db"])
	}
}

func TestLateralCheckValidationSequencePortsAndIPCCleanup(t *testing.T) {
	rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
		output := "The command completed successfully."
		switch {
		case req.Path == "ping":
			output = "Reply from 192.0.2.5: bytes=32 time=1ms TTL=128"
		case req.Path == "net" && reflect.DeepEqual(req.Args, []string{"view", `\\192.0.2.5`}):
			output = "Share name\n\\\\192.0.2.5\\PUBLIC"
		case req.Path == "cmd.exe":
			output = "Directory of \\\\192.0.2.5\\C$"
		case req.Path == "powershell.exe" && strings.Contains(req.Args[1], "-Port 3389"):
			output = "True\n"
		case req.Path == "powershell.exe" && strings.Contains(req.Args[1], "-Port 445"):
			output = "False\n"
		case req.Path == "powershell.exe" && strings.Contains(req.Args[1], "-Port 5985"):
			output = "True\n"
		}
		return &sliverpb.Execute{Stdout: []byte(output), Response: &commonpb.Response{}}, nil
	}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_lateral_check", map[string]any{"session_id": "s1", "target_ip": " 192.0.2.5 "}))
	expected := []struct {
		exe  string
		args []string
	}{
		{"ping", []string{"-n", "2", "192.0.2.5"}},
		{"net", []string{"view", `\\192.0.2.5`}},
		{"cmd.exe", []string{"/c", `dir \\192.0.2.5\C$`}},
		{"net", []string{"use", `\\192.0.2.5\IPC$`}},
		{"powershell.exe", []string{"-Command", "(Test-NetConnection -ComputerName 192.0.2.5 -Port 3389 -WarningAction SilentlyContinue).TcpTestSucceeded"}},
		{"powershell.exe", []string{"-Command", "(Test-NetConnection -ComputerName 192.0.2.5 -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded"}},
		{"powershell.exe", []string{"-Command", "(Test-NetConnection -ComputerName 192.0.2.5 -Port 5985 -WarningAction SilentlyContinue).TcpTestSucceeded"}},
		{"net", []string{"use", `\\192.0.2.5\IPC$`, "/delete"}},
	}
	if len(rpc.executeReqs) != len(expected) {
		t.Fatalf("lateral calls = %d", len(rpc.executeReqs))
	}
	for i, want := range expected {
		got := rpc.executeReqs[i]
		if got.Path != want.exe || !reflect.DeepEqual(got.Args, want.args) {
			t.Errorf("lateral call %d = %q %#v, want %q %#v", i, got.Path, got.Args, want.exe, want.args)
		}
	}
	summary := output["summary"].(map[string]any)
	if summary["reachable"] != true || summary["smb_shares_visible"] != true || summary["admin_share_accessible"] != true {
		t.Fatalf("lateral summary = %#v", summary)
	}
	ports := summary["open_ports"].(map[string]any)
	if len(ports) != 2 || ports["Port 3389 (RDP)"] != true || ports["Port 5985 (WinRM)"] != true {
		t.Fatalf("open ports = %#v", ports)
	}
	options := summary["lateral_options"].([]any)
	if !reflect.DeepEqual(options, []any{"rdp", "winrm"}) {
		t.Fatalf("lateral options = %#v", options)
	}

	for _, invalid := range []string{"", "example.com", "192.0.2.999", "192.0.2.5; whoami"} {
		before := len(rpc.executeReqs)
		result := callInventoryTool(t, client, "sliver_lateral_check", map[string]any{"session_id": "s1", "target_ip": invalid})
		if !result.IsError || len(rpc.executeReqs) != before || !strings.Contains(resultText(t, result), "Invalid target IP") {
			t.Errorf("invalid target %q result = %q, new calls = %d", invalid, resultText(t, result), len(rpc.executeReqs)-before)
		}
	}
}

func TestLateralCheckIPCCleanupFailureIsVisible(t *testing.T) {
	rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
		if len(req.Args) > 0 && req.Args[len(req.Args)-1] == "/delete" {
			return nil, errors.New("IPC delete permission denied")
		}
		return &sliverpb.Execute{Stdout: []byte("False"), Response: &commonpb.Response{}}, nil
	}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_lateral_check", map[string]any{"session_id": "s1", "target_ip": "2001:db8::1"}))
	if !strings.Contains(output["ipc_cleanup_error"].(string), "IPC delete permission denied") || len(rpc.executeReqs) != 8 {
		t.Fatalf("IPC cleanup failure/calls = %#v / %d", output, len(rpc.executeReqs))
	}
}

func TestCollectEvidenceWritesMetadataDiscoveryDownloadsAndFindings(t *testing.T) {
	workDir := t.TempDir()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	const sessionID = "abcdef1234567890"
	rpc := &workflowRPC{
		executeFunc: discoveryFixture,
		sessions: &clientpb.Sessions{Sessions: []*clientpb.Session{{
			ID: sessionID, Name: "implant", Hostname: "HOST01", Username: `CORP\alice`, OS: "windows", Arch: "amd64",
			Transport: "mtls", RemoteAddress: "10.20.30.40:1234", PID: 444, Filename: `C:\implant.exe`, LastCheckin: 1700000000,
		}}},
		screenshotResult: &sliverpb.Screenshot{Data: []byte{0x89, 'P', 'N', 'G'}},
		downloads: map[string]*sliverpb.Download{
			`C:\Windows\Temp\a.bin`: {Encoder: "gzip", Data: gzipFixture(t, []byte("decoded evidence"))},
			"/tmp/empty.txt":        {Data: []byte{}},
		},
	}
	client := connectInventoryClientWithWorkDir(t, &inventoryBackend{rpc: rpc}, store, workDir)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_collect_evidence", map[string]any{
		"session_id": sessionID, "files_to_download": `C:\Windows\Temp\a.bin, /tmp/empty.txt`,
	}))
	assertDiscoverySequence(t, rpc.executeReqs, sessionID)
	evidenceDir := filepath.Join(workDir, "evidence", "abcdef12")
	if output["status"] != "collected" || output["evidence_dir"] != evidenceDir || len(output["files"].([]any)) != 5 {
		t.Fatalf("evidence output = %#v", output)
	}
	for _, name := range []string{"session_info.json", "screenshot.png", "discovery.json", "C_Windows_Temp_a.bin", "_tmp_empty.txt"} {
		if _, err := os.Stat(filepath.Join(evidenceDir, name)); err != nil {
			t.Errorf("evidence file %s: %v", name, err)
		}
	}
	screenshot, err := os.ReadFile(filepath.Join(evidenceDir, "screenshot.png"))
	if err != nil || !reflect.DeepEqual(screenshot, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("screenshot evidence = %v, %v", screenshot, err)
	}
	metadata, err := os.ReadFile(filepath.Join(evidenceDir, "session_info.json"))
	if err != nil || !strings.Contains(string(metadata), `"hostname": "HOST01"`) || !strings.Contains(string(metadata), `"last_checkin": "2023-11-14 22:13:20 UTC"`) {
		t.Fatalf("session metadata = %s, %v", metadata, err)
	}
	decoded, err := os.ReadFile(filepath.Join(evidenceDir, "C_Windows_Temp_a.bin"))
	if err != nil || string(decoded) != "decoded evidence" {
		t.Fatalf("gzip evidence = %q, %v", decoded, err)
	}
	empty, err := os.ReadFile(filepath.Join(evidenceDir, "_tmp_empty.txt"))
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty evidence = %q, %v", empty, err)
	}
	discovery, err := os.ReadFile(filepath.Join(evidenceDir, "discovery.json"))
	if err != nil || !strings.Contains(string(discovery), `"hostname": "HOST01"`) {
		t.Fatalf("discovery evidence = %s, %v", discovery, err)
	}
	if output["state_db"].(map[string]any)["evidence_finding_id"].(float64) == 0 {
		t.Fatalf("evidence finding missing: %#v", output["state_db"])
	}
	findings, err := store.ListFindings(context.Background(), "")
	if err != nil || len(findings) != 2 || findings[1].Title != "Evidence collected on HOST01" || findings[1].EvidencePath != evidenceDir {
		t.Fatalf("evidence findings = %#v, %v", findings, err)
	}
}

func TestCollectEvidenceReportsMetadataScreenshotAndDownloadFailures(t *testing.T) {
	rpc := &workflowRPC{
		executeFunc:   discoveryFixture,
		sessionsErr:   errors.New("session RPC unavailable"),
		screenshotErr: errors.New("no desktop"),
		downloadErrs:  map[string]error{"/secret": errors.New("permission denied")},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_collect_evidence", map[string]any{"session_id": "s1", "files_to_download": "/secret"}))
	failures := output["failures"].([]any)
	if len(failures) != 3 || len(rpc.executeReqs) != 12 || len(rpc.downloadReqs) != 1 {
		t.Fatalf("evidence failures/calls = %#v / %d / %d", failures, len(rpc.executeReqs), len(rpc.downloadReqs))
	}
	var failureText string
	for _, item := range failures {
		failure := item.(map[string]any)
		failureText += failure["step"].(string) + ":" + failure["error"].(string) + "\n"
	}
	for _, want := range []string{"session_info:session RPC unavailable", "screenshot:no desktop", "download:/secret:permission denied"} {
		if !strings.Contains(failureText, want) {
			t.Errorf("evidence failures %q missing %q", failureText, want)
		}
	}
	if !strings.Contains(output["state_db"].(map[string]any)["error"].(string), "not configured") {
		t.Fatalf("state error hidden: %#v", output["state_db"])
	}
}

func TestOPSECCheckDetectedClearAndErrors(t *testing.T) {
	rpc := &workflowRPC{psResult: &sliverpb.Ps{Processes: []*commonpb.Process{{Executable: "csfalconservice.exe"}, {Executable: "not-edr.exe"}}, Response: &commonpb.Response{}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	t.Setenv("SLIVER_OPSEC_MODE", "block")
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_opsec_check", map[string]any{"session_id": "s1"}))
	if output["status"] != "DETECTED" || output["opsec_mode"] != "block" || output["products"].(map[string]any)["CrowdStrike Falcon"] == nil {
		t.Fatalf("OPSEC detected output = %#v", output)
	}
	rpc.psResult = &sliverpb.Ps{Response: &commonpb.Response{}}
	t.Setenv("SLIVER_OPSEC_MODE", "silent")
	output = decodeInventoryResult(t, callInventoryTool(t, client, "sliver_opsec_check", map[string]any{"session_id": "s1"}))
	if output["status"] != "CLEAR" || output["opsec_mode"] != "silent" {
		t.Fatalf("OPSEC clear output = %#v", output)
	}
	rpc.psErr = errors.New("process RPC unavailable")
	result := callInventoryTool(t, client, "sliver_opsec_check", map[string]any{"session_id": "s1"})
	if !result.IsError || !strings.Contains(resultText(t, result), "OPSEC scan error") || strings.Contains(resultText(t, result), "DETECTED") {
		t.Fatalf("OPSEC transport error = %#v / %s", result, resultText(t, result))
	}
	rpc.psErr = nil
	rpc.psResult = &sliverpb.Ps{Response: &commonpb.Response{Err: "access denied"}}
	result = callInventoryTool(t, client, "sliver_opsec_check", map[string]any{"session_id": "s1"})
	if !result.IsError || !strings.Contains(resultText(t, result), "access denied") || strings.Contains(resultText(t, result), "DETECTED") {
		t.Fatalf("OPSEC embedded error = %s", resultText(t, result))
	}
}
