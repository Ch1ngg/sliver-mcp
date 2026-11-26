package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/bishopfox/sliver/util/encoders"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
)

type filesystemRPC struct {
	rpcpb.SliverRPCClient

	lsResult        *sliverpb.Ls
	cdResult        *sliverpb.Pwd
	pwdResult       *sliverpb.Pwd
	uploadResult    *sliverpb.Upload
	downloadResult  *sliverpb.Download
	rmResult        *sliverpb.Rm
	mkdirResult     *sliverpb.Mkdir
	screenshotResult *sliverpb.Screenshot
	psResult        *sliverpb.Ps
	netstatResult   *sliverpb.Netstat
	ifconfigResult  *sliverpb.Ifconfig

	lsReq        *sliverpb.LsReq
	cdReq        *sliverpb.CdReq
	pwdReq       *sliverpb.PwdReq
	uploadReq    *sliverpb.UploadReq
	downloadReq  *sliverpb.DownloadReq
	rmReq        *sliverpb.RmReq
	mkdirReq     *sliverpb.MkdirReq
	screenshotReq *sliverpb.ScreenshotReq
	psReq        *sliverpb.PsReq
	netstatReq   *sliverpb.NetstatReq
	ifconfigReq  *sliverpb.IfconfigReq

	responseErr string
	rpcErr      error
	calls       []string
}

func (f *filesystemRPC) response() *commonpb.Response {
	if f.responseErr == "" {
		return &commonpb.Response{}
	}
	return &commonpb.Response{Err: f.responseErr}
}

func (f *filesystemRPC) Ls(_ context.Context, req *sliverpb.LsReq, _ ...grpc.CallOption) (*sliverpb.Ls, error) {
	f.lsReq = req
	f.calls = append(f.calls, "ls")
	if f.lsResult != nil {
		return f.lsResult, f.rpcErr
	}
	return &sliverpb.Ls{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Cd(_ context.Context, req *sliverpb.CdReq, _ ...grpc.CallOption) (*sliverpb.Pwd, error) {
	f.cdReq = req
	f.calls = append(f.calls, "cd")
	if f.cdResult != nil {
		return f.cdResult, f.rpcErr
	}
	return &sliverpb.Pwd{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Pwd(_ context.Context, req *sliverpb.PwdReq, _ ...grpc.CallOption) (*sliverpb.Pwd, error) {
	f.pwdReq = req
	f.calls = append(f.calls, "pwd")
	if f.pwdResult != nil {
		return f.pwdResult, f.rpcErr
	}
	return &sliverpb.Pwd{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Upload(_ context.Context, req *sliverpb.UploadReq, _ ...grpc.CallOption) (*sliverpb.Upload, error) {
	f.uploadReq = req
	f.calls = append(f.calls, "upload")
	if f.uploadResult != nil {
		return f.uploadResult, f.rpcErr
	}
	return &sliverpb.Upload{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Download(_ context.Context, req *sliverpb.DownloadReq, _ ...grpc.CallOption) (*sliverpb.Download, error) {
	f.downloadReq = req
	f.calls = append(f.calls, "download")
	if f.downloadResult != nil {
		return f.downloadResult, f.rpcErr
	}
	return &sliverpb.Download{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Rm(_ context.Context, req *sliverpb.RmReq, _ ...grpc.CallOption) (*sliverpb.Rm, error) {
	f.rmReq = req
	f.calls = append(f.calls, "rm")
	if f.rmResult != nil {
		return f.rmResult, f.rpcErr
	}
	return &sliverpb.Rm{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Mkdir(_ context.Context, req *sliverpb.MkdirReq, _ ...grpc.CallOption) (*sliverpb.Mkdir, error) {
	f.mkdirReq = req
	f.calls = append(f.calls, "mkdir")
	if f.mkdirResult != nil {
		return f.mkdirResult, f.rpcErr
	}
	return &sliverpb.Mkdir{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Screenshot(_ context.Context, req *sliverpb.ScreenshotReq, _ ...grpc.CallOption) (*sliverpb.Screenshot, error) {
	f.screenshotReq = req
	f.calls = append(f.calls, "screenshot")
	if f.screenshotResult != nil {
		return f.screenshotResult, f.rpcErr
	}
	return &sliverpb.Screenshot{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Ps(_ context.Context, req *sliverpb.PsReq, _ ...grpc.CallOption) (*sliverpb.Ps, error) {
	f.psReq = req
	f.calls = append(f.calls, "ps")
	if f.psResult != nil {
		return f.psResult, f.rpcErr
	}
	return &sliverpb.Ps{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Netstat(_ context.Context, req *sliverpb.NetstatReq, _ ...grpc.CallOption) (*sliverpb.Netstat, error) {
	f.netstatReq = req
	f.calls = append(f.calls, "netstat")
	if f.netstatResult != nil {
		return f.netstatResult, f.rpcErr
	}
	return &sliverpb.Netstat{Response: f.response()}, f.rpcErr
}

func (f *filesystemRPC) Ifconfig(_ context.Context, req *sliverpb.IfconfigReq, _ ...grpc.CallOption) (*sliverpb.Ifconfig, error) {
	f.ifconfigReq = req
	f.calls = append(f.calls, "ifconfig")
	if f.ifconfigResult != nil {
		return f.ifconfigResult, f.rpcErr
	}
	return &sliverpb.Ifconfig{Response: f.response()}, f.rpcErr
}

func connectFilesystemClient(t *testing.T, rpc *filesystemRPC, workDir string) (*mcp.ClientSession, *inventoryBackend) {
	t.Helper()
	if workDir == "" {
		workDir = t.TempDir()
	}
	backend := &inventoryBackend{rpc: rpc}
	return connectInventoryClientWithWorkDir(t, backend, nil, workDir), backend
}

func TestFilesystemPathMapping(t *testing.T) {
	rpc := &filesystemRPC{
		lsResult: &sliverpb.Ls{Path: "/remote", Files: []*sliverpb.FileInfo{
			{Name: "notes.txt", Size: 42, IsDir: false, Mode: "-rw-------", ModTime: 1700000000},
			{Name: "bin", Size: 0, IsDir: true, Mode: "drwxr-xr-x", ModTime: 0},
		}},
		cdResult:  &sliverpb.Pwd{Path: "/tmp"},
		pwdResult: &sliverpb.Pwd{Path: "/remote/current"},
	}
	client, _ := connectFilesystemClient(t, rpc, "")

	result := callInventoryTool(t, client, "sliver_ls", map[string]any{"session_id": "s1"})
	if result.IsError || rpc.lsReq.Path != "." || rpc.lsReq.Request.SessionID != "s1" {
		t.Fatalf("ls result/request = %q / %#v", resultText(t, result), rpc.lsReq)
	}
	text := resultText(t, result)
	if !strings.HasPrefix(text, "Directory: /remote\n") {
		t.Fatalf("ls header = %q", text)
	}
	var files []map[string]any
	if err := json.Unmarshal([]byte(strings.TrimPrefix(text, "Directory: /remote\n")), &files); err != nil {
		t.Fatalf("ls JSON: %v\n%s", err, text)
	}
	if len(files) != 2 || files[0]["name"] != "notes.txt" || files[0]["size"] != float64(42) || files[0]["is_dir"] != false || files[0]["mode"] != "-rw-------" || files[0]["modified"] != "2023-11-14 22:13:20 UTC" || files[1]["is_dir"] != true {
		t.Fatalf("ls rows = %#v", files)
	}

	result = callInventoryTool(t, client, "sliver_cd", map[string]any{"session_id": "s1", "path": "/tmp"})
	if result.IsError || resultText(t, result) != "Changed directory to: /tmp" || rpc.cdReq.Path != "/tmp" || rpc.cdReq.Request.SessionID != "s1" {
		t.Fatalf("cd result/request = %q / %#v", resultText(t, result), rpc.cdReq)
	}
	result = callInventoryTool(t, client, "sliver_pwd", map[string]any{"session_id": "s1"})
	if result.IsError || resultText(t, result) != "Current directory: /remote/current" || rpc.pwdReq.Request.SessionID != "s1" {
		t.Fatalf("pwd result/request = %q / %#v", resultText(t, result), rpc.pwdReq)
	}
}

func TestFilesystemEmptyDirectory(t *testing.T) {
	rpc := &filesystemRPC{lsResult: &sliverpb.Ls{Path: "/empty", Files: []*sliverpb.FileInfo{}}}
	client, _ := connectFilesystemClient(t, rpc, "")
	result := callInventoryTool(t, client, "sliver_ls", map[string]any{"session_id": "s1", "path": "/empty"})
	if result.IsError || resultText(t, result) != "Empty directory: /empty" || rpc.lsReq.Path != "/empty" {
		t.Fatalf("empty ls result/request = %q / %#v", resultText(t, result), rpc.lsReq)
	}
}

func TestUploadExactBytesAndMissingLocalFile(t *testing.T) {
	rpc := &filesystemRPC{}
	client, backend := connectFilesystemClient(t, rpc, "")
	localPath := binaryFixture(t, "upload.bin", []byte{0, 1, 2, 0xff})
	result := callInventoryTool(t, client, "sliver_upload", map[string]any{
		"session_id": "s1", "remote_path": "/tmp/upload.bin", "local_path": localPath,
	})
	if result.IsError || resultText(t, result) != "Uploaded 4 bytes to /tmp/upload.bin on session s1." {
		t.Fatalf("upload result = %q", resultText(t, result))
	}
	if rpc.uploadReq.Path != "/tmp/upload.bin" || rpc.uploadReq.Request.SessionID != "s1" || !reflect.DeepEqual(rpc.uploadReq.Data, []byte{0, 1, 2, 0xff}) {
		t.Fatalf("upload request = %#v", rpc.uploadReq)
	}

	calls := backend.doCalls
	missing := filepath.Join(t.TempDir(), "missing.bin")
	result = callInventoryTool(t, client, "sliver_upload", map[string]any{
		"session_id": "s1", "remote_path": "/tmp/missing.bin", "local_path": missing,
	})
	if !result.IsError || !strings.Contains(resultText(t, result), "no such file") || backend.doCalls != calls {
		t.Fatalf("missing upload result/calls = %q / %d, want %d", resultText(t, result), backend.doCalls, calls)
	}
}

func TestDownloadBase64Boundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		size int
	}{{"encoded_length_10000", 7500}, {"encoded_length_over_10000", 7501}} {
		t.Run(test.name, func(t *testing.T) {
			data := make([]byte, test.size)
			for i := range data {
				data[i] = byte(i % 251)
			}
			rpc := &filesystemRPC{downloadResult: &sliverpb.Download{Data: data}}
			client, _ := connectFilesystemClient(t, rpc, "")
			result := callInventoryTool(t, client, "sliver_download", map[string]any{"session_id": "s1", "remote_path": "/remote/file.bin"})
			if result.IsError || rpc.downloadReq.Path != "/remote/file.bin" || rpc.downloadReq.Request.SessionID != "s1" {
				t.Fatalf("download result/request = %q / %#v", resultText(t, result), rpc.downloadReq)
			}
			encoded := base64.StdEncoding.EncodeToString(data)
			var want string
			if len(encoded) == 10000 {
				if len(encoded) != 10000 {
					t.Fatalf("test fixture encoded length = %d", len(encoded))
				}
				want = fmt.Sprintf("Downloaded %d bytes from /remote/file.bin:\n[base64]\n%s", test.size, encoded)
			} else {
				if len(encoded) <= 10000 {
					t.Fatalf("test fixture encoded length = %d", len(encoded))
				}
				want = fmt.Sprintf("Downloaded %d bytes from /remote/file.bin. File too large to display. Call again with save_to parameter.", test.size)
			}
			if got := resultText(t, result); got != want {
				t.Fatalf("download text length/content = %d, want %d", len(got), len(want))
			}
		})
	}
}

func gzipFixture(t *testing.T, data []byte) []byte {
	t.Helper()
	encoded, err := (encoders.Gzip{}).Encode(data)
	if err != nil {
		t.Fatalf("gzip fixture: %v", err)
	}
	return encoded
}

func TestDownloadGzipDecoding(t *testing.T) {
	workDir := t.TempDir()
	original := []byte{0, 1, 2, 0xff}
	rpc := &filesystemRPC{downloadResult: &sliverpb.Download{Encoder: "gzip", Data: gzipFixture(t, original)}}
	client, _ := connectFilesystemClient(t, rpc, workDir)

	result := callInventoryTool(t, client, "sliver_download", map[string]any{"session_id": "s1", "remote_path": "/remote/gzip"})
	want := fmt.Sprintf("Downloaded 4 bytes from /remote/gzip:\n[base64]\n%s", base64.StdEncoding.EncodeToString(original))
	if result.IsError || resultText(t, result) != want {
		t.Fatalf("gzip base64 result = %q, want %q", resultText(t, result), want)
	}

	rpc.downloadResult = &sliverpb.Download{Encoder: "gzip", Data: gzipFixture(t, []byte{})}
	result = callInventoryTool(t, client, "sliver_download", map[string]any{
		"session_id": "s1", "remote_path": "/remote/empty", "save_to": "gzip-empty.bin",
	})
	if result.IsError || resultText(t, result) != "Downloaded empty file from /remote/empty." {
		t.Fatalf("gzip empty result = %q", resultText(t, result))
	}
	if _, err := os.Stat(filepath.Join(workDir, "gzip-empty.bin")); !os.IsNotExist(err) {
		t.Fatalf("gzip empty download created a file: %v", err)
	}

	rpc.downloadResult = &sliverpb.Download{Encoder: "gzip", Data: gzipFixture(t, original)}
	result = callInventoryTool(t, client, "sliver_download", map[string]any{
		"session_id": "s1", "remote_path": "/remote/gzip", "save_to": "gzip/file.bin",
	})
	if result.IsError || resultText(t, result) != "Downloaded 4 bytes from /remote/gzip to gzip/file.bin." {
		t.Fatalf("gzip save result = %q", resultText(t, result))
	}
	path := filepath.Join(workDir, "gzip", "file.bin")
	data, err := os.ReadFile(path)
	if err != nil || !reflect.DeepEqual(data, original) {
		t.Fatalf("gzip saved bytes = %v, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("gzip saved mode = %o, %v", info.Mode().Perm(), err)
	}
}

func TestDownloadGzipBase64Boundaries(t *testing.T) {
	for _, test := range []struct {
		name string
		size int
	}{{"encoded_length_10000", 7500}, {"encoded_length_10004", 7501}} {
		t.Run(test.name, func(t *testing.T) {
			original := make([]byte, test.size)
			for i := range original {
				original[i] = byte(i % 251)
			}
			rpc := &filesystemRPC{downloadResult: &sliverpb.Download{Encoder: "gzip", Data: gzipFixture(t, original)}}
			client, _ := connectFilesystemClient(t, rpc, "")
			result := callInventoryTool(t, client, "sliver_download", map[string]any{"session_id": "s1", "remote_path": "/remote/gzip"})
			encoded := base64.StdEncoding.EncodeToString(original)
			var want string
			if len(encoded) == 10000 {
				want = fmt.Sprintf("Downloaded %d bytes from /remote/gzip:\n[base64]\n%s", test.size, encoded)
			} else {
				if len(encoded) != 10004 {
					t.Fatalf("encoded boundary length = %d", len(encoded))
				}
				want = fmt.Sprintf("Downloaded %d bytes from /remote/gzip. File too large to display. Call again with save_to parameter.", test.size)
			}
			if result.IsError || resultText(t, result) != want {
				t.Fatalf("gzip boundary result length = %d, want %d", len(resultText(t, result)), len(want))
			}
		})
	}
}

func TestDownloadRejectsInvalidEncoding(t *testing.T) {
	for _, test := range []struct {
		name    string
		encoder string
		data    []byte
		want    string
	}{{"corrupt_gzip", "gzip", []byte("not a gzip stream"), "gzip"}, {"unknown_encoder", "base64", []byte("encoded"), "encoder"}} {
		t.Run(test.name, func(t *testing.T) {
			workDir := t.TempDir()
			rpc := &filesystemRPC{downloadResult: &sliverpb.Download{Encoder: test.encoder, Data: test.data}}
			client, _ := connectFilesystemClient(t, rpc, workDir)
			result := callInventoryTool(t, client, "sliver_download", map[string]any{
				"session_id": "s1", "remote_path": "/remote/file", "save_to": "invalid.bin",
			})
			if !result.IsError || !strings.Contains(resultText(t, result), test.want) {
				t.Fatalf("invalid encoding result = %#v %q", result, resultText(t, result))
			}
			if _, err := os.Stat(filepath.Join(workDir, "invalid.bin")); !os.IsNotExist(err) {
				t.Fatalf("invalid encoding created a file: %v", err)
			}
		})
	}
}

func TestDownloadEmptyAndPrivateSave(t *testing.T) {
	workDir := t.TempDir()
	rpc := &filesystemRPC{downloadResult: &sliverpb.Download{Data: []byte{}}}
	client, _ := connectFilesystemClient(t, rpc, workDir)
	result := callInventoryTool(t, client, "sliver_download", map[string]any{
		"session_id": "s1", "remote_path": "/remote/empty", "save_to": "empty.bin",
	})
	if result.IsError || resultText(t, result) != "Downloaded empty file from /remote/empty." {
		t.Fatalf("empty download = %q", resultText(t, result))
	}
	if _, err := os.Stat(filepath.Join(workDir, "empty.bin")); !os.IsNotExist(err) {
		t.Fatalf("empty download created a file: %v", err)
	}

	rpc.downloadResult = &sliverpb.Download{Data: []byte{9, 0, 8}}
	result = callInventoryTool(t, client, "sliver_download", map[string]any{
		"session_id": "s1", "remote_path": "/remote/file", "save_to": "nested/file.bin",
	})
	if result.IsError || resultText(t, result) != "Downloaded 3 bytes from /remote/file to nested/file.bin." {
		t.Fatalf("saved download = %q", resultText(t, result))
	}
	path := filepath.Join(workDir, "nested", "file.bin")
	data, err := os.ReadFile(path)
	if err != nil || !reflect.DeepEqual(data, []byte{9, 0, 8}) {
		t.Fatalf("downloaded file = %v, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("downloaded mode = %o, %v", info.Mode().Perm(), err)
	}
}

func TestDownloadRejectsSymlink(t *testing.T) {
	workDir := t.TempDir()
	outside := binaryFixture(t, "outside.bin", []byte("original"))
	if err := os.Symlink(outside, filepath.Join(workDir, "download.bin")); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	rpc := &filesystemRPC{downloadResult: &sliverpb.Download{Data: []byte("replacement")}}
	client, _ := connectFilesystemClient(t, rpc, workDir)
	result := callInventoryTool(t, client, "sliver_download", map[string]any{
		"session_id": "s1", "remote_path": "/remote/file", "save_to": "download.bin",
	})
	if !result.IsError {
		t.Fatalf("symlink download succeeded: %q", resultText(t, result))
	}
	data, err := os.ReadFile(outside)
	if err != nil || string(data) != "original" {
		t.Fatalf("symlink target changed: %q, %v", data, err)
	}
}

func TestScreenshotBytesAndEmptyData(t *testing.T) {
	workDir := t.TempDir()
	rpc := &filesystemRPC{screenshotResult: &sliverpb.Screenshot{Data: []byte{0x89, 'P', 'N', 'G'}}}
	client, _ := connectFilesystemClient(t, rpc, workDir)
	result := callInventoryTool(t, client, "sliver_screenshot", map[string]any{"session_id": "s1"})
	if result.IsError || resultText(t, result) != "Screenshot saved to screenshot.png (4 bytes)." || rpc.screenshotReq.Request.SessionID != "s1" {
		t.Fatalf("screenshot result/request = %q / %#v", resultText(t, result), rpc.screenshotReq)
	}
	path := filepath.Join(workDir, "screenshot.png")
	data, err := os.ReadFile(path)
	if err != nil || !reflect.DeepEqual(data, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("screenshot bytes = %v, %v", data, err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("screenshot mode = %o, %v", info.Mode().Perm(), err)
	}

	rpc.screenshotResult = &sliverpb.Screenshot{Data: []byte{}}
	result = callInventoryTool(t, client, "sliver_screenshot", map[string]any{"session_id": "s1", "save_to": "empty.png"})
	if result.IsError || resultText(t, result) != "Screenshot returned empty data (no active desktop?)." {
		t.Fatalf("empty screenshot = %q", resultText(t, result))
	}
	if _, err := os.Stat(filepath.Join(workDir, "empty.png")); !os.IsNotExist(err) {
		t.Fatalf("empty screenshot created a file: %v", err)
	}
}

func TestFilesystemMutationRequests(t *testing.T) {
	rpc := &filesystemRPC{rmResult: &sliverpb.Rm{}, mkdirResult: &sliverpb.Mkdir{Path: "/remote/new"}}
	client, _ := connectFilesystemClient(t, rpc, "")
	result := callInventoryTool(t, client, "sliver_rm", map[string]any{"session_id": "s1", "remote_path": "/remote/file"})
	if result.IsError || resultText(t, result) != "Removed /remote/file on session s1." || rpc.rmReq.Recursive || rpc.rmReq.Force {
		t.Fatalf("default rm result/request = %q / %#v", resultText(t, result), rpc.rmReq)
	}
	result = callInventoryTool(t, client, "sliver_rm", map[string]any{
		"session_id": "s1", "remote_path": "/remote/dir", "recursive": true, "force": true,
	})
	if result.IsError || !rpc.rmReq.Recursive || !rpc.rmReq.Force || rpc.rmReq.Path != "/remote/dir" {
		t.Fatalf("recursive rm result/request = %q / %#v", resultText(t, result), rpc.rmReq)
	}
	result = callInventoryTool(t, client, "sliver_mkdir", map[string]any{"session_id": "s1", "remote_path": "/remote/new"})
	if result.IsError || resultText(t, result) != "Created directory: /remote/new" || rpc.mkdirReq.Path != "/remote/new" || rpc.mkdirReq.Request.SessionID != "s1" {
		t.Fatalf("mkdir result/request = %q / %#v", resultText(t, result), rpc.mkdirReq)
	}
}

func TestFilesystemRPCErrors(t *testing.T) {
	localPath := binaryFixture(t, "upload.bin", []byte{1})
	tools := []struct {
		name string
		args map[string]any
		file string
	}{
		{"sliver_ls", map[string]any{"session_id": "s1"}, ""},
		{"sliver_cd", map[string]any{"session_id": "s1", "path": "/tmp"}, ""},
		{"sliver_pwd", map[string]any{"session_id": "s1"}, ""},
		{"sliver_upload", map[string]any{"session_id": "s1", "remote_path": "/tmp/file", "local_path": localPath}, ""},
		{"sliver_download", map[string]any{"session_id": "s1", "remote_path": "/remote/file", "save_to": "download-error.bin"}, "download-error.bin"},
		{"sliver_rm", map[string]any{"session_id": "s1", "remote_path": "/remote/file"}, ""},
		{"sliver_mkdir", map[string]any{"session_id": "s1", "remote_path": "/remote/new"}, ""},
		{"sliver_screenshot", map[string]any{"session_id": "s1", "save_to": "screenshot-error.bin"}, "screenshot-error.bin"},
	}
	for _, tool := range tools {
		for _, failure := range []struct {
			name        string
			responseErr string
			rpcErr      error
			want        string
		}{{"embedded", "implant denied", nil, "implant denied"}, {"transport", "", errors.New("rpc unavailable"), "rpc unavailable"}} {
			t.Run(tool.name+"/"+failure.name, func(t *testing.T) {
				workDir := t.TempDir()
				rpc := &filesystemRPC{responseErr: failure.responseErr, rpcErr: failure.rpcErr}
				client, _ := connectFilesystemClient(t, rpc, workDir)
				result := callInventoryTool(t, client, tool.name, tool.args)
				if !result.IsError || resultText(t, result) != failure.want {
					t.Fatalf("error result = %#v %q", result, resultText(t, result))
				}
				if tool.file != "" {
					if _, err := os.Stat(filepath.Join(workDir, tool.file)); !os.IsNotExist(err) {
						t.Fatalf("failed RPC created artifact: %v", err)
					}
				}
			})
		}
	}
}
