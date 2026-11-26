package mcpserver

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
)

type registryRPC struct {
	rpcpb.SliverRPCClient

	readResult   *sliverpb.RegistryRead
	readReq      *sliverpb.RegistryReadReq
	writeReq     *sliverpb.RegistryWriteReq
	createKeyReq *sliverpb.RegistryCreateKeyReq
	processes    []*commonpb.Process
	responseErr  string
	rpcErr       error
	calls        []string
}

func (f *registryRPC) response() *commonpb.Response {
	return &commonpb.Response{Err: f.responseErr}
}

func (f *registryRPC) RegistryRead(_ context.Context, req *sliverpb.RegistryReadReq, _ ...grpc.CallOption) (*sliverpb.RegistryRead, error) {
	f.readReq = req
	f.calls = append(f.calls, "registry_read")
	if f.readResult != nil {
		return f.readResult, f.rpcErr
	}
	return &sliverpb.RegistryRead{Value: "registry value", Response: f.response()}, f.rpcErr
}

func (f *registryRPC) RegistryWrite(_ context.Context, req *sliverpb.RegistryWriteReq, _ ...grpc.CallOption) (*sliverpb.RegistryWrite, error) {
	f.writeReq = req
	f.calls = append(f.calls, "registry_write")
	return &sliverpb.RegistryWrite{Response: f.response()}, f.rpcErr
}

func (f *registryRPC) RegistryCreateKey(_ context.Context, req *sliverpb.RegistryCreateKeyReq, _ ...grpc.CallOption) (*sliverpb.RegistryCreateKey, error) {
	f.createKeyReq = req
	f.calls = append(f.calls, "registry_create_key")
	return &sliverpb.RegistryCreateKey{Response: f.response()}, f.rpcErr
}

func (f *registryRPC) Ps(context.Context, *sliverpb.PsReq, ...grpc.CallOption) (*sliverpb.Ps, error) {
	f.calls = append(f.calls, "ps")
	return &sliverpb.Ps{Processes: f.processes, Response: &commonpb.Response{}}, f.rpcErr
}

func registryClient(t *testing.T, rpc *registryRPC) (*mcp.ClientSession, *inventoryBackend) {
	t.Helper()
	t.Setenv("SLIVER_OPSEC_MODE", "silent")
	backend := &inventoryBackend{rpc: rpc}
	return connectInventoryClient(t, backend, nil), backend
}

func TestRegistryReadWriteAndCreateKeyMapping(t *testing.T) {
	rpc := &registryRPC{readResult: &sliverpb.RegistryRead{Value: "enabled", Response: &commonpb.Response{}}}
	client, _ := registryClient(t, rpc)

	result := callInventoryTool(t, client, "sliver_registry_read", map[string]any{
		"session_id": "s1", "hive": "HKLM", "reg_path": `SOFTWARE\Example`, "key": "Mode", "hostname": "dc01.example",
	})
	output := decodeInventoryResult(t, result)
	if output["hive"] != "HKLM" || output["path"] != `SOFTWARE\Example` || output["key"] != "Mode" || output["value"] != "enabled" {
		t.Fatalf("registry read output = %#v", output)
	}
	if req := rpc.readReq; req.Hive != "HKLM" || req.Path != `SOFTWARE\Example` || req.Key != "Mode" || req.Hostname != "dc01.example" || req.Request.SessionID != "s1" {
		t.Fatalf("registry read request = %#v", req)
	}

	result = callInventoryTool(t, client, "sliver_registry_write", map[string]any{
		"session_id": "s1", "hive": "HKCU", "reg_path": `SOFTWARE\Example`, "key": "Message", "value": "hello",
	})
	if result.IsError || resultText(t, result) != `Registry value written: HKCU\SOFTWARE\Example\Message = hello` {
		t.Fatalf("registry write result = %q", resultText(t, result))
	}
	req := rpc.writeReq
	if req.Hive != "HKCU" || req.Path != `SOFTWARE\Example` || req.Key != "Message" || req.Hostname != "" || req.Request.SessionID != "s1" {
		t.Fatalf("registry write identity = %#v", req)
	}
	if req.Type != sliverpb.RegistryTypeString || req.StringValue != "hello" || len(req.ByteValue) != 0 || req.DWordValue != 0 || req.QWordValue != 0 {
		t.Fatalf("registry write must be REG_SZ string data = %#v", req)
	}

	result = callInventoryTool(t, client, "sliver_registry_create_key", map[string]any{
		"session_id": "s1", "hive": "HKLM", "reg_path": `SOFTWARE\Example\NewKey`, "hostname": "dc01.example",
	})
	if result.IsError || resultText(t, result) != `Registry key created: HKLM\SOFTWARE\Example\NewKey` {
		t.Fatalf("registry create result = %q", resultText(t, result))
	}
	if req := rpc.createKeyReq; req.Hive != "HKLM" || req.Path != `SOFTWARE\Example` || req.Key != "NewKey" || req.Hostname != "dc01.example" || req.Request.SessionID != "s1" {
		t.Fatalf("registry create request = %#v", req)
	}
}

func TestRegistryRejectsRequiredEmptyFieldsWithoutRPC(t *testing.T) {
	tests := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"read_session", "sliver_registry_read", map[string]any{"session_id": "", "hive": "HKLM", "reg_path": "Software", "key": "Value"}},
		{"read_hive", "sliver_registry_read", map[string]any{"session_id": "s1", "hive": "", "reg_path": "Software", "key": "Value"}},
		{"read_path", "sliver_registry_read", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "", "key": "Value"}},
		{"read_key", "sliver_registry_read", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "Software", "key": ""}},
		{"write_hive", "sliver_registry_write", map[string]any{"session_id": "s1", "hive": "", "reg_path": "Software", "key": "Value", "value": "data"}},
		{"write_path", "sliver_registry_write", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "", "key": "Value", "value": "data"}},
		{"write_key", "sliver_registry_write", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "Software", "key": "", "value": "data"}},
		{"create_path", "sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": ""}},
		{"create_root_only", "sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "NewKey"}},
		{"create_empty_parent", "sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": `\NewKey`}},
		{"create_blank_parent", "sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": `   \NewKey`}},
		{"create_trailing_separator", "sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": `SOFTWARE\Example\`}},
		{"create_blank_key", "sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": `SOFTWARE\Example\   `}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rpc := &registryRPC{}
			client, backend := registryClient(t, rpc)
			result := callInventoryTool(t, client, test.tool, test.args)
			if !result.IsError || backend.doCalls != 0 {
				t.Fatalf("validation result/calls = %q / %d", resultText(t, result), backend.doCalls)
			}
		})
	}
}

func TestRegistryEmbeddedAndTransportErrors(t *testing.T) {
	tools := []struct {
		name string
		args map[string]any
	}{
		{"sliver_registry_read", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "Software", "key": "Value"}},
		{"sliver_registry_write", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "Software", "key": "Value", "value": "data"}},
		{"sliver_registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": `Software\NewKey`}},
	}
	for _, tool := range tools {
		for _, failure := range []struct {
			name        string
			responseErr string
			rpcErr      error
			want        string
		}{{"embedded", "registry denied", nil, "registry denied"}, {"transport", "", errors.New("registry unavailable"), "registry unavailable"}} {
			t.Run(tool.name+"/"+failure.name, func(t *testing.T) {
				rpc := &registryRPC{responseErr: failure.responseErr, rpcErr: failure.rpcErr}
				client, _ := registryClient(t, rpc)
				result := callInventoryTool(t, client, tool.name, tool.args)
				if !result.IsError || resultText(t, result) != failure.want {
					t.Fatalf("error result = %q, want %q", resultText(t, result), failure.want)
				}
			})
		}
	}
}

func TestRegistryOPSECWarnAndBlockPrecedeWrites(t *testing.T) {
	tools := []struct {
		name     string
		writeCall string
		args     map[string]any
	}{
		{"sliver_registry_write", "registry_write", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": "Software", "key": "Value", "value": "data"}},
		{"sliver_registry_create_key", "registry_create_key", map[string]any{"session_id": "s1", "hive": "HKLM", "reg_path": `Software\NewKey`}},
	}
	for _, tool := range tools {
		for _, mode := range []string{"warn", "block"} {
			t.Run(tool.name+"/"+mode, func(t *testing.T) {
				rpc := &registryRPC{processes: []*commonpb.Process{{Executable: "CSFalconService.exe"}}}
				backend := &inventoryBackend{rpc: rpc}
				client := connectInventoryClient(t, backend, nil)
				t.Setenv("SLIVER_OPSEC_MODE", mode)
				result := callInventoryTool(t, client, tool.name, tool.args)
				text := resultText(t, result)
				wantCalls := []string{"ps", tool.writeCall}
				if mode == "block" {
					wantCalls = []string{"ps"}
				}
				if !reflect.DeepEqual(rpc.calls, wantCalls) || result.IsError != (mode == "block") {
					t.Fatalf("OPSEC calls/result = %v / %#v, want %v", rpc.calls, result, wantCalls)
				}
				if !strings.Contains(text, "CSFalconService.exe") || (mode == "block" && !strings.Contains(text, "OPSEC BLOCKED")) {
					t.Fatalf("OPSEC text = %q", text)
				}
			})
		}
	}
}
