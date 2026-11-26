package mcpserver

import (
	"context"
	"encoding/json"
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

type servicesRPC struct {
	rpcpb.SliverRPCClient

	startReq  *sliverpb.StartServiceReq
	stopReq   *sliverpb.StopServiceReq
	removeReq *sliverpb.RemoveServiceReq
	getEnvReq *sliverpb.EnvReq
	setEnvReq *sliverpb.SetEnvReq
	envResult *sliverpb.EnvInfo
	processes []*commonpb.Process

	responseErr string
	rpcErr      error
	calls       []string
}

func (f *servicesRPC) response() *commonpb.Response {
	return &commonpb.Response{Err: f.responseErr}
}

func (f *servicesRPC) StartService(_ context.Context, req *sliverpb.StartServiceReq, _ ...grpc.CallOption) (*sliverpb.ServiceInfo, error) {
	f.startReq = req
	f.calls = append(f.calls, "start_service")
	return &sliverpb.ServiceInfo{Response: f.response()}, f.rpcErr
}

func (f *servicesRPC) StopService(_ context.Context, req *sliverpb.StopServiceReq, _ ...grpc.CallOption) (*sliverpb.ServiceInfo, error) {
	f.stopReq = req
	f.calls = append(f.calls, "stop_service")
	return &sliverpb.ServiceInfo{Response: f.response()}, f.rpcErr
}

func (f *servicesRPC) RemoveService(_ context.Context, req *sliverpb.RemoveServiceReq, _ ...grpc.CallOption) (*sliverpb.ServiceInfo, error) {
	f.removeReq = req
	f.calls = append(f.calls, "remove_service")
	return &sliverpb.ServiceInfo{Response: f.response()}, f.rpcErr
}

func (f *servicesRPC) GetEnv(_ context.Context, req *sliverpb.EnvReq, _ ...grpc.CallOption) (*sliverpb.EnvInfo, error) {
	f.getEnvReq = req
	f.calls = append(f.calls, "get_env")
	if f.envResult != nil {
		return f.envResult, f.rpcErr
	}
	return &sliverpb.EnvInfo{Variables: []*commonpb.EnvVar{{Key: "PATH", Value: `C:\Windows`}, {Key: "EMPTY", Value: ""}}, Response: f.response()}, f.rpcErr
}

func (f *servicesRPC) SetEnv(_ context.Context, req *sliverpb.SetEnvReq, _ ...grpc.CallOption) (*sliverpb.SetEnv, error) {
	f.setEnvReq = req
	f.calls = append(f.calls, "set_env")
	return &sliverpb.SetEnv{Response: f.response()}, f.rpcErr
}

func (f *servicesRPC) Ps(context.Context, *sliverpb.PsReq, ...grpc.CallOption) (*sliverpb.Ps, error) {
	f.calls = append(f.calls, "ps")
	return &sliverpb.Ps{Processes: f.processes, Response: &commonpb.Response{}}, f.rpcErr
}

func servicesClient(t *testing.T, rpc *servicesRPC) (*mcp.ClientSession, *inventoryBackend) {
	t.Helper()
	t.Setenv("SLIVER_OPSEC_MODE", "silent")
	backend := &inventoryBackend{rpc: rpc}
	return connectInventoryClient(t, backend, nil), backend
}

func TestServiceRequestsByName(t *testing.T) {
	rpc := &servicesRPC{}
	client, _ := servicesClient(t, rpc)

	result := callInventoryTool(t, client, "sliver_start_service", map[string]any{
		"session_id": "s1", "name": "ExampleSvc", "exe": `C:\Service\svc.exe`, "hostname": "dc01.example",
	})
	if result.IsError || resultText(t, result) != "Service 'ExampleSvc' started on session s1." {
		t.Fatalf("start service result = %q", resultText(t, result))
	}
	if req := rpc.startReq; req == nil || req.ServiceName != "ExampleSvc" || req.BinPath != `C:\Service\svc.exe` || req.Hostname != "dc01.example" || req.Request.SessionID != "s1" || req.ServiceDescription != "" || req.Arguments != "" {
		t.Fatalf("start service request = %#v", req)
	}

	result = callInventoryTool(t, client, "sliver_stop_service", map[string]any{"session_id": "s1", "name": "ExampleSvc"})
	if result.IsError || resultText(t, result) != "Service 'ExampleSvc' stopped on session s1." {
		t.Fatalf("stop service result = %q", resultText(t, result))
	}
	if req := rpc.stopReq; req == nil || req.ServiceInfo == nil || req.ServiceInfo.ServiceName != "ExampleSvc" || req.ServiceInfo.Hostname != "" || req.Request.SessionID != "s1" {
		t.Fatalf("stop service request = %#v", req)
	}

	result = callInventoryTool(t, client, "sliver_remove_service", map[string]any{"session_id": "s1", "name": "ExampleSvc"})
	if result.IsError || resultText(t, result) != "Service 'ExampleSvc' removed from session s1." {
		t.Fatalf("remove service result = %q", resultText(t, result))
	}
	if req := rpc.removeReq; req == nil || req.ServiceInfo == nil || req.ServiceInfo.ServiceName != "ExampleSvc" || req.ServiceInfo.Hostname != "" || req.Request.SessionID != "s1" {
		t.Fatalf("remove service request = %#v", req)
	}
}

func TestEnvironmentGetAllAndSetEmptyValue(t *testing.T) {
	rpc := &servicesRPC{}
	client, _ := servicesClient(t, rpc)

	result := callInventoryTool(t, client, "sliver_get_env", map[string]any{"session_id": "s1", "name": "PATH"})
	if result.IsError || rpc.getEnvReq.Name != "PATH" || rpc.getEnvReq.Request.SessionID != "s1" {
		t.Fatalf("get env result/request = %q / %#v", resultText(t, result), rpc.getEnvReq)
	}
	var rows []map[string]string
	if err := json.Unmarshal([]byte(resultText(t, result)), &rows); err != nil {
		t.Fatalf("environment JSON: %v", err)
	}
	if !reflect.DeepEqual(rows, []map[string]string{{"key": "PATH", "value": `C:\Windows`}, {"key": "EMPTY", "value": ""}}) {
		t.Fatalf("environment rows = %#v", rows)
	}

	result = callInventoryTool(t, client, "sliver_get_env", map[string]any{"session_id": "s1"})
	if result.IsError || rpc.getEnvReq.Name != "" {
		t.Fatalf("get all env result/request = %q / %#v", resultText(t, result), rpc.getEnvReq)
	}

	result = callInventoryTool(t, client, "sliver_set_env", map[string]any{"session_id": "s1", "name": "EMPTY", "value": ""})
	if result.IsError || resultText(t, result) != "Environment variable set: EMPTY=" {
		t.Fatalf("set empty env result = %q", resultText(t, result))
	}
	if req := rpc.setEnvReq; req == nil || req.Variable == nil || req.Variable.Key != "EMPTY" || req.Variable.Value != "" || req.Request.SessionID != "s1" {
		t.Fatalf("set env request = %#v", req)
	}
}

func TestEnvironmentEmptyResult(t *testing.T) {
	rpc := &servicesRPC{envResult: &sliverpb.EnvInfo{Response: &commonpb.Response{}}}
	client, _ := servicesClient(t, rpc)
	result := callInventoryTool(t, client, "sliver_get_env", map[string]any{"session_id": "s1"})
	if result.IsError || resultText(t, result) != "No environment variables returned for ''." {
		t.Fatalf("empty environment result = %q", resultText(t, result))
	}
}

func TestServicesAndEnvironmentRejectRequiredEmptyFieldsWithoutRPC(t *testing.T) {
	tests := []struct {
		name string
		tool string
		args map[string]any
	}{
		{"start_session", "sliver_start_service", map[string]any{"session_id": "", "name": "svc", "exe": "svc.exe"}},
		{"start_name", "sliver_start_service", map[string]any{"session_id": "s1", "name": "", "exe": "svc.exe"}},
		{"start_exe", "sliver_start_service", map[string]any{"session_id": "s1", "name": "svc", "exe": ""}},
		{"stop_name", "sliver_stop_service", map[string]any{"session_id": "s1", "name": ""}},
		{"remove_name", "sliver_remove_service", map[string]any{"session_id": "s1", "name": ""}},
		{"get_session", "sliver_get_env", map[string]any{"session_id": ""}},
		{"set_name", "sliver_set_env", map[string]any{"session_id": "s1", "name": "", "value": "data"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rpc := &servicesRPC{}
			client, backend := servicesClient(t, rpc)
			result := callInventoryTool(t, client, test.tool, test.args)
			if !result.IsError || backend.doCalls != 0 {
				t.Fatalf("validation result/calls = %q / %d", resultText(t, result), backend.doCalls)
			}
		})
	}
}

func TestServicesAndEnvironmentEmbeddedErrors(t *testing.T) {
	tools := []struct {
		name string
		args map[string]any
	}{
		{"sliver_start_service", map[string]any{"session_id": "s1", "name": "svc", "exe": "svc.exe"}},
		{"sliver_stop_service", map[string]any{"session_id": "s1", "name": "svc"}},
		{"sliver_remove_service", map[string]any{"session_id": "s1", "name": "svc"}},
		{"sliver_get_env", map[string]any{"session_id": "s1"}},
		{"sliver_set_env", map[string]any{"session_id": "s1", "name": "NAME", "value": "data"}},
	}
	for _, tool := range tools {
		for _, failure := range []struct {
			name        string
			responseErr string
			rpcErr      error
			want        string
		}{{"embedded", "operation denied", nil, "operation denied"}, {"transport", "", errors.New("service unavailable"), "service unavailable"}} {
			t.Run(tool.name+"/"+failure.name, func(t *testing.T) {
				rpc := &servicesRPC{responseErr: failure.responseErr, rpcErr: failure.rpcErr}
				client, _ := servicesClient(t, rpc)
				result := callInventoryTool(t, client, tool.name, tool.args)
				if !result.IsError || resultText(t, result) != failure.want {
					t.Fatalf("error result = %q, want %q", resultText(t, result), failure.want)
				}
			})
		}
	}
}

func TestStartServiceOPSECWarnAndBlockPrecedeWrite(t *testing.T) {
	for _, mode := range []string{"warn", "block"} {
		t.Run(mode, func(t *testing.T) {
			rpc := &servicesRPC{processes: []*commonpb.Process{{Executable: "CSFalconService.exe"}}}
			client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
			t.Setenv("SLIVER_OPSEC_MODE", mode)
			result := callInventoryTool(t, client, "sliver_start_service", map[string]any{"session_id": "s1", "name": "svc", "exe": "svc.exe"})
			wantCalls := []string{"ps", "start_service"}
			if mode == "block" {
				wantCalls = []string{"ps"}
			}
			if !reflect.DeepEqual(rpc.calls, wantCalls) || result.IsError != (mode == "block") {
				t.Fatalf("OPSEC calls/result = %v / %#v, want %v", rpc.calls, result, wantCalls)
			}
			text := resultText(t, result)
			if !strings.Contains(text, "CSFalconService.exe") || (mode == "block" && !strings.Contains(text, "OPSEC BLOCKED")) {
				t.Fatalf("OPSEC text = %q", text)
			}
		})
	}
}
