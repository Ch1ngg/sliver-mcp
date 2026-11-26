package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
)

type inventoryRPC struct {
	rpcpb.SliverRPCClient

	version *clientpb.Version
	jobs    *clientpb.Jobs
	ops     *clientpb.Operators

	httpRequests   []*clientpb.HTTPListenerReq
	httpsRequests  []*clientpb.HTTPListenerReq
	dnsRequests    []*clientpb.DNSListenerReq
	killJobIDs     []uint32
	killRequests   []*sliverpb.KillReq
	renameRequests []*clientpb.RenameReq
}

func (f *inventoryRPC) GetVersion(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Version, error) {
	return f.version, nil
}
func (f *inventoryRPC) GetJobs(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Jobs, error) {
	return f.jobs, nil
}
func (f *inventoryRPC) GetOperators(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Operators, error) {
	return f.ops, nil
}
func (f *inventoryRPC) StartHTTPSListener(_ context.Context, req *clientpb.HTTPListenerReq, _ ...grpc.CallOption) (*clientpb.ListenerJob, error) {
	f.httpsRequests = append(f.httpsRequests, req)
	return &clientpb.ListenerJob{JobID: 41}, nil
}
func (f *inventoryRPC) StartHTTPListener(_ context.Context, req *clientpb.HTTPListenerReq, _ ...grpc.CallOption) (*clientpb.ListenerJob, error) {
	f.httpRequests = append(f.httpRequests, req)
	return &clientpb.ListenerJob{JobID: 42}, nil
}
func (f *inventoryRPC) StartDNSListener(_ context.Context, req *clientpb.DNSListenerReq, _ ...grpc.CallOption) (*clientpb.ListenerJob, error) {
	f.dnsRequests = append(f.dnsRequests, req)
	return &clientpb.ListenerJob{JobID: 43}, nil
}
func (f *inventoryRPC) KillJob(_ context.Context, req *clientpb.KillJobReq, _ ...grpc.CallOption) (*clientpb.KillJob, error) {
	f.killJobIDs = append(f.killJobIDs, req.ID)
	return &clientpb.KillJob{ID: req.ID, Success: true}, nil
}
func (f *inventoryRPC) Kill(_ context.Context, req *sliverpb.KillReq, _ ...grpc.CallOption) (*commonpb.Empty, error) {
	f.killRequests = append(f.killRequests, req)
	return &commonpb.Empty{}, nil
}
func (f *inventoryRPC) Rename(_ context.Context, req *clientpb.RenameReq, _ ...grpc.CallOption) (*commonpb.Empty, error) {
	f.renameRequests = append(f.renameRequests, req)
	return &commonpb.Empty{}, nil
}

type inventoryBackend struct {
	rpc           rpcpb.SliverRPCClient
	version       *clientpb.Version
	doErr         error
	reconnectErr  error
	reconnectCall int
	doCalls       int
}

func (b *inventoryBackend) Do(ctx context.Context, fn func(context.Context, rpcpb.SliverRPCClient) error) error {
	b.doCalls++
	if b.doErr != nil {
		return b.doErr
	}
	return fn(ctx, b.rpc)
}
func (b *inventoryBackend) Reconnect(context.Context) (*clientpb.Version, error) {
	b.reconnectCall++
	return b.version, b.reconnectErr
}
func (*inventoryBackend) Close() error { return nil }

func connectInventoryClient(t *testing.T, backend *inventoryBackend, store *state.Store) *mcp.ClientSession {
	t.Helper()
	return connectInventoryClientWithWorkDir(t, backend, store, t.TempDir())
}

func connectInventoryClientWithWorkDir(t *testing.T, backend *inventoryBackend, store *state.Store, workDir string) *mcp.ClientSession {
	t.Helper()
	service := New(Options{Backend: backend, State: store, WorkDir: workDir, Version: "test"})
	serverTransport, clientTransport := mcp.NewInMemoryTransports()
	serverSession, err := service.Server.Connect(context.Background(), serverTransport, nil)
	if err != nil {
		t.Fatalf("connect server: %v", err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "test"}, nil)
	clientSession, err := client.Connect(context.Background(), clientTransport, nil)
	if err != nil {
		t.Fatalf("connect client: %v", err)
	}
	t.Cleanup(func() {
		_ = clientSession.Close()
		_ = serverSession.Close()
		_ = service.Close()
	})
	return clientSession
}

func callInventoryTool(t *testing.T, client *mcp.ClientSession, name string, arguments map[string]any) *mcp.CallToolResult {
	t.Helper()
	result, err := client.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: arguments})
	if err != nil {
		t.Fatalf("CallTool(%s): %v", name, err)
	}
	return result
}

func decodeInventoryResult(t *testing.T, result *mcp.CallToolResult) map[string]any {
	t.Helper()
	if result.IsError {
		t.Fatalf("unexpected tool error: %s", resultText(t, result))
	}
	var value map[string]any
	if err := json.Unmarshal([]byte(resultText(t, result)), &value); err != nil {
		t.Fatalf("decode result: %v\n%s", err, resultText(t, result))
	}
	return value
}

func TestConnectionRegistersCoreTools(t *testing.T) {
	backend := &inventoryBackend{rpc: &inventoryRPC{}}
	client := connectInventoryClient(t, backend, nil)
	tools, err := client.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	var names []string
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	want := []string{
		"sliver_status", "sliver_reconnect", "sliver_jobs",
		"sliver_start_https_listener", "sliver_start_http_listener", "sliver_start_dns_listener",
		"sliver_stop_job", "sliver_operators", "sliver_sessions", "sliver_session_info",
		"sliver_beacons", "sliver_kill_session", "sliver_kill_beacon",
		"sliver_rename_session", "sliver_rename_beacon",
		"sliver_generate", "sliver_regenerate_implant", "sliver_implant_builds",
		"sliver_encrypt_shellcode", "sliver_build_loaders", "sliver_evasion_pipeline", "sliver_preflight_defender",
		"sliver_execute", "sliver_execute_assembly", "sliver_execute_shellcode", "sliver_sideload",
		"sliver_get_system", "sliver_make_token", "sliver_run_as", "sliver_impersonate",
		"sliver_revert_to_self", "sliver_migrate", "sliver_terminate_process", "sliver_process_dump",
		"sliver_ls", "sliver_cd", "sliver_pwd", "sliver_upload", "sliver_download",
		"sliver_rm", "sliver_mkdir", "sliver_screenshot", "sliver_ps", "sliver_netstat", "sliver_ifconfig",
		"sliver_registry_read", "sliver_registry_write", "sliver_registry_create_key",
		"sliver_start_service", "sliver_stop_service", "sliver_remove_service",
		"sliver_get_env", "sliver_set_env", "sliver_website_add", "sliver_websites",
		"sliver_socks_start", "sliver_socks_stop", "sliver_portfwd_add", "sliver_portfwd_list", "sliver_portfwd_rm",
		"sliver_state_add_target", "sliver_state_targets", "sliver_state_auto_discover",
		"sliver_state_add_cred", "sliver_state_creds", "sliver_state_add_finding",
		"sliver_state_findings", "sliver_state_log_access", "sliver_state_summary",
		"sliver_state_export", "sliver_state_add_pivot",
		"sliver_discovery", "sliver_lateral_check", "sliver_collect_evidence", "sliver_opsec_check",
		"sliver_cleanup_target", "sliver_full_cleanup",
	}
	if len(names) != len(want) {
		t.Fatalf("registered tools = %v, want exactly %d core tools", names, len(want))
	}
	for _, name := range want {
		found := false
		for _, got := range names {
			found = found || got == name
		}
		if !found {
			t.Errorf("missing tool %s in %v", name, names)
		}
	}
	for _, name := range names {
		if name == "sliver_help" {
			t.Fatal("sliver_help must not be registered before Task 10")
		}
	}
}

func TestConnectionStatus179FormattingAndReconnect(t *testing.T) {
	version := &clientpb.Version{Major: 1, Minor: 7, Patch: 9, Commit: "abc123", Dirty: true, CompiledAt: 1700000000, OS: "linux", Arch: "amd64"}
	backend := &inventoryBackend{rpc: &inventoryRPC{version: version}, version: version}
	client := connectInventoryClient(t, backend, nil)
	status := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_status", nil))
	if status["connected"] != true || status["version"] != "1.7.9" || status["commit"] != "abc123" || status["dirty"] != true || status["compiled_at"] != "2023-11-14 22:13:20 UTC" || status["os"] != "linux" || status["arch"] != "amd64" {
		t.Fatalf("unexpected status: %#v", status)
	}
	reconnected := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_reconnect", nil))
	if reconnected["status"] != "reconnected" || reconnected["version"] != "1.7.9" || backend.reconnectCall != 1 {
		t.Fatalf("unexpected reconnect: %#v, calls=%d", reconnected, backend.reconnectCall)
	}
}

func TestConnectionStatusRPCFailureIsDisconnectedJSON(t *testing.T) {
	backend := &inventoryBackend{rpc: &inventoryRPC{}, doErr: errors.New("rpc unavailable")}
	client := connectInventoryClient(t, backend, nil)
	result := callInventoryTool(t, client, "sliver_status", nil)
	if result.IsError {
		t.Fatal("status connectivity report should not be an MCP tool error")
	}
	status := decodeInventoryResult(t, result)
	if status["connected"] != false || status["error"] != "rpc unavailable" {
		t.Fatalf("unexpected disconnected status: %#v", status)
	}
}

func TestListenerRequestFieldsAndDefaults(t *testing.T) {
	rpc := &inventoryRPC{}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)

	https := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_start_https_listener", map[string]any{"lhost": "10.0.0.1", "lport": 8443}))
	if len(rpc.httpsRequests) != 1 || !reflect.DeepEqual(rpc.httpsRequests[0], &clientpb.HTTPListenerReq{Host: "10.0.0.1", Port: 8443, Secure: true}) || https["job_id"] != float64(41) {
		t.Fatalf("HTTPS request/job = %#v / %#v", rpc.httpsRequests, https)
	}
	httpResult := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_start_http_listener", map[string]any{"lhost": "0.0.0.0"}))
	if len(rpc.httpRequests) != 1 || !reflect.DeepEqual(rpc.httpRequests[0], &clientpb.HTTPListenerReq{Host: "0.0.0.0", Port: 80, Secure: false}) || httpResult["lport"] != float64(80) {
		t.Fatalf("HTTP default request/result = %#v / %#v", rpc.httpRequests, httpResult)
	}
	dns := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_start_dns_listener", map[string]any{"domains": " c2.example.com, ,alt.example.com "}))
	if len(rpc.dnsRequests) != 1 || !reflect.DeepEqual(rpc.dnsRequests[0], &clientpb.DNSListenerReq{Domains: []string{"c2.example.com", "alt.example.com"}, Host: "0.0.0.0", Port: 53}) {
		t.Fatalf("DNS request = %#v", rpc.dnsRequests)
	}
	if got := dns["domains"]; !reflect.DeepEqual(got, []any{"c2.example.com", "alt.example.com"}) {
		t.Fatalf("DNS domains = %#v", got)
	}
}

func TestListenerStopJobUsesNumericID(t *testing.T) {
	rpc := &inventoryRPC{}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	result := callInventoryTool(t, client, "sliver_stop_job", map[string]any{"job_id": 73})
	if result.IsError || resultText(t, result) != "Job 73 stopped." || !reflect.DeepEqual(rpc.killJobIDs, []uint32{73}) {
		t.Fatalf("stop job result/requests = %q / %v", resultText(t, result), rpc.killJobIDs)
	}
}

func TestConnectionJobsAndOperators(t *testing.T) {
	rpc := &inventoryRPC{
		jobs: &clientpb.Jobs{Active: []*clientpb.Job{{ID: 8, Name: "https", Protocol: "tcp", Port: 443, Description: "listener"}}},
		ops:  &clientpb.Operators{Operators: []*clientpb.Operator{{Name: "alice", Online: true}}},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	jobs := resultText(t, callInventoryTool(t, client, "sliver_jobs", nil))
	if !strings.Contains(jobs, `"description": "listener"`) || !strings.Contains(jobs, `"id": 8`) {
		t.Fatalf("jobs = %s", jobs)
	}
	operators := resultText(t, callInventoryTool(t, client, "sliver_operators", nil))
	if !strings.Contains(operators, `"name": "alice"`) || !strings.Contains(operators, `"online": true`) {
		t.Fatalf("operators = %s", operators)
	}
}
