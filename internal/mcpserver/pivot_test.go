package mcpserver

import (
	"context"
	"encoding/json"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
)

type pivotToolRPC struct {
	rpcpb.SliverRPCClient
	mu      sync.Mutex
	socks   []*pivotToolSocksStream
	tunnels []*pivotToolTunnelStream
}

func (r *pivotToolRPC) SocksProxy(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[sliverpb.SocksData, sliverpb.SocksData], error) {
	stream := &pivotToolSocksStream{ctx: ctx}
	r.mu.Lock()
	r.socks = append(r.socks, stream)
	r.mu.Unlock()
	return stream, nil
}

func (r *pivotToolRPC) TunnelData(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[sliverpb.TunnelData, sliverpb.TunnelData], error) {
	stream := &pivotToolTunnelStream{ctx: ctx}
	r.mu.Lock()
	r.tunnels = append(r.tunnels, stream)
	r.mu.Unlock()
	return stream, nil
}

type pivotToolSocksStream struct {
	grpc.BidiStreamingClient[sliverpb.SocksData, sliverpb.SocksData]
	ctx context.Context
}

func (s *pivotToolSocksStream) Send(*sliverpb.SocksData) error { return nil }
func (s *pivotToolSocksStream) Recv() (*sliverpb.SocksData, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}
func (s *pivotToolSocksStream) CloseSend() error { return nil }

type pivotToolTunnelStream struct {
	grpc.BidiStreamingClient[sliverpb.TunnelData, sliverpb.TunnelData]
	ctx context.Context
}

func (s *pivotToolTunnelStream) Send(*sliverpb.TunnelData) error { return nil }
func (s *pivotToolTunnelStream) Recv() (*sliverpb.TunnelData, error) {
	<-s.ctx.Done()
	return nil, s.ctx.Err()
}
func (s *pivotToolTunnelStream) CloseSend() error { return nil }

func decodePivotValue(t *testing.T, resultText string, value any) {
	t.Helper()
	if err := json.Unmarshal([]byte(resultText), value); err != nil {
		t.Fatalf("decode pivot result: %v\n%s", err, resultText)
	}
}

func TestPivotToolsStartListStopRemove(t *testing.T) {
	rpc := &pivotToolRPC{}
	backend := &inventoryBackend{rpc: rpc}
	client := connectInventoryClient(t, backend, nil)

	start := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_socks_start", map[string]any{
		"session_id": "session-a", "bind": "127.0.0.1:0", "username": "alice", "password": "secret",
	}))
	if start["socks_id"] == float64(0) || start["bind"] == "127.0.0.1:0" || start["session_id"] != "session-a" {
		t.Fatalf("SOCKS start = %#v", start)
	}
	if _, present := start["password"]; present {
		t.Fatal("SOCKS output exposed its password")
	}
	socksBind := start["bind"].(string)

	first := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_add", map[string]any{
		"session_id": "session-a", "bind": "127.0.0.1:0", "remote": "target.internal:8080",
	}))
	second := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_add", map[string]any{
		"session_id": "session-b", "bind": "127.0.0.1:0", "remote": "other.internal:443",
	}))
	if first["portfwd_id"] == float64(0) || first["bind"] == "127.0.0.1:0" || first["remote"] != "target.internal:8080" {
		t.Fatalf("first forward = %#v", first)
	}
	var filtered []map[string]any
	decodePivotValue(t, resultText(t, callInventoryTool(t, client, "sliver_portfwd_list", map[string]any{"session_id": "session-a"})), &filtered)
	if len(filtered) != 1 || filtered[0]["portfwd_id"] != first["portfwd_id"] {
		t.Fatalf("filtered forwards = %#v", filtered)
	}

	stop := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_socks_stop", map[string]any{"session_id": "session-a"}))
	if stop["count"] != float64(1) || stop["status"] != "stopped" {
		t.Fatalf("SOCKS stop = %#v", stop)
	}
	assertPivotListenerClosed(t, socksBind)
	if result := callInventoryTool(t, client, "sliver_socks_stop", map[string]any{"session_id": "session-a"}); !result.IsError {
		t.Fatal("second SOCKS stop was not idempotently reported as not found")
	}
	if result := callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"portfwd_id": second["portfwd_id"], "session_id": "wrong"}); !result.IsError {
		t.Fatal("wrong-session forward removal succeeded")
	}
	removed := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"portfwd_id": second["portfwd_id"], "session_id": "session-b"}))
	if removed["status"] != "removed" {
		t.Fatalf("remove result = %#v", removed)
	}
	assertPivotListenerClosed(t, second["bind"].(string))
	if result := callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"portfwd_id": second["portfwd_id"]}); !result.IsError {
		t.Fatal("second forward removal succeeded")
	}
}

func TestReconnectClosesOldPivotGenerationBeforeReconnectRPC(t *testing.T) {
	rpc := &pivotToolRPC{}
	backend := &inventoryBackend{rpc: rpc, version: &clientpb.Version{}}
	client := connectInventoryClient(t, backend, nil)
	socks := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_socks_start", map[string]any{"session_id": "session-a", "bind": "127.0.0.1:0"}))
	forward := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_add", map[string]any{"session_id": "session-a", "bind": "127.0.0.1:0", "remote": "target:80"}))

	reconnected := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_reconnect", nil))
	if reconnected["status"] != "reconnected" || backend.reconnectCall != 1 {
		t.Fatalf("reconnect = %#v, calls=%d", reconnected, backend.reconnectCall)
	}
	assertPivotListenerClosed(t, socks["bind"].(string))
	assertPivotListenerClosed(t, forward["bind"].(string))
	var forwards []map[string]any
	decodePivotValue(t, resultText(t, callInventoryTool(t, client, "sliver_portfwd_list", nil)), &forwards)
	if len(forwards) != 0 {
		t.Fatalf("old forwards survived reconnect: %#v", forwards)
	}
	rpc.mu.Lock()
	socksStream := rpc.socks[0]
	tunnelStream := rpc.tunnels[0]
	rpc.mu.Unlock()
	select {
	case <-socksStream.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("old SOCKS stream survived reconnect")
	}
	select {
	case <-tunnelStream.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("old tunnel stream survived reconnect")
	}
}

func TestServiceCloseOwnsPivotManager(t *testing.T) {
	rpc := &pivotToolRPC{}
	backend := &inventoryBackend{rpc: rpc}
	service := New(Options{Backend: backend, Version: "test"})
	if service.pivots == nil {
		t.Fatal("service did not construct its pivot manager")
	}
	info, err := service.pivots.StartSOCKS(context.Background(), "session-a", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if err = service.Close(); err != nil {
		t.Fatal(err)
	}
	assertPivotListenerClosed(t, info.Bind)
}

func assertPivotListenerClosed(t *testing.T, address string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("listener %s is still open", address)
	}
}
