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
	mu          sync.Mutex
	socks       []*pivotToolSocksStream
	tunnels     []*pivotToolTunnelStream
	socksOpened chan struct{}
}

func (r *pivotToolRPC) SocksProxy(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[sliverpb.SocksData, sliverpb.SocksData], error) {
	stream := &pivotToolSocksStream{ctx: ctx}
	r.mu.Lock()
	r.socks = append(r.socks, stream)
	r.mu.Unlock()
	if r.socksOpened != nil {
		r.socksOpened <- struct{}{}
	}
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

	if result := callInventoryTool(t, client, "sliver_socks_start", map[string]any{"session_id": "session-a", "bind": "127.0.0.1:0"}); !result.IsError {
		t.Fatal("SOCKS tool accepted a non-reference custom bind schema")
	}
	start := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_socks_start", map[string]any{
		"session_id": "session-a",
	}))
	if start["socks_id"] == float64(0) || start["bind"] != "127.0.0.1:1081" || start["session_id"] != "session-a" {
		t.Fatalf("SOCKS start = %#v", start)
	}
	socksBind := start["bind"].(string)

	first := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_add", map[string]any{
		"session_id": "session-a", "remote_host": "target.internal", "remote_port": 8080,
	}))
	second := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_add", map[string]any{
		"session_id": "session-b", "bind_host": "127.0.0.1", "bind_port": 0,
		"remote_host": "other.internal", "remote_port": 443,
	}))
	if first["port_fwd_id"] == float64(0) || first["bind"] == "127.0.0.1:0" || first["remote"] != "target.internal:8080" {
		t.Fatalf("first forward = %#v", first)
	}
	var filtered []map[string]any
	decodePivotValue(t, resultText(t, callInventoryTool(t, client, "sliver_portfwd_list", map[string]any{"session_id": "session-a"})), &filtered)
	if len(filtered) != 1 || filtered[0]["port_fwd_id"] != first["port_fwd_id"] {
		t.Fatalf("filtered forwards = %#v", filtered)
	}
	if result := callInventoryTool(t, client, "sliver_portfwd_list", nil); !result.IsError {
		t.Fatal("port-forward list accepted a missing session_id")
	}

	stop := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_socks_stop", map[string]any{"session_id": "session-a"}))
	if stop["count"] != float64(1) || stop["status"] != "stopped" {
		t.Fatalf("SOCKS stop = %#v", stop)
	}
	assertPivotListenerClosed(t, socksBind)
	if result := callInventoryTool(t, client, "sliver_socks_stop", map[string]any{"session_id": "session-a"}); !result.IsError {
		t.Fatal("second SOCKS stop was not idempotently reported as not found")
	}
	removedFirst := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{
		"port_fwd_id": first["port_fwd_id"], "session_id": "session-a",
	}))
	if removedFirst["status"] != "removed" {
		t.Fatalf("add-list-rm result = %#v", removedFirst)
	}
	assertPivotListenerClosed(t, first["bind"].(string))
	if result := callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"port_fwd_id": second["port_fwd_id"], "session_id": "wrong"}); !result.IsError {
		t.Fatal("wrong-session forward removal succeeded")
	}
	if result := callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"port_fwd_id": second["port_fwd_id"]}); !result.IsError {
		t.Fatal("port-forward removal accepted a missing session_id")
	}
	removed := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"port_fwd_id": second["port_fwd_id"], "session_id": "session-b"}))
	if removed["status"] != "removed" {
		t.Fatalf("remove result = %#v", removed)
	}
	assertPivotListenerClosed(t, second["bind"].(string))
	if result := callInventoryTool(t, client, "sliver_portfwd_rm", map[string]any{"port_fwd_id": second["port_fwd_id"], "session_id": "session-b"}); !result.IsError {
		t.Fatal("second forward removal succeeded")
	}
}

func TestReconnectClosesOldPivotGenerationBeforeReconnectRPC(t *testing.T) {
	rpc := &pivotToolRPC{}
	backend := &inventoryBackend{rpc: rpc, version: &clientpb.Version{}}
	client := connectInventoryClient(t, backend, nil)
	socks := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_socks_start", map[string]any{"session_id": "session-a"}))
	forward := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_portfwd_add", map[string]any{"session_id": "session-a", "remote_host": "target", "remote_port": 80}))

	reconnected := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_reconnect", nil))
	if reconnected["status"] != "reconnected" || backend.reconnectCall != 1 {
		t.Fatalf("reconnect = %#v, calls=%d", reconnected, backend.reconnectCall)
	}
	assertPivotListenerClosed(t, socks["bind"].(string))
	assertPivotListenerClosed(t, forward["bind"].(string))
	var forwards []map[string]any
	decodePivotValue(t, resultText(t, callInventoryTool(t, client, "sliver_portfwd_list", map[string]any{"session_id": "session-a"})), &forwards)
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

type blockingReconnectBackend struct {
	mu      sync.Mutex
	rpc     rpcpb.SliverRPCClient
	newRPC  rpcpb.SliverRPCClient
	entered chan struct{}
	release chan struct{}
}

func (b *blockingReconnectBackend) Do(ctx context.Context, fn func(context.Context, rpcpb.SliverRPCClient) error) error {
	b.mu.Lock()
	rpc := b.rpc
	b.mu.Unlock()
	return fn(ctx, rpc)
}

func (b *blockingReconnectBackend) Reconnect(context.Context) (*clientpb.Version, error) {
	close(b.entered)
	<-b.release
	b.mu.Lock()
	b.rpc = b.newRPC
	b.mu.Unlock()
	return &clientpb.Version{}, nil
}

func (*blockingReconnectBackend) Close() error { return nil }

func TestReconnectAndPivotStartShareOperationCriticalSection(t *testing.T) {
	oldRPC := &pivotToolRPC{socksOpened: make(chan struct{}, 4)}
	newRPC := &pivotToolRPC{socksOpened: make(chan struct{}, 4)}
	backend := &blockingReconnectBackend{
		rpc: oldRPC, newRPC: newRPC, entered: make(chan struct{}), release: make(chan struct{}),
	}
	service := New(Options{Backend: backend, Version: "test"})
	defer service.Close()
	var releaseOnce sync.Once
	release := func() { releaseOnce.Do(func() { close(backend.release) }) }
	defer release()
	if _, err := service.pivots.StartSOCKS(context.Background(), "old", "127.0.0.1:0", "", ""); err != nil {
		t.Fatal(err)
	}
	<-oldRPC.socksOpened

	reconnectDone := make(chan bool, 1)
	go func() {
		result, _, err := service.reconnect(context.Background(), nil, emptyInput{})
		reconnectDone <- err == nil && result != nil && !result.IsError
	}()
	<-backend.entered
	startDone := make(chan bool, 1)
	go func() {
		result, _, err := service.socksStart(context.Background(), nil, socksStartInput{SessionID: "new"})
		startDone <- err == nil && result != nil && !result.IsError
	}()

	select {
	case <-oldRPC.socksOpened:
		t.Fatal("concurrent start opened a stream on the old RPC during reconnect")
	case <-newRPC.socksOpened:
		t.Fatal("concurrent start opened a stream before reconnect completed")
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case ok := <-reconnectDone:
		if !ok {
			t.Fatal("reconnect tool failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("reconnect did not finish")
	}
	select {
	case ok := <-startDone:
		if !ok {
			t.Fatal("concurrent SOCKS start failed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("SOCKS start remained blocked after reconnect")
	}
	select {
	case <-newRPC.socksOpened:
	case <-time.After(time.Second):
		t.Fatal("new SOCKS stream did not come from the replacement RPC")
	}
	oldRPC.mu.Lock()
	oldStreams := len(oldRPC.socks)
	oldRPC.mu.Unlock()
	if oldStreams != 1 {
		t.Fatalf("old RPC streams = %d, want only the pre-reconnect stream", oldStreams)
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
