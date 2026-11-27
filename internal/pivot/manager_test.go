package pivot

import (
	"context"
	"errors"
	"io"
	"net"
	"reflect"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
	"google.golang.org/protobuf/proto"
)

type testBackend struct {
	rpc *testRPC
}

func (b *testBackend) Do(ctx context.Context, fn func(context.Context, rpcpb.SliverRPCClient) error) error {
	return fn(ctx, b.rpc)
}

type testRPC struct {
	rpcpb.SliverRPCClient

	mu sync.Mutex

	socksErr        error
	tunnelErr       error
	createSockErr   error
	createTunnelErr error
	portfwdErr      error
	portfwdResponse *commonpb.Response

	socksStreams    []*testSocksStream
	tunnelStreams   []*testTunnelStream
	createSocksIDs  []uint64
	createTunnelIDs []uint64
	closedSocks     []uint64
	closedTunnels   []uint64
	portfwdRequests []*sliverpb.PortfwdReq
	nextTunnel      uint64

	blockCreateTunnel    bool
	createTunnelStarted  chan struct{}
	createTunnelCanceled chan struct{}
	closeTunnelCalled    chan struct{}
}

func newTestRPC() *testRPC { return &testRPC{nextTunnel: 100} }

func (r *testRPC) SocksProxy(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[sliverpb.SocksData, sliverpb.SocksData], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.socksErr != nil {
		return nil, r.socksErr
	}
	stream := newTestSocksStream(ctx)
	r.socksStreams = append(r.socksStreams, stream)
	return stream, nil
}

func (r *testRPC) TunnelData(ctx context.Context, _ ...grpc.CallOption) (grpc.BidiStreamingClient[sliverpb.TunnelData, sliverpb.TunnelData], error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.tunnelErr != nil {
		return nil, r.tunnelErr
	}
	stream := newTestTunnelStream(ctx)
	r.tunnelStreams = append(r.tunnelStreams, stream)
	return stream, nil
}

func (r *testRPC) CreateSocks(_ context.Context, req *sliverpb.Socks, _ ...grpc.CallOption) (*sliverpb.Socks, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.createSockErr != nil {
		return nil, r.createSockErr
	}
	r.nextTunnel++
	r.createSocksIDs = append(r.createSocksIDs, r.nextTunnel)
	return &sliverpb.Socks{TunnelID: r.nextTunnel, SessionID: req.SessionID}, nil
}

func (r *testRPC) CloseSocks(_ context.Context, req *sliverpb.Socks, _ ...grpc.CallOption) (*commonpb.Empty, error) {
	r.mu.Lock()
	r.closedSocks = append(r.closedSocks, req.TunnelID)
	r.mu.Unlock()
	return &commonpb.Empty{}, nil
}

func (r *testRPC) CreateTunnel(ctx context.Context, req *sliverpb.Tunnel, _ ...grpc.CallOption) (*sliverpb.Tunnel, error) {
	r.mu.Lock()
	blocked := r.blockCreateTunnel
	started := r.createTunnelStarted
	canceled := r.createTunnelCanceled
	r.mu.Unlock()
	if blocked {
		if started != nil {
			close(started)
		}
		<-ctx.Done()
		if canceled != nil {
			close(canceled)
		}
		return nil, ctx.Err()
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	if r.createTunnelErr != nil {
		return nil, r.createTunnelErr
	}
	r.nextTunnel++
	r.createTunnelIDs = append(r.createTunnelIDs, r.nextTunnel)
	return &sliverpb.Tunnel{TunnelID: r.nextTunnel, SessionID: req.SessionID}, nil
}

func (r *testRPC) CloseTunnel(_ context.Context, req *sliverpb.Tunnel, _ ...grpc.CallOption) (*commonpb.Empty, error) {
	r.mu.Lock()
	r.closedTunnels = append(r.closedTunnels, req.TunnelID)
	called := r.closeTunnelCalled
	r.mu.Unlock()
	if called != nil {
		called <- struct{}{}
	}
	return &commonpb.Empty{}, nil
}

func (r *testRPC) Portfwd(_ context.Context, req *sliverpb.PortfwdReq, _ ...grpc.CallOption) (*sliverpb.Portfwd, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.portfwdRequests = append(r.portfwdRequests, proto.Clone(req).(*sliverpb.PortfwdReq))
	return &sliverpb.Portfwd{TunnelID: req.TunnelID, Response: r.portfwdResponse}, r.portfwdErr
}

func (r *testRPC) socksStream(t *testing.T, index int) *testSocksStream {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.socksStreams) <= index {
		t.Fatalf("SOCKS streams = %d, want index %d", len(r.socksStreams), index)
	}
	return r.socksStreams[index]
}

func (r *testRPC) tunnelStream(t *testing.T, index int) *testTunnelStream {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.tunnelStreams) <= index {
		t.Fatalf("tunnel streams = %d, want index %d", len(r.tunnelStreams), index)
	}
	return r.tunnelStreams[index]
}

type testSocksStream struct {
	grpc.BidiStreamingClient[sliverpb.SocksData, sliverpb.SocksData]
	ctx           context.Context
	sent          chan *sliverpb.SocksData
	recv          chan *sliverpb.SocksData
	closeSendOnce sync.Once
	closedSend    chan struct{}
}

func newTestSocksStream(ctx context.Context) *testSocksStream {
	return &testSocksStream{ctx: ctx, sent: make(chan *sliverpb.SocksData, 64), recv: make(chan *sliverpb.SocksData, 64), closedSend: make(chan struct{})}
}

func (s *testSocksStream) Send(frame *sliverpb.SocksData) error {
	select {
	case s.sent <- proto.Clone(frame).(*sliverpb.SocksData):
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}
func (s *testSocksStream) Recv() (*sliverpb.SocksData, error) {
	select {
	case frame := <-s.recv:
		return frame, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
func (s *testSocksStream) CloseSend() error {
	s.closeSendOnce.Do(func() { close(s.closedSend) })
	return nil
}

type testTunnelStream struct {
	grpc.BidiStreamingClient[sliverpb.TunnelData, sliverpb.TunnelData]
	ctx           context.Context
	sent          chan *sliverpb.TunnelData
	recv          chan *sliverpb.TunnelData
	closeSendOnce sync.Once
	closedSend    chan struct{}
}

func newTestTunnelStream(ctx context.Context) *testTunnelStream {
	return &testTunnelStream{ctx: ctx, sent: make(chan *sliverpb.TunnelData, 64), recv: make(chan *sliverpb.TunnelData, 64), closedSend: make(chan struct{})}
}

func (s *testTunnelStream) Send(frame *sliverpb.TunnelData) error {
	select {
	case s.sent <- proto.Clone(frame).(*sliverpb.TunnelData):
		return nil
	case <-s.ctx.Done():
		return s.ctx.Err()
	}
}
func (s *testTunnelStream) Recv() (*sliverpb.TunnelData, error) {
	select {
	case frame := <-s.recv:
		return frame, nil
	case <-s.ctx.Done():
		return nil, s.ctx.Err()
	}
}
func (s *testTunnelStream) CloseSend() error {
	s.closeSendOnce.Do(func() { close(s.closedSend) })
	return nil
}

func receiveSocksFrame(t *testing.T, stream *testSocksStream) *sliverpb.SocksData {
	t.Helper()
	select {
	case frame := <-stream.sent:
		return frame
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SOCKS frame")
		return nil
	}
}

func receiveTunnelFrame(t *testing.T, stream *testTunnelStream) *sliverpb.TunnelData {
	t.Helper()
	select {
	case frame := <-stream.sent:
		return frame
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for tunnel frame")
		return nil
	}
}

func dialTCP(t *testing.T, address string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", address, err)
	}
	return conn
}

func writeAll(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write local connection: %v", err)
	}
}

func readExact(t *testing.T, conn net.Conn, size int) []byte {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(conn, data); err != nil {
		t.Fatalf("read local connection: %v", err)
	}
	return data
}

func assertDialClosed(t *testing.T, address string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", address, 100*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		t.Fatalf("listener %s is still accepting connections", address)
	}
}

func newTestManager(t *testing.T) (*Manager, *testRPC) {
	t.Helper()
	rpc := newTestRPC()
	manager := NewManager(&testBackend{rpc: rpc})
	t.Cleanup(func() {
		if err := manager.Close(); err != nil {
			t.Errorf("close manager: %v", err)
		}
	})
	return manager, rpc
}

func TestSOCKSStartDuplicateStopAndGenerationCleanup(t *testing.T) {
	manager, rpc := newTestManager(t)
	ctx := context.Background()
	first, err := manager.StartSOCKS(ctx, "session-a", "127.0.0.1:0", "alice", "secret")
	if err != nil {
		t.Fatalf("StartSOCKS: %v", err)
	}
	if first.ID == 0 || first.Bind == "127.0.0.1:0" || !strings.HasPrefix(first.Bind, "127.0.0.1:") {
		t.Fatalf("start returned unreal local identity: %#v", first)
	}
	if _, err = manager.StartSOCKS(ctx, "session-a", first.Bind, "", ""); err == nil || !strings.Contains(err.Error(), "already") {
		t.Fatalf("duplicate bind error = %v", err)
	}
	second, err := manager.StartSOCKS(ctx, "session-a", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatalf("second StartSOCKS: %v", err)
	}
	other, err := manager.StartSOCKS(ctx, "session-b", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatalf("other StartSOCKS: %v", err)
	}
	stopped, err := manager.StopSOCKS(0, "session-a")
	if err != nil {
		t.Fatalf("StopSOCKS(session): %v", err)
	}
	if len(stopped) != 2 {
		t.Fatalf("stopped = %#v, want two session-a proxies", stopped)
	}
	assertDialClosed(t, first.Bind)
	assertDialClosed(t, second.Bind)
	if _, err = manager.StopSOCKS(0, "session-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second stop error = %v, want ErrNotFound", err)
	}
	if _, err = manager.StopSOCKS(0, ""); err != nil {
		t.Fatalf("single unqualified stop: %v", err)
	}
	assertDialClosed(t, other.Bind)

	one, err := manager.StartSOCKS(ctx, "one", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	two, err := manager.StartSOCKS(ctx, "two", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = manager.StopSOCKS(0, ""); !errors.Is(err, ErrAmbiguous) {
		t.Fatalf("unqualified multi-stop error = %v, want ErrAmbiguous", err)
	}
	oldProxy := manager.socks[one.ID]
	if err = manager.CloseGeneration(); err != nil {
		t.Fatalf("CloseGeneration: %v", err)
	}
	assertDialClosed(t, one.Bind)
	assertDialClosed(t, two.Bind)
	replacement, err := manager.StartSOCKS(ctx, "new", one.Bind, "", "")
	if err != nil {
		t.Fatalf("start after reconnect generation: %v", err)
	}
	manager.removeSOCKS(oldProxy)
	if _, ok := manager.socks[replacement.ID]; !ok {
		t.Fatal("stale SOCKS cleanup removed a new generation")
	}
	if got := len(rpc.socksStreams); got != 6 {
		t.Fatalf("SOCKS stream count = %d, want 6", got)
	}
}

func TestSOCKSStreamProtocolAndCancellation(t *testing.T) {
	manager, rpc := newTestManager(t)
	info, err := manager.StartSOCKS(context.Background(), "session-a", "127.0.0.1:0", "alice", "secret")
	if err != nil {
		t.Fatal(err)
	}
	conn := dialTCP(t, info.Bind)
	defer conn.Close()
	writeAll(t, conn, []byte{5, 1, 0})
	stream := rpc.socksStream(t, 0)
	bind := receiveSocksFrame(t, stream)
	if bind.TunnelID == 0 || bind.Sequence != ^uint64(0) || bind.Request.GetSessionID() != "session-a" {
		t.Fatalf("bind frame = %#v", bind)
	}
	payload := receiveSocksFrame(t, stream)
	if !reflect.DeepEqual(payload.Data, []byte{5, 1, 0}) || payload.Sequence != 0 || payload.Username != "alice" || payload.Password != "secret" {
		t.Fatalf("first payload = %#v", payload)
	}
	stream.recv <- &sliverpb.SocksData{TunnelID: payload.TunnelID, Sequence: 0, Data: []byte{5, 0}}
	if got := readExact(t, conn, 2); !reflect.DeepEqual(got, []byte{5, 0}) {
		t.Fatalf("response = %v", got)
	}
	_ = conn.Close()
	terminal := receiveSocksFrame(t, stream)
	if !terminal.CloseConn || terminal.Sequence != 1 || terminal.TunnelID != payload.TunnelID {
		t.Fatalf("terminal frame = %#v", terminal)
	}

	second := dialTCP(t, info.Bind)
	writeAll(t, second, []byte{5, 1, 0})
	secondBind := receiveSocksFrame(t, stream)
	secondPayload := receiveSocksFrame(t, stream)
	if secondBind.TunnelID != secondPayload.TunnelID || secondPayload.TunnelID == payload.TunnelID {
		t.Fatalf("second tunnel bind/payload = %#v / %#v", secondBind, secondPayload)
	}
	stopped, err := manager.StopSOCKS(info.ID, "")
	if err != nil || len(stopped) != 1 {
		t.Fatalf("targeted stop = %#v, %v", stopped, err)
	}
	select {
	case <-stream.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("SOCKS stream context was not canceled")
	}
	select {
	case <-stream.closedSend:
	case <-time.After(time.Second):
		t.Fatal("SOCKS CloseSend was not called")
	}
	rpc.mu.Lock()
	closed := append([]uint64(nil), rpc.closedSocks...)
	rpc.mu.Unlock()
	// The first connection may still be in the proxy's close snapshot when its
	// terminal frame races with StopSOCKS. Both cleanup orders are valid, but
	// the active second tunnel must always be closed exactly once.
	closedCounts := map[uint64]int{}
	for _, id := range closed {
		closedCounts[id]++
	}
	if closedCounts[secondPayload.TunnelID] != 1 {
		t.Fatalf("CloseSocks IDs = %v, want active tunnel %d exactly once", closed, secondPayload.TunnelID)
	}
	for id, count := range closedCounts {
		if id != payload.TunnelID && id != secondPayload.TunnelID {
			t.Fatalf("CloseSocks IDs = %v, unexpected tunnel %d", closed, id)
		}
		if count != 1 {
			t.Fatalf("CloseSocks IDs = %v, tunnel %d closed %d times", closed, id, count)
		}
	}
}

func TestSOCKSCreateFailureClosesOnlyAcceptedConnection(t *testing.T) {
	manager, rpc := newTestManager(t)
	rpc.createSockErr = errors.New("create denied")
	info, err := manager.StartSOCKS(context.Background(), "session-a", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	conn := dialTCP(t, info.Bind)
	if err = conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("accepted connection remained open after CreateSocks failure")
	}
	_ = conn.Close()
	second := dialTCP(t, info.Bind)
	_ = second.Close()
	if got := manager.ListPortForwards(""); len(got) != 0 {
		t.Fatalf("unexpected forwards: %#v", got)
	}
}

func TestPortForwardInventoryBindACKAndRelay(t *testing.T) {
	manager, rpc := newTestManager(t)
	ctx := context.Background()
	first, err := manager.AddPortForward(ctx, "session-a", "127.0.0.1:0", "example.internal:8080")
	if err != nil {
		t.Fatalf("AddPortForward: %v", err)
	}
	if first.ID == 0 || first.Bind == "127.0.0.1:0" || first.Remote != "example.internal:8080" {
		t.Fatalf("forward identity = %#v", first)
	}
	if _, err = manager.AddPortForward(ctx, "session-a", first.Bind, "example.internal:8080"); err == nil {
		t.Fatal("duplicate forward bind succeeded")
	}
	second, err := manager.AddPortForward(ctx, "session-b", "127.0.0.1:0", "other.internal:443")
	if err != nil {
		t.Fatal(err)
	}
	if got := manager.ListPortForwards("session-a"); !reflect.DeepEqual(got, []PortForwardInfo{first}) {
		t.Fatalf("filtered list = %#v, want %#v", got, first)
	}
	all := manager.ListPortForwards("")
	sort.Slice(all, func(i, j int) bool { return all[i].ID < all[j].ID })
	if !reflect.DeepEqual(all, []PortForwardInfo{first, second}) {
		t.Fatalf("full list = %#v", all)
	}
	rpc.mu.Lock()
	created := len(rpc.createTunnelIDs)
	rpc.mu.Unlock()
	if created != 0 {
		t.Fatal("CreateTunnel ran before a local connection was accepted")
	}

	conn := dialTCP(t, first.Bind)
	stream := rpc.tunnelStream(t, 0)
	bind := receiveTunnelFrame(t, stream)
	if bind.TunnelID == 0 || len(bind.Data) != 0 || bind.Closed || bind.SessionID != "session-a" {
		t.Fatalf("tunnel bind = %#v", bind)
	}
	rpc.mu.Lock()
	portfwdCalls := len(rpc.portfwdRequests)
	rpc.mu.Unlock()
	if portfwdCalls != 0 {
		t.Fatal("Portfwd RPC ran before empty bind acknowledgement")
	}
	stream.recv <- &sliverpb.TunnelData{TunnelID: bind.TunnelID, SessionID: "session-a"}
	var request *sliverpb.PortfwdReq
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		rpc.mu.Lock()
		if len(rpc.portfwdRequests) != 0 {
			request = rpc.portfwdRequests[0]
		}
		rpc.mu.Unlock()
		if request != nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if request == nil || request.Host != "example.internal" || request.Port != 8080 || request.Protocol != sliverpb.PortFwdProtoTCP || request.TunnelID != bind.TunnelID {
		t.Fatalf("Portfwd request = %#v", request)
	}
	writeAll(t, conn, []byte("request"))
	outbound := receiveTunnelFrame(t, stream)
	if string(outbound.Data) != "request" || outbound.TunnelID != bind.TunnelID {
		t.Fatalf("outbound data = %#v", outbound)
	}
	stream.recv <- &sliverpb.TunnelData{TunnelID: bind.TunnelID, SessionID: "session-a", Data: []byte("response")}
	if got := string(readExact(t, conn, 8)); got != "response" {
		t.Fatalf("inbound data = %q", got)
	}
	stream.recv <- &sliverpb.TunnelData{TunnelID: bind.TunnelID, SessionID: "session-a", Closed: true}
	if err = conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("local connection stayed open after remote tunnel close")
	}
	_ = conn.Close()

	removed, err := manager.RemovePortForward(first.ID, "session-a")
	if err != nil || removed != first {
		t.Fatalf("RemovePortForward = %#v, %v", removed, err)
	}
	assertDialClosed(t, first.Bind)
	if _, err = manager.RemovePortForward(first.ID, "session-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second remove = %v, want ErrNotFound", err)
	}
	if _, err = manager.RemovePortForward(second.ID, "wrong-session"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("wrong session remove = %v, want ErrNotFound", err)
	}
}

func TestPortForwardFailuresAndStreamGenerationIsolation(t *testing.T) {
	manager, rpc := newTestManager(t)
	rpc.portfwdResponse = &commonpb.Response{Err: "implant denied"}
	info, err := manager.AddPortForward(context.Background(), "session-a", "127.0.0.1:0", "target:80")
	if err != nil {
		t.Fatal(err)
	}
	conn := dialTCP(t, info.Bind)
	stream := rpc.tunnelStream(t, 0)
	bind := receiveTunnelFrame(t, stream)
	stream.recv <- &sliverpb.TunnelData{TunnelID: bind.TunnelID}
	if err = conn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("connection survived embedded Portfwd error")
	}
	_ = conn.Close()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		rpc.mu.Lock()
		closed := len(rpc.closedTunnels)
		rpc.mu.Unlock()
		if closed == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	rpc.mu.Lock()
	closedIDs := append([]uint64(nil), rpc.closedTunnels...)
	rpc.mu.Unlock()
	if !reflect.DeepEqual(closedIDs, []uint64{bind.TunnelID}) {
		t.Fatalf("CloseTunnel IDs = %v", closedIDs)
	}

	oldRouter := manager.router
	if err = manager.CloseGeneration(); err != nil {
		t.Fatal(err)
	}
	rpc.portfwdResponse = nil
	replacement, err := manager.AddPortForward(context.Background(), "new", info.Bind, "target:80")
	if err != nil {
		t.Fatal(err)
	}
	manager.tunnelStreamEnded(oldRouter)
	if got := manager.ListPortForwards("new"); !reflect.DeepEqual(got, []PortForwardInfo{replacement}) {
		t.Fatalf("stale tunnel loop removed replacement: %#v", got)
	}
}

func TestManagerStreamStartFailureAndClose(t *testing.T) {
	rpc := newTestRPC()
	rpc.socksErr = errors.New("SOCKS unavailable")
	rpc.tunnelErr = errors.New("tunnel unavailable")
	manager := NewManager(&testBackend{rpc: rpc})
	if _, err := manager.StartSOCKS(context.Background(), "s", "127.0.0.1:0", "", ""); err == nil {
		t.Fatal("SOCKS stream failure was ignored")
	}
	if _, err := manager.AddPortForward(context.Background(), "s", "127.0.0.1:0", "target:80"); err == nil {
		t.Fatal("tunnel stream failure was ignored")
	}
	if got := manager.ListPortForwards(""); len(got) != 0 {
		t.Fatalf("failed forward remained registered: %#v", got)
	}
	rpc.socksErr = nil
	rpc.tunnelErr = nil
	socks, err := manager.StartSOCKS(context.Background(), "s", "127.0.0.1:0", "", "")
	if err != nil {
		t.Fatal(err)
	}
	forward, err := manager.AddPortForward(context.Background(), "s", "127.0.0.1:0", "target:80")
	if err != nil {
		t.Fatal(err)
	}
	if err = manager.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	assertDialClosed(t, socks.Bind)
	assertDialClosed(t, forward.Bind)
	if err = manager.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err = manager.StartSOCKS(context.Background(), "s", "127.0.0.1:0", "", ""); !errors.Is(err, ErrClosed) {
		t.Fatalf("start after close = %v, want ErrClosed", err)
	}
}

func TestSOCKSDefaultBind(t *testing.T) {
	manager, _ := newTestManager(t)
	info, err := manager.StartSOCKS(context.Background(), "session-a", "", "", "")
	if err != nil {
		t.Fatalf("StartSOCKS(default): %v", err)
	}
	if info.Bind != "127.0.0.1:1081" {
		t.Fatalf("default bind = %q, want 127.0.0.1:1081", info.Bind)
	}
	if _, err = manager.StopSOCKS(info.ID, ""); err != nil {
		t.Fatal(err)
	}
}

func TestPortForwardCloseCancelsPendingBind(t *testing.T) {
	manager, rpc := newTestManager(t)
	info, err := manager.AddPortForward(context.Background(), "session-a", "127.0.0.1:0", "target:80")
	if err != nil {
		t.Fatal(err)
	}
	conn := dialTCP(t, info.Bind)
	stream := rpc.tunnelStream(t, 0)
	bind := receiveTunnelFrame(t, stream)
	if err = manager.CloseGeneration(); err != nil {
		t.Fatalf("CloseGeneration with pending bind: %v", err)
	}
	if err = conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("pending local connection survived generation cleanup")
	}
	_ = conn.Close()
	rpc.mu.Lock()
	closed := append([]uint64(nil), rpc.closedTunnels...)
	rpc.mu.Unlock()
	if !reflect.DeepEqual(closed, []uint64{bind.TunnelID}) {
		t.Fatalf("pending CloseTunnel IDs = %v, want %d", closed, bind.TunnelID)
	}
	assertDialClosed(t, info.Bind)
}

type writeSignalConn struct {
	net.Conn
	writeStarted chan struct{}
	writeOnce    sync.Once
}

func (c *writeSignalConn) Write(data []byte) (int, error) {
	c.writeOnce.Do(func() { close(c.writeStarted) })
	return c.Conn.Write(data)
}

type activeRelayFixture struct {
	forward  *portForward
	rpc      *testRPC
	stream   *testTunnelStream
	conn     *writeSignalConn
	peer     net.Conn
	done     chan struct{}
	tunnelID uint64
}

func newActiveRelayFixture(t *testing.T) *activeRelayFixture {
	t.Helper()
	rpc := newTestRPC()
	rpc.closeTunnelCalled = make(chan struct{}, 2)
	manager := NewManager(&testBackend{rpc: rpc})
	router, err := manager.ensureRouter(manager.ctx)
	if err != nil {
		t.Fatal(err)
	}
	stream := rpc.tunnelStream(t, 0)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	local, peer := net.Pipe()
	conn := &writeSignalConn{Conn: local, writeStarted: make(chan struct{})}
	ctx, cancel := context.WithCancel(manager.ctx)
	forward := newPortForward(manager, router, ctx, cancel, listener, "session-a", "target:80", "target", 80)
	forward.info.ID = 1
	forward.info.Bind = listener.Addr().String()
	forward.connections[conn] = struct{}{}
	done := make(chan struct{})
	t.Cleanup(func() {
		_ = conn.Close()
		_ = peer.Close()
		cancel()
		_ = listener.Close()
		_ = manager.Close()
	})
	forward.wg.Add(1)
	go func() {
		defer close(done)
		forward.handle(conn)
	}()
	bind := receiveTunnelFrame(t, stream)
	stream.recv <- &sliverpb.TunnelData{TunnelID: bind.TunnelID, SessionID: "session-a"}
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); {
		rpc.mu.Lock()
		calls := len(rpc.portfwdRequests)
		rpc.mu.Unlock()
		if calls == 1 {
			return &activeRelayFixture{forward: forward, rpc: rpc, stream: stream, conn: conn, peer: peer, done: done, tunnelID: bind.TunnelID}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("active relay did not issue Portfwd")
	return nil
}

func TestTunnelOverflowClosesConnectionAndJoinsRelayWorkers(t *testing.T) {
	fixture := newActiveRelayFixture(t)
	fixture.stream.recv <- &sliverpb.TunnelData{TunnelID: fixture.tunnelID, Data: []byte{1}}
	select {
	case <-fixture.conn.writeStarted:
	case <-time.After(time.Second):
		t.Fatal("relay did not block writing to the unread local peer")
	}
	for range tunnelQueueSize + 1 {
		fixture.stream.recv <- &sliverpb.TunnelData{TunnelID: fixture.tunnelID, Data: []byte{1}}
	}
	select {
	case <-fixture.done:
	case <-time.After(time.Second):
		t.Fatal("receive overflow did not wake and join both relay workers")
	}
	select {
	case <-fixture.rpc.closeTunnelCalled:
	case <-time.After(time.Second):
		t.Fatal("receive overflow did not finish CloseTunnel cleanup")
	}
	_ = fixture.peer.Close()
}

func TestPortForwardCloseJoinsActiveRelayWorkers(t *testing.T) {
	fixture := newActiveRelayFixture(t)
	closed := make(chan struct{})
	go func() {
		_ = fixture.forward.Close()
		close(closed)
	}()
	select {
	case <-fixture.done:
	case <-time.After(time.Second):
		t.Fatal("Close did not join active relay handler and both copy workers")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("port-forward Close remained blocked")
	}
	select {
	case <-fixture.rpc.closeTunnelCalled:
	case <-time.After(time.Second):
		t.Fatal("active relay Close did not finish CloseTunnel")
	}
	_ = fixture.peer.Close()
}

func TestPortForwardRemoveCancelsAndJoinsPendingRPC(t *testing.T) {
	manager, rpc := newTestManager(t)
	rpc.blockCreateTunnel = true
	rpc.createTunnelStarted = make(chan struct{})
	rpc.createTunnelCanceled = make(chan struct{})
	info, err := manager.AddPortForward(context.Background(), "session-a", "127.0.0.1:0", "target:80")
	if err != nil {
		t.Fatal(err)
	}
	conn := dialTCP(t, info.Bind)
	defer conn.Close()
	select {
	case <-rpc.createTunnelStarted:
	case <-time.After(time.Second):
		t.Fatal("accepted connection did not enter CreateTunnel")
	}
	if _, err = manager.RemovePortForward(info.ID, "session-a"); err != nil {
		t.Fatalf("RemovePortForward: %v", err)
	}
	select {
	case <-rpc.createTunnelCanceled:
	default:
		t.Fatal("RemovePortForward returned before pending CreateTunnel observed cancellation and its worker exited")
	}
	assertDialClosed(t, info.Bind)
}
