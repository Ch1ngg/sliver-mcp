package pivot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
)

const (
	tunnelBindTimeout  = 5 * time.Second
	tunnelCloseTimeout = 5 * time.Second
	tunnelQueueSize    = 128
)

type tunnelStream interface {
	Send(*sliverpb.TunnelData) error
	Recv() (*sliverpb.TunnelData, error)
	CloseSend() error
}

type tunnelRouter struct {
	manager *Manager
	ctx     context.Context
	cancel  context.CancelFunc
	stream  tunnelStream

	sendMu    sync.Mutex
	mu        sync.Mutex
	tunnels   map[uint64]*tunnelIO
	closeOnce sync.Once
	wg        sync.WaitGroup
}

func (m *Manager) ensureRouter(generationCtx context.Context) (*tunnelRouter, error) {
	m.mu.Lock()
	if m.router != nil && m.router.ctx.Err() == nil {
		router := m.router
		m.mu.Unlock()
		return router, nil
	}
	m.mu.Unlock()

	ctx, cancel := context.WithCancel(generationCtx)
	var stream tunnelStream
	err := m.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var openErr error
		stream, openErr = rpc.TunnelData(ctx)
		return openErr
	})
	if err != nil || stream == nil {
		cancel()
		if err == nil {
			err = errors.New("Sliver returned a nil tunnel stream")
		}
		return nil, fmt.Errorf("open tunnel stream: %w", err)
	}
	router := &tunnelRouter{
		manager: m,
		ctx:     ctx,
		cancel:  cancel,
		stream:  stream,
		tunnels: map[uint64]*tunnelIO{},
	}
	m.mu.Lock()
	if m.router != nil && m.router.ctx.Err() == nil {
		existing := m.router
		m.mu.Unlock()
		cancel()
		_ = stream.CloseSend()
		return existing, nil
	}
	m.router = router
	m.mu.Unlock()
	router.wg.Add(1)
	go router.receiveLoop()
	return router, nil
}

func (r *tunnelRouter) receiveLoop() {
	defer r.wg.Done()
	defer r.manager.tunnelStreamEnded(r)
	defer r.shutdown()
	for {
		frame, err := r.stream.Recv()
		if err != nil {
			return
		}
		if frame == nil {
			continue
		}
		r.mu.Lock()
		tunnel := r.tunnels[frame.TunnelID]
		r.mu.Unlock()
		if tunnel == nil {
			continue
		}
		if frame.Closed {
			r.closeTunnel(tunnel)
			continue
		}
		if len(frame.Data) == 0 {
			tunnel.boundOnce.Do(func() { close(tunnel.bound) })
			continue
		}
		data := append([]byte(nil), frame.Data...)
		select {
		case tunnel.incoming <- data:
		default:
			r.closeTunnel(tunnel)
		}
	}
}

func (m *Manager) tunnelStreamEnded(expected *tunnelRouter) {
	m.mu.Lock()
	if m.router != expected {
		m.mu.Unlock()
		return
	}
	m.router = nil
	forwards := make([]*portForward, 0, len(m.forwards))
	for id, forward := range m.forwards {
		if forward.router == expected {
			delete(m.forwards, id)
			forwards = append(forwards, forward)
		}
	}
	m.mu.Unlock()
	for _, forward := range forwards {
		_ = forward.Close()
	}
}

func (r *tunnelRouter) startTunnel(id uint64, sessionID string) (*tunnelIO, error) {
	if id == 0 {
		return nil, errors.New("Sliver returned tunnel ID zero")
	}
	if sessionID == "" {
		return nil, errors.New("Sliver returned an empty tunnel session ID")
	}
	tunnel := &tunnelIO{
		id:        id,
		sessionID: sessionID,
		router:    r,
		incoming:  make(chan []byte, tunnelQueueSize),
		bound:     make(chan struct{}),
		done:      make(chan struct{}),
	}
	r.mu.Lock()
	if r.ctx.Err() != nil {
		r.mu.Unlock()
		return nil, r.ctx.Err()
	}
	previous := r.tunnels[id]
	r.tunnels[id] = tunnel
	r.mu.Unlock()
	if previous != nil {
		previous.close()
	}
	if err := r.send(tunnel, nil); err != nil {
		r.closeTunnel(tunnel)
		return nil, fmt.Errorf("bind tunnel %d: %w", id, err)
	}
	return tunnel, nil
}

func (r *tunnelRouter) send(expected *tunnelIO, data []byte) error {
	r.sendMu.Lock()
	defer r.sendMu.Unlock()
	r.mu.Lock()
	current := r.tunnels[expected.id]
	r.mu.Unlock()
	if current != expected {
		return net.ErrClosed
	}
	if r.ctx.Err() != nil {
		return r.ctx.Err()
	}
	return r.stream.Send(&sliverpb.TunnelData{
		TunnelID:  expected.id,
		SessionID: expected.sessionID,
		Data:      append([]byte(nil), data...),
	})
}

func (r *tunnelRouter) closeTunnel(expected *tunnelIO) {
	if expected == nil {
		return
	}
	r.mu.Lock()
	if r.tunnels[expected.id] == expected {
		delete(r.tunnels, expected.id)
		expected.close()
	}
	r.mu.Unlock()
}

func (r *tunnelRouter) shutdown() {
	r.closeOnce.Do(func() {
		r.cancel()
		r.sendMu.Lock()
		_ = r.stream.CloseSend()
		r.sendMu.Unlock()
		r.mu.Lock()
		tunnels := make([]*tunnelIO, 0, len(r.tunnels))
		for id, tunnel := range r.tunnels {
			delete(r.tunnels, id)
			tunnels = append(tunnels, tunnel)
		}
		r.mu.Unlock()
		for _, tunnel := range tunnels {
			tunnel.close()
		}
	})
}

func (r *tunnelRouter) Close() error {
	r.shutdown()
	r.wg.Wait()
	return nil
}

type tunnelIO struct {
	id        uint64
	sessionID string
	router    *tunnelRouter
	incoming  chan []byte
	bound     chan struct{}
	boundOnce sync.Once
	done      chan struct{}
	closeOnce sync.Once
	readMu    sync.Mutex
	remainder []byte
}

func (t *tunnelIO) close() {
	t.closeOnce.Do(func() { close(t.done) })
}

func (t *tunnelIO) Read(buffer []byte) (int, error) {
	if len(buffer) == 0 {
		return 0, nil
	}
	t.readMu.Lock()
	defer t.readMu.Unlock()
	if len(t.remainder) != 0 {
		return t.readRemainder(buffer), nil
	}
	select {
	case data := <-t.incoming:
		t.remainder = data
		return t.readRemainder(buffer), nil
	default:
	}
	select {
	case data := <-t.incoming:
		t.remainder = data
		return t.readRemainder(buffer), nil
	case <-t.done:
		select {
		case data := <-t.incoming:
			t.remainder = data
			return t.readRemainder(buffer), nil
		default:
			return 0, io.EOF
		}
	}
}

func (t *tunnelIO) readRemainder(buffer []byte) int {
	n := copy(buffer, t.remainder)
	t.remainder = t.remainder[n:]
	return n
}

func (t *tunnelIO) Write(data []byte) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if err := t.router.send(t, data); err != nil {
		return 0, err
	}
	return len(data), nil
}

type portForward struct {
	manager  *Manager
	router   *tunnelRouter
	ctx      context.Context
	cancel   context.CancelFunc
	listener net.Listener
	info     PortForwardInfo
	host     string
	port     uint32

	mu          sync.Mutex
	stopped     bool
	connections map[net.Conn]struct{}
	closeOnce   sync.Once
	wg          sync.WaitGroup
}

func newPortForward(manager *Manager, router *tunnelRouter, ctx context.Context, cancel context.CancelFunc, listener net.Listener, sessionID, remote, host string, port uint32) *portForward {
	return &portForward{
		manager: manager, router: router, ctx: ctx, cancel: cancel, listener: listener,
		info: PortForwardInfo{SessionID: sessionID, Remote: remote}, host: host, port: port,
		connections: map[net.Conn]struct{}{},
	}
}

func parseRemote(remote string) (string, uint32, error) {
	host, rawPort, err := net.SplitHostPort(remote)
	if err != nil || host == "" {
		return "", 0, fmt.Errorf("invalid remote target %q: use host:port", remote)
	}
	if strings.IndexFunc(host, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", 0, fmt.Errorf("invalid remote target %q: host contains whitespace", remote)
	}
	port, err := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || port == 0 {
		return "", 0, fmt.Errorf("invalid remote target %q: port must be 1-65535", remote)
	}
	return host, uint32(port), nil
}

func (p *portForward) start() {
	p.wg.Add(1)
	go p.acceptLoop()
}

func (p *portForward) acceptLoop() {
	defer p.wg.Done()
	defer p.manager.removePortForward(p)
	defer p.shutdown()
	for {
		connection, err := p.listener.Accept()
		if err != nil {
			return
		}
		p.mu.Lock()
		if p.stopped {
			p.mu.Unlock()
			_ = connection.Close()
			return
		}
		p.connections[connection] = struct{}{}
		p.wg.Add(1)
		p.mu.Unlock()
		go p.handle(connection)
	}
}

func (p *portForward) handle(connection net.Conn) {
	defer p.wg.Done()
	defer func() {
		p.mu.Lock()
		delete(p.connections, connection)
		p.mu.Unlock()
		_ = connection.Close()
	}()

	var created *sliverpb.Tunnel
	err := p.manager.backend.Do(p.ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var createErr error
		created, createErr = rpc.CreateTunnel(ctx, &sliverpb.Tunnel{SessionID: p.info.SessionID})
		return createErr
	})
	if err != nil || created == nil {
		return
	}
	tunnel, err := p.router.startTunnel(created.TunnelID, created.SessionID)
	if err != nil {
		p.closeTunnel(created.TunnelID, created.SessionID, nil)
		return
	}
	defer p.closeTunnel(tunnel.id, tunnel.sessionID, tunnel)

	timer := time.NewTimer(tunnelBindTimeout)
	defer timer.Stop()
	select {
	case <-tunnel.bound:
	case <-tunnel.done:
		return
	case <-p.ctx.Done():
		return
	case <-timer.C:
		return
	}

	var response *sliverpb.Portfwd
	err = p.manager.backend.Do(p.ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var forwardErr error
		response, forwardErr = rpc.Portfwd(ctx, &sliverpb.PortfwdReq{
			Request:  &commonpb.Request{SessionID: p.info.SessionID},
			Host:     p.host,
			Port:     p.port,
			Protocol: sliverpb.PortFwdProtoTCP,
			TunnelID: tunnel.id,
		})
		return forwardErr
	})
	if err != nil || response == nil || response.Response != nil && response.Response.Err != "" || tunnelClosed(tunnel) {
		return
	}

	errs := make(chan error, 2)
	var copies sync.WaitGroup
	copies.Add(2)
	go func() {
		defer copies.Done()
		_, copyErr := io.Copy(tunnel, connection)
		errs <- copyErr
	}()
	go func() {
		defer copies.Done()
		_, copyErr := io.Copy(connection, tunnel)
		errs <- copyErr
	}()
	select {
	case <-errs:
	case <-tunnel.done:
	}
	_ = connection.Close()
	p.router.closeTunnel(tunnel)
	copies.Wait()
}

func tunnelClosed(tunnel *tunnelIO) bool {
	select {
	case <-tunnel.done:
		return true
	default:
		return false
	}
}

func (p *portForward) closeTunnel(id uint64, sessionID string, expected *tunnelIO) {
	if expected != nil {
		p.router.closeTunnel(expected)
	}
	ctx, cancel := context.WithTimeout(context.Background(), tunnelCloseTimeout)
	defer cancel()
	_ = p.manager.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		_, err := rpc.CloseTunnel(ctx, &sliverpb.Tunnel{TunnelID: id, SessionID: sessionID})
		return err
	})
}

func (p *portForward) shutdown() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.stopped = true
		connections := make([]net.Conn, 0, len(p.connections))
		for connection := range p.connections {
			connections = append(connections, connection)
		}
		p.mu.Unlock()
		p.cancel()
		_ = p.listener.Close()
		for _, connection := range connections {
			_ = connection.Close()
		}
	})
}

func (p *portForward) Close() error {
	p.shutdown()
	p.wg.Wait()
	return nil
}

// Compile-time checks pin the generated generic stream surface used above.
var _ tunnelStream = (grpc.BidiStreamingClient[sliverpb.TunnelData, sliverpb.TunnelData])(nil)
