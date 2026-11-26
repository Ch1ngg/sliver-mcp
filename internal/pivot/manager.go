package pivot

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sort"
	"sync"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
)

var (
	ErrClosed    = errors.New("pivot manager is closed")
	ErrNotFound  = errors.New("pivot not found")
	ErrAmbiguous = errors.New("multiple SOCKS proxies match; specify a socks_id or session_id")
)

// Backend serializes access to the shared Sliver connection. Long-lived
// streams are created inside Do; their Accept and Recv loops run after Do
// returns so they never retain the client's connection read lock.
type Backend interface {
	Do(context.Context, func(context.Context, rpcpb.SliverRPCClient) error) error
}

// SOCKSInfo is the local identity of a SOCKS listener. ID is allocated by this
// process, not borrowed from a per-connection implant tunnel.
type SOCKSInfo struct {
	ID        uint64 `json:"socks_id"`
	SessionID string `json:"session_id"`
	Bind      string `json:"bind"`
}

// PortForwardInfo is the local identity of a TCP port forward.
type PortForwardInfo struct {
	ID        uint64 `json:"port_fwd_id"`
	SessionID string `json:"session_id"`
	Bind      string `json:"bind"`
	Remote    string `json:"remote"`
}

// Manager owns all listeners and streams for one MCP service. opMu serializes
// inventory transitions; data-plane goroutines only take mu for exact-pointer
// cleanup, so an old generation can never remove its replacement.
type Manager struct {
	backend Backend

	opMu sync.Mutex
	mu   sync.Mutex

	closed     bool
	generation uint64
	ctx        context.Context
	cancel     context.CancelFunc
	nextSocks  uint64
	nextPort   uint64
	socks      map[uint64]*socksProxy
	forwards   map[uint64]*portForward
	router     *tunnelRouter
}

func NewManager(backend Backend) *Manager {
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		backend:  backend,
		ctx:      ctx,
		cancel:   cancel,
		socks:    map[uint64]*socksProxy{},
		forwards: map[uint64]*portForward{},
	}
}

func (m *Manager) StartSOCKS(ctx context.Context, sessionID, bind, username, password string) (SOCKSInfo, error) {
	if sessionID == "" {
		return SOCKSInfo{}, errors.New("session_id is required")
	}
	if bind == "" {
		bind = "127.0.0.1:1081"
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return SOCKSInfo{}, ErrClosed
	}
	for _, proxy := range m.socks {
		if proxy.info.Bind == bind {
			m.mu.Unlock()
			return SOCKSInfo{}, fmt.Errorf("SOCKS bind %s is already in use", bind)
		}
	}
	generationCtx := m.ctx
	m.mu.Unlock()

	listener, err := net.Listen("tcp", bind)
	if err != nil {
		return SOCKSInfo{}, fmt.Errorf("listen for SOCKS on %s: %w", bind, err)
	}
	proxyCtx, cancel := context.WithCancel(generationCtx)
	var stream socksStream
	err = m.backend.Do(proxyCtx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var openErr error
		stream, openErr = rpc.SocksProxy(ctx)
		return openErr
	})
	if err != nil || stream == nil {
		cancel()
		_ = listener.Close()
		if err == nil {
			err = errors.New("Sliver returned a nil SOCKS stream")
		}
		return SOCKSInfo{}, fmt.Errorf("open SOCKS stream: %w", err)
	}

	proxy := newSOCKSProxy(m, proxyCtx, cancel, listener, stream, sessionID, username, password)
	m.mu.Lock()
	m.nextSocks++
	proxy.info = SOCKSInfo{ID: m.nextSocks, SessionID: sessionID, Bind: listener.Addr().String()}
	m.socks[proxy.info.ID] = proxy
	info := proxy.info
	m.mu.Unlock()
	proxy.start()
	return info, nil
}

// StopSOCKS stops an exact ID, all proxies for a session, or the sole proxy
// when both selectors are empty. An unqualified multi-match is ambiguous.
func (m *Manager) StopSOCKS(id uint64, sessionID string) ([]SOCKSInfo, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	m.mu.Lock()
	var selected []*socksProxy
	if id != 0 {
		if proxy := m.socks[id]; proxy != nil && (sessionID == "" || proxy.info.SessionID == sessionID) {
			selected = append(selected, proxy)
		}
	} else {
		for _, proxy := range m.socks {
			if sessionID == "" || proxy.info.SessionID == sessionID {
				selected = append(selected, proxy)
			}
		}
		if sessionID == "" && len(selected) > 1 {
			m.mu.Unlock()
			return nil, ErrAmbiguous
		}
	}
	if len(selected) == 0 {
		m.mu.Unlock()
		return nil, ErrNotFound
	}
	infos := make([]SOCKSInfo, 0, len(selected))
	for _, proxy := range selected {
		delete(m.socks, proxy.info.ID)
		infos = append(infos, proxy.info)
	}
	m.mu.Unlock()

	var result error
	for _, proxy := range selected {
		result = errors.Join(result, proxy.Close())
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].ID < infos[j].ID })
	return infos, result
}

func (m *Manager) removeSOCKS(expected *socksProxy) {
	m.mu.Lock()
	if m.socks[expected.info.ID] == expected {
		delete(m.socks, expected.info.ID)
	}
	m.mu.Unlock()
}

func (m *Manager) AddPortForward(ctx context.Context, sessionID, bind, remote string) (PortForwardInfo, error) {
	if sessionID == "" {
		return PortForwardInfo{}, errors.New("session_id is required")
	}
	if bind == "" {
		return PortForwardInfo{}, errors.New("bind is required")
	}
	host, port, err := parseRemote(remote)
	if err != nil {
		return PortForwardInfo{}, err
	}

	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return PortForwardInfo{}, ErrClosed
	}
	for _, forward := range m.forwards {
		if forward.info.Bind == bind {
			m.mu.Unlock()
			return PortForwardInfo{}, fmt.Errorf("port-forward bind %s is already in use", bind)
		}
	}
	generationCtx := m.ctx
	m.mu.Unlock()

	listener, err := net.Listen("tcp", bind)
	if err != nil {
		return PortForwardInfo{}, fmt.Errorf("listen for port forward on %s: %w", bind, err)
	}
	router, err := m.ensureRouter(generationCtx)
	if err != nil {
		_ = listener.Close()
		return PortForwardInfo{}, err
	}
	forwardCtx, cancel := context.WithCancel(generationCtx)
	forward := newPortForward(m, router, forwardCtx, cancel, listener, sessionID, remote, host, port)
	m.mu.Lock()
	m.nextPort++
	forward.info = PortForwardInfo{ID: m.nextPort, SessionID: sessionID, Bind: listener.Addr().String(), Remote: remote}
	if router.ctx.Err() != nil {
		m.mu.Unlock()
		cancel()
		_ = listener.Close()
		return PortForwardInfo{}, errors.New("tunnel stream closed while adding port forward")
	}
	m.forwards[forward.info.ID] = forward
	info := forward.info
	m.mu.Unlock()
	forward.start()
	return info, nil
}

func (m *Manager) ListPortForwards(sessionID string) []PortForwardInfo {
	m.mu.Lock()
	infos := make([]PortForwardInfo, 0, len(m.forwards))
	for _, forward := range m.forwards {
		if sessionID == "" || forward.info.SessionID == sessionID {
			infos = append(infos, forward.info)
		}
	}
	m.mu.Unlock()
	sort.Slice(infos, func(i, j int) bool { return infos[i].ID < infos[j].ID })
	return infos
}

func (m *Manager) RemovePortForward(id uint64, sessionID string) (PortForwardInfo, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	m.mu.Lock()
	forward := m.forwards[id]
	if forward == nil || (sessionID != "" && forward.info.SessionID != sessionID) {
		m.mu.Unlock()
		return PortForwardInfo{}, ErrNotFound
	}
	delete(m.forwards, id)
	info := forward.info
	m.mu.Unlock()
	return info, forward.Close()
}

func (m *Manager) removePortForward(expected *portForward) {
	m.mu.Lock()
	if m.forwards[expected.info.ID] == expected {
		delete(m.forwards, expected.info.ID)
	}
	m.mu.Unlock()
}

// CloseGeneration cancels and joins every old stream before a reconnect. A
// fresh generation may then reuse the same local bind addresses safely.
func (m *Manager) CloseGeneration() error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.closeGenerationLocked()
}

// Reconnect keeps generation cleanup and connection replacement in the same
// operation critical section. Concurrent starts cannot open a stream on the
// old RPC after cleanup or on the new RPC before reconnect has completed.
func (m *Manager) Reconnect(reconnect func() error) error {
	if reconnect == nil {
		return errors.New("reconnect callback is required")
	}
	m.opMu.Lock()
	defer m.opMu.Unlock()
	if err := m.closeGenerationLocked(); err != nil {
		return err
	}
	return reconnect()
}

// closeGenerationLocked tears down one generation. m.opMu must be held.
func (m *Manager) closeGenerationLocked() error {
	m.mu.Lock()
	cancel := m.cancel
	proxies := make([]*socksProxy, 0, len(m.socks))
	for _, proxy := range m.socks {
		proxies = append(proxies, proxy)
	}
	forwards := make([]*portForward, 0, len(m.forwards))
	for _, forward := range m.forwards {
		forwards = append(forwards, forward)
	}
	router := m.router
	m.socks = map[uint64]*socksProxy{}
	m.forwards = map[uint64]*portForward{}
	m.router = nil
	m.generation++
	if !m.closed {
		m.ctx, m.cancel = context.WithCancel(context.Background())
	}
	m.mu.Unlock()

	cancel()
	var result error
	for _, proxy := range proxies {
		result = errors.Join(result, proxy.Close())
	}
	for _, forward := range forwards {
		result = errors.Join(result, forward.Close())
	}
	if router != nil {
		result = errors.Join(result, router.Close())
	}
	return result
}

func (m *Manager) Close() error {
	m.opMu.Lock()
	if m.closed {
		m.opMu.Unlock()
		return nil
	}
	m.mu.Lock()
	m.closed = true
	m.mu.Unlock()
	m.opMu.Unlock()
	return m.CloseGeneration()
}
