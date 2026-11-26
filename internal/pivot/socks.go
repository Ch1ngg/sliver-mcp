package pivot

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
)

const (
	socksQueueSize    = 128
	socksCloseTimeout = 5 * time.Second
	socksBindSequence = ^uint64(0)
)

type socksStream interface {
	Send(*sliverpb.SocksData) error
	Recv() (*sliverpb.SocksData, error)
	CloseSend() error
}

type serializedSocksStream struct {
	stream socksStream
	mu     sync.Mutex
}

func (s *serializedSocksStream) Send(frame *sliverpb.SocksData) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream.Send(frame)
}

func (s *serializedSocksStream) CloseSend() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stream.CloseSend()
}

type socksProxy struct {
	manager  *Manager
	ctx      context.Context
	cancel   context.CancelFunc
	listener net.Listener
	stream   *serializedSocksStream
	info     SOCKSInfo
	username string
	password string

	mu           sync.Mutex
	stopped      bool
	pending      map[net.Conn]struct{}
	tunnels      map[uint64]*socksConnection
	closeOnce    sync.Once
	wg           sync.WaitGroup
	errMu        sync.Mutex
	lifecycleErr error
}

func newSOCKSProxy(manager *Manager, ctx context.Context, cancel context.CancelFunc, listener net.Listener, stream socksStream, sessionID, username, password string) *socksProxy {
	return &socksProxy{
		manager: manager, ctx: ctx, cancel: cancel, listener: listener,
		stream: &serializedSocksStream{stream: stream}, username: username, password: password,
		info: SOCKSInfo{SessionID: sessionID}, pending: map[net.Conn]struct{}{}, tunnels: map[uint64]*socksConnection{},
	}
}

func (p *socksProxy) start() {
	p.wg.Add(2)
	go p.acceptLoop()
	go p.receiveLoop()
}

func (p *socksProxy) setError(err error) {
	if err == nil {
		return
	}
	p.errMu.Lock()
	if p.lifecycleErr == nil {
		p.lifecycleErr = err
	}
	p.errMu.Unlock()
}

func (p *socksProxy) acceptLoop() {
	defer p.wg.Done()
	defer p.manager.removeSOCKS(p)
	defer p.shutdown()
	for {
		connection, err := p.listener.Accept()
		if err != nil {
			if p.ctx.Err() == nil {
				p.setError(fmt.Errorf("accept SOCKS connection: %w", err))
			}
			return
		}
		p.mu.Lock()
		if p.stopped {
			p.mu.Unlock()
			_ = connection.Close()
			return
		}
		p.pending[connection] = struct{}{}
		p.wg.Add(1)
		p.mu.Unlock()
		go p.handleConnection(connection)
	}
}

func (p *socksProxy) handleConnection(connection net.Conn) {
	defer p.wg.Done()
	defer func() {
		p.mu.Lock()
		delete(p.pending, connection)
		p.mu.Unlock()
		_ = connection.Close()
	}()

	var created *sliverpb.Socks
	err := p.manager.backend.Do(p.ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var createErr error
		created, createErr = rpc.CreateSocks(ctx, &sliverpb.Socks{SessionID: p.info.SessionID})
		return createErr
	})
	if err != nil || created == nil || created.TunnelID == 0 {
		return
	}

	state := &socksConnection{
		proxy: p, conn: connection, id: created.TunnelID, sessionID: created.SessionID,
		incoming: make(chan *sliverpb.SocksData, socksQueueSize), done: make(chan struct{}),
	}
	if state.sessionID == "" {
		state.sessionID = p.info.SessionID
	}
	p.mu.Lock()
	if p.stopped || p.ctx.Err() != nil {
		p.mu.Unlock()
		p.closeRemote(state)
		return
	}
	delete(p.pending, connection)
	p.tunnels[state.id] = state
	p.wg.Add(1)
	p.mu.Unlock()
	go p.receiveConnection(state)

	terminalSent := false
	defer func() {
		state.close()
		p.mu.Lock()
		if p.tunnels[state.id] == state {
			delete(p.tunnels, state.id)
		}
		p.mu.Unlock()
		if !terminalSent {
			p.closeRemote(state)
		}
	}()

	bind := &sliverpb.SocksData{
		Username: p.username, Password: p.password, Sequence: socksBindSequence,
		TunnelID: state.id, Request: &commonpb.Request{SessionID: state.sessionID},
	}
	if err = p.stream.Send(bind); err != nil {
		return
	}

	buffer := make([]byte, sliverpb.MaxTunnelFrameBytes)
	var sequence uint64
	for {
		n, readErr := connection.Read(buffer)
		if n > 0 {
			frame := &sliverpb.SocksData{
				Data: append([]byte(nil), buffer[:n]...), Sequence: sequence, TunnelID: state.id,
				Request: &commonpb.Request{SessionID: state.sessionID},
			}
			if sequence == 0 {
				frame.Username = p.username
				frame.Password = p.password
			}
			if err = p.stream.Send(frame); err != nil {
				return
			}
			sequence++
		}
		if readErr != nil {
			break
		}
	}
	terminal := &sliverpb.SocksData{
		CloseConn: true, Sequence: sequence, TunnelID: state.id,
		Request: &commonpb.Request{SessionID: state.sessionID},
	}
	if err = p.stream.Send(terminal); err == nil {
		terminalSent = true
	}
}

func (p *socksProxy) receiveLoop() {
	defer p.wg.Done()
	defer p.manager.removeSOCKS(p)
	defer p.shutdown()
	for {
		frame, err := p.stream.stream.Recv()
		if err != nil {
			if p.ctx.Err() == nil && !errors.Is(err, io.EOF) {
				p.setError(fmt.Errorf("receive SOCKS stream: %w", err))
			}
			return
		}
		if frame == nil {
			continue
		}
		p.mu.Lock()
		state := p.tunnels[frame.TunnelID]
		p.mu.Unlock()
		if state == nil {
			continue
		}
		select {
		case state.incoming <- frame:
		default:
			state.close()
		}
	}
}

func (p *socksProxy) receiveConnection(state *socksConnection) {
	defer p.wg.Done()
	defer state.close()
	for {
		select {
		case <-state.done:
			return
		case frame := <-state.incoming:
			if frame.CloseConn {
				return
			}
			if err := writeFull(state.conn, frame.Data); err != nil {
				return
			}
		}
	}
}

func writeFull(writer io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := writer.Write(data)
		if n > 0 {
			data = data[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrNoProgress
		}
	}
	return nil
}

func (p *socksProxy) closeRemote(state *socksConnection) {
	state.remoteOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), socksCloseTimeout)
		defer cancel()
		_ = p.manager.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
			_, err := rpc.CloseSocks(ctx, &sliverpb.Socks{TunnelID: state.id, SessionID: state.sessionID})
			return err
		})
	})
}

func (p *socksProxy) shutdown() {
	p.closeOnce.Do(func() {
		p.mu.Lock()
		p.stopped = true
		pending := make([]net.Conn, 0, len(p.pending))
		for connection := range p.pending {
			pending = append(pending, connection)
		}
		states := make([]*socksConnection, 0, len(p.tunnels))
		for _, state := range p.tunnels {
			states = append(states, state)
		}
		p.mu.Unlock()
		p.cancel()
		_ = p.listener.Close()
		for _, connection := range pending {
			_ = connection.Close()
		}
		for _, state := range states {
			state.close()
		}
		_ = p.stream.CloseSend()
	})
}

func (p *socksProxy) Close() error {
	p.mu.Lock()
	states := make([]*socksConnection, 0, len(p.tunnels))
	for _, state := range p.tunnels {
		states = append(states, state)
	}
	p.mu.Unlock()
	p.shutdown()
	p.wg.Wait()
	for _, state := range states {
		p.closeRemote(state)
	}
	p.errMu.Lock()
	err := p.lifecycleErr
	p.errMu.Unlock()
	return err
}

type socksConnection struct {
	proxy      *socksProxy
	conn       net.Conn
	id         uint64
	sessionID  string
	incoming   chan *sliverpb.SocksData
	done       chan struct{}
	closeOnce  sync.Once
	remoteOnce sync.Once
}

func (c *socksConnection) close() {
	c.closeOnce.Do(func() {
		close(c.done)
		_ = c.conn.Close()
	})
}

var _ socksStream = (grpc.BidiStreamingClient[sliverpb.SocksData, sliverpb.SocksData])(nil)
