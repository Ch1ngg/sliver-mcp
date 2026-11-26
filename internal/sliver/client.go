package sliver

import (
	"context"
	"fmt"
	"sync"

	"github.com/bishopfox/sliver/client/assets"
	"github.com/bishopfox/sliver/client/transport"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"google.golang.org/grpc"
)

var (
	readConfig          = assets.ReadConfig
	mtlsConnect         = transport.MTLSConnect
	closeGRPCConnection = transport.CloseGRPCConnection
	afterDial           = func() {}
)

// Client owns one lazily connected Sliver RPC client shared by all MCP sessions.
type Client struct {
	path string

	mu   sync.RWMutex
	conn *grpc.ClientConn
	rpc  rpcpb.SliverRPCClient
}

// New creates a disconnected client for a direct-mTLS operator profile.
func New(path string) *Client {
	transport.SetMultiplayerConnectMode(transport.MultiplayerConnectDisableWG)
	return &Client{path: path}
}

// connectLocked establishes a connection. c.mu must be held for writing.
func (c *Client) connectLocked() error {
	if c.rpc != nil {
		return nil
	}
	config, err := readConfig(c.path)
	if err != nil {
		return fmt.Errorf("read Sliver config: %w", err)
	}
	rpc, conn, err := mtlsConnect(config)
	if err != nil {
		if conn != nil {
			_ = closeGRPCConnection(conn)
		}
		return fmt.Errorf("connect to Sliver: %w", err)
	}
	if rpc == nil || conn == nil {
		if conn != nil {
			_ = closeGRPCConnection(conn)
		}
		return fmt.Errorf("connect to Sliver: transport returned an incomplete connection")
	}
	c.conn = conn
	c.rpc = rpc
	return nil
}

// Do lazily connects and holds a read lock for the entire RPC callback.
func (c *Client) Do(ctx context.Context, fn func(context.Context, rpcpb.SliverRPCClient) error) error {
	for {
		c.mu.RLock()
		if c.rpc != nil {
			defer c.mu.RUnlock()
			return fn(ctx, c.rpc)
		}
		c.mu.RUnlock()

		c.mu.Lock()
		err := c.connectLocked()
		c.mu.Unlock()
		afterDial()
		if err != nil {
			return err
		}
	}
}

// closeLocked clears the client before closing so failures remain retryable.
// c.mu must be held for writing.
func (c *Client) closeLocked() error {
	conn := c.conn
	c.conn = nil
	c.rpc = nil
	if conn == nil {
		return nil
	}
	if err := closeGRPCConnection(conn); err != nil {
		return fmt.Errorf("close Sliver connection: %w", err)
	}
	return nil
}

// Reconnect replaces the current connection and verifies it with GetVersion.
func (c *Client) Reconnect(ctx context.Context) (*clientpb.Version, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := c.closeLocked(); err != nil {
		return nil, err
	}
	if err := c.connectLocked(); err != nil {
		return nil, err
	}
	version, err := c.rpc.GetVersion(ctx, &commonpb.Empty{})
	if err != nil {
		return nil, fmt.Errorf("get Sliver version: %w", err)
	}
	return version, nil
}

// Close closes the active connection. It is safe to call more than once.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closeLocked()
}
