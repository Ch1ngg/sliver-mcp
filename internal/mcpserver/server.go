package mcpserver

import (
	"context"
	"errors"
	"io"
	"sync"

	"github.com/Ch1ngg/sliver-mcp/internal/evasion"
	"github.com/Ch1ngg/sliver-mcp/internal/pivot"
	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Backend is the shared Sliver connection used by all tool handlers.
type Backend interface {
	Do(context.Context, func(context.Context, rpcpb.SliverRPCClient) error) error
	Reconnect(context.Context) (*clientpb.Version, error)
	Close() error
}

// Options contains the process-wide dependencies shared by MCP sessions.
type Options struct {
	Backend Backend
	State   *state.Store
	WorkDir string
	Version string
	Evasion *evasion.Engine
}

// Service owns the MCP server and its shared resources.
type Service struct {
	Server *mcp.Server

	backend Backend
	pivots  *pivot.Manager
	state   *state.Store
	workDir string
	evasion *evasion.Engine

	closeOnce sync.Once
	closeErr  error
	mu        sync.Mutex
	closed    bool
	closers   []io.Closer

	consoleMu    sync.Mutex
	consolePages map[string]int
}

// New constructs a service and registers the implemented tools and resources.
func New(options Options) *Service {
	version := options.Version
	if version == "" {
		version = "dev"
	}
	service := &Service{
		Server: mcp.NewServer(&mcp.Implementation{
			Name:    "sliver-mcp",
			Version: version,
		}, nil),
		backend: options.Backend,
		pivots:  pivot.NewManager(options.Backend),
		state:   options.State,
		workDir: options.WorkDir,
		evasion: options.Evasion,
	}
	if service.evasion == nil {
		service.evasion = evasion.DefaultEngine()
	}
	_ = service.addCloser(service.pivots)
	service.registerConnectionTools()
	service.registerSessionTools()
	service.registerImplantTools()
	service.registerEvasionTools()
	service.registerExecutionTools()
	service.registerFilesystemTools()
	service.registerNetworkTools()
	service.registerPivotTools()
	service.registerRegistryTools()
	service.registerServiceTools()
	service.registerWebsiteTools()
	service.registerStateTools()
	service.registerDiscoveryTools()
	service.registerCleanupTools()
	service.registerPlaybookTools()
	service.registerCatalogTools()
	return service
}

// addCloser registers resources such as pivots that must stop before the
// shared Sliver connection closes.
func (s *Service) addCloser(closer io.Closer) error {
	if closer == nil {
		return nil
	}
	s.mu.Lock()
	if !s.closed {
		s.closers = append(s.closers, closer)
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	return closer.Close()
}

// Close stops registered auxiliary resources, then closes state and Sliver.
func (s *Service) Close() error {
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		closers := s.closers
		s.closers = nil
		s.mu.Unlock()

		for i := len(closers) - 1; i >= 0; i-- {
			s.closeErr = errors.Join(s.closeErr, closers[i].Close())
		}
		if s.state != nil {
			s.closeErr = errors.Join(s.closeErr, s.state.Close())
		}
		if s.backend != nil {
			s.closeErr = errors.Join(s.closeErr, s.backend.Close())
		}
	})
	return s.closeErr
}
