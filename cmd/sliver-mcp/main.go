package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/Ch1ngg/sliver-mcp/internal/mcpserver"
	"github.com/Ch1ngg/sliver-mcp/internal/sliver"
	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const httpShutdownTimeout = 10 * time.Second

type cliConfig struct {
	transport string
	config    string
	listen    string
	token     string
	stateDB   string
	workDir   string
	opsecMode string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Getenv, os.UserHomeDir, os.Stderr); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "sliver-mcp:", err)
		os.Exit(1)
	}
}

func parseCLI(args []string, getenv func(string) string, userHomeDir func() (string, error), stderr io.Writer) (cliConfig, error) {
	home, err := userHomeDir()
	if err != nil {
		return cliConfig{}, fmt.Errorf("find home directory: %w", err)
	}
	defaultRoot := filepath.Join(home, ".sliver-mcp")
	config := cliConfig{}
	flags := flag.NewFlagSet("sliver-mcp", flag.ContinueOnError)
	flags.SetOutput(stderr)
	flags.StringVar(&config.transport, "transport", "stdio", "MCP transport: stdio or http")
	flags.StringVar(&config.config, "config", getenv("SLIVER_CONFIG"), "path to the Sliver operator config")
	flags.StringVar(&config.listen, "listen", environmentDefault(getenv, "SLIVER_MCP_LISTEN", "127.0.0.1:8080"), "HTTP listen address")
	flags.StringVar(&config.token, "token", "", "HTTP authentication token")
	flags.StringVar(&config.stateDB, "state-db", environmentDefault(getenv, "SLIVER_STATE_DB", filepath.Join(defaultRoot, "engagement_state.db")), "engagement state SQLite path")
	flags.StringVar(&config.workDir, "work-dir", environmentDefault(getenv, "SLIVER_WORK_DIR", filepath.Join(defaultRoot, "work")), "private artifact work directory")
	flags.StringVar(&config.opsecMode, "opsec-mode", environmentDefault(getenv, "SLIVER_OPSEC_MODE", "warn"), "OPSEC mode: warn, block, or silent")
	if err := flags.Parse(args); err != nil {
		return cliConfig{}, err
	}
	tokenFlagSet := false
	flags.Visit(func(current *flag.Flag) {
		if current.Name == "token" {
			tokenFlagSet = true
		}
	})
	if !tokenFlagSet {
		config.token = getenv("SLIVER_MCP_TOKEN")
	}
	if flags.NArg() != 0 {
		return cliConfig{}, fmt.Errorf("unexpected positional arguments: %s", strings.Join(flags.Args(), " "))
	}
	if config.config == "" {
		return cliConfig{}, fmt.Errorf("--config or SLIVER_CONFIG is required")
	}
	if config.transport != "stdio" && config.transport != "http" {
		return cliConfig{}, fmt.Errorf("invalid transport %q: must be stdio or http", config.transport)
	}
	switch config.opsecMode {
	case "warn", "block", "silent":
	default:
		return cliConfig{}, fmt.Errorf("invalid OPSEC mode %q: must be warn, block, or silent", config.opsecMode)
	}
	if config.transport == "http" && config.token == "" {
		token, err := generateToken()
		if err != nil {
			return cliConfig{}, fmt.Errorf("generate HTTP token: %w", err)
		}
		config.token = token
		_, _ = fmt.Fprintf(stderr, "Generated SLIVER_MCP_TOKEN=%s\n", token)
	}
	return config, nil
}

func environmentDefault(getenv func(string) string, key, fallback string) string {
	if value := getenv(key); value != "" {
		return value
	}
	return fallback
}

func generateToken() (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}
	return hex.EncodeToString(bytes), nil
}

func preparePrivatePaths(config cliConfig) error {
	if err := createPrivateDir(filepath.Dir(config.stateDB)); err != nil {
		return fmt.Errorf("prepare state database directory: %w", err)
	}
	if err := createPrivateDir(config.workDir); err != nil {
		return fmt.Errorf("prepare work directory: %w", err)
	}
	return nil
}

func createPrivateDir(path string) error {
	if path == "" {
		return fmt.Errorf("directory path is required")
	}
	_, err := os.Stat(path)
	exists := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(path, 0o700); err != nil {
		return err
	}
	if !exists {
		if err := os.Chmod(path, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func run(ctx context.Context, args []string, getenv func(string) string, userHomeDir func() (string, error), stderr io.Writer) (returnErr error) {
	config, err := parseCLI(args, getenv, userHomeDir, stderr)
	if err != nil {
		return err
	}
	if err := preparePrivatePaths(config); err != nil {
		return err
	}
	if err := os.Setenv("SLIVER_OPSEC_MODE", config.opsecMode); err != nil {
		return fmt.Errorf("set OPSEC mode: %w", err)
	}
	store, err := state.Open(config.stateDB)
	if err != nil {
		return err
	}
	backend := sliver.New(config.config)
	service := mcpserver.New(mcpserver.Options{
		Backend: backend,
		State:   store,
		WorkDir: config.workDir,
		Version: "dev",
	})
	defer func() {
		returnErr = errors.Join(returnErr, service.Close())
	}()

	if config.transport == "stdio" {
		err := service.Server.Run(ctx, &mcp.StdioTransport{})
		if ctx.Err() != nil && errors.Is(err, context.Canceled) {
			return nil
		}
		return err
	}
	listener, err := net.Listen("tcp", config.listen)
	if err != nil {
		return fmt.Errorf("listen on %s: %w", config.listen, err)
	}
	return serveHTTP(ctx, listener, service.Server, mcpserver.HTTPHandler(service.Server, config.token), stderr)
}

func serveHTTP(ctx context.Context, listener net.Listener, server *mcp.Server, handler http.Handler, stderr io.Writer) error {
	return serveHTTPWithShutdownTimeout(ctx, listener, server, handler, stderr, httpShutdownTimeout)
}

type httpHandlerTracker struct {
	admission    sync.Mutex
	handlers     sync.WaitGroup
	shuttingDown bool
}

func (t *httpHandlerTracker) wrap(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		t.admission.Lock()
		if t.shuttingDown {
			t.admission.Unlock()
			http.Error(response, "server is shutting down", http.StatusServiceUnavailable)
			return
		}
		t.handlers.Add(1)
		t.admission.Unlock()
		defer t.handlers.Done()
		handler.ServeHTTP(response, request)
	})
}

func (t *httpHandlerTracker) closeAdmission() {
	t.admission.Lock()
	t.shuttingDown = true
	t.admission.Unlock()
}

func serveHTTPWithShutdownTimeout(ctx context.Context, listener net.Listener, server *mcp.Server, handler http.Handler, stderr io.Writer, shutdownTimeout time.Duration) error {
	tracker := &httpHandlerTracker{}
	trackedHandler := tracker.wrap(handler)
	httpServer := &http.Server{
		Handler:           trackedHandler,
		ReadHeaderTimeout: 10 * time.Second,
		ErrorLog:          log.New(stderr, "sliver-mcp HTTP: ", log.LstdFlags),
	}
	closeSessions := func() {
		for session := range server.Sessions() {
			_ = session.Close()
		}
	}
	httpServer.RegisterOnShutdown(closeSessions)
	defer func() {
		tracker.handlers.Wait()
		closeSessions()
	}()

	served := make(chan error, 1)
	go func() { served <- httpServer.Serve(listener) }()
	select {
	case err := <-served:
		tracker.closeAdmission()
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}

	// Closing admission and every handler Add use the same mutex. Once this
	// returns, a late request can only receive 503; it cannot Add behind Wait.
	tracker.closeAdmission()
	shutdownContext, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	shutdownErr := httpServer.Shutdown(shutdownContext)
	if shutdownErr != nil {
		shutdownErr = errors.Join(shutdownErr, httpServer.Close())
	}
	// Close does not wait for active handlers. Wait without a second timeout:
	// returning while a handler is stuck would let Service.Close destroy its
	// backend. Once every handler has exited, no initialize can register a
	// session behind the final sweep.
	tracker.handlers.Wait()
	closeSessions()
	serveErr := <-served
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		shutdownErr = errors.Join(shutdownErr, serveErr)
	}
	return shutdownErr
}
