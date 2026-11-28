package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Ch1ngg/sliver-mcp/internal/mcpserver"
	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func testEnvironment(values map[string]string) func(string) string {
	return func(key string) string { return values[key] }
}

func testHome(home string) func() (string, error) {
	return func() (string, error) { return home, nil }
}

func TestCLIRequiredConfigAndDefaults(t *testing.T) {
	home := t.TempDir()
	if _, err := parseCLI(nil, testEnvironment(nil), testHome(home), &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "config") {
		t.Fatalf("missing config error = %v, want required config error", err)
	}

	config, err := parseCLI([]string{"--config", "/profiles/operator.cfg"}, testEnvironment(nil), testHome(home), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("parse defaults: %v", err)
	}
	want := cliConfig{
		transport: "stdio",
		config:    "/profiles/operator.cfg",
		listen:    "127.0.0.1:8080",
		stateDB:   filepath.Join(home, ".sliver-mcp", "engagement_state.db"),
		workDir:   filepath.Join(home, ".sliver-mcp", "work"),
		opsecMode: "warn",
	}
	if !reflect.DeepEqual(config, want) {
		t.Fatalf("config = %#v\nwant   = %#v", config, want)
	}
}

func TestCLIEnvironmentAndFlagPrecedence(t *testing.T) {
	home := t.TempDir()
	environment := testEnvironment(map[string]string{
		"SLIVER_CONFIG":     "/env/operator.cfg",
		"SLIVER_MCP_LISTEN": "127.0.0.1:9000",
		"SLIVER_MCP_TOKEN":  "environment-token",
		"SLIVER_STATE_DB":   "/env/state.db",
		"SLIVER_WORK_DIR":   "/env/work",
		"SLIVER_OPSEC_MODE": "block",
	})
	config, err := parseCLI([]string{"--transport", "http"}, environment, testHome(home), &bytes.Buffer{})
	if err != nil {
		t.Fatalf("parse environment: %v", err)
	}
	if config.config != "/env/operator.cfg" || config.listen != "127.0.0.1:9000" || config.token != "environment-token" || config.stateDB != "/env/state.db" || config.workDir != "/env/work" || config.opsecMode != "block" {
		t.Fatalf("environment was not applied: %#v", config)
	}

	var diagnostics bytes.Buffer
	config, err = parseCLI([]string{
		"--transport", "http",
		"--config", "/flag/operator.cfg",
		"--listen", "127.0.0.1:9443",
		"--token", "flag-token",
		"--state-db", "/flag/state.db",
		"--work-dir", "/flag/work",
		"--opsec-mode", "silent",
	}, environment, testHome(home), &diagnostics)
	if err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	if config.config != "/flag/operator.cfg" || config.listen != "127.0.0.1:9443" || config.token != "flag-token" || config.stateDB != "/flag/state.db" || config.workDir != "/flag/work" || config.opsecMode != "silent" {
		t.Fatalf("flags did not override environment: %#v", config)
	}
	if strings.Contains(diagnostics.String(), "flag-token") || strings.Contains(diagnostics.String(), "environment-token") {
		t.Fatalf("provided token was printed: %q", diagnostics.String())
	}
}

func TestCLIHelpDoesNotRevealEnvironmentToken(t *testing.T) {
	const secret = "help-must-not-print-this-environment-token"
	if os.Getenv("SLIVER_MCP_HELP_HELPER") == "1" {
		separator := 0
		for i, argument := range os.Args {
			if argument == "--" {
				separator = i + 1
				break
			}
		}
		if separator == 0 {
			os.Exit(2)
		}
		if err := run(context.Background(), os.Args[separator:], os.Getenv, os.UserHomeDir, os.Stderr); err != nil && !errors.Is(err, flag.ErrHelp) {
			_, _ = os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}

	command := exec.Command(os.Args[0], "-test.run=^TestCLIHelpDoesNotRevealEnvironmentToken$", "--", "--help")
	command.Env = append(os.Environ(),
		"SLIVER_MCP_HELP_HELPER=1",
		"SLIVER_CONFIG=operator.cfg",
		"SLIVER_MCP_TOKEN="+secret,
	)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("run --help: %v; stdout = %q; stderr = %q", err, stdout.String(), stderr.String())
	}
	combined := stdout.String() + stderr.String()
	if strings.Contains(combined, secret) {
		t.Fatalf("--help leaked SLIVER_MCP_TOKEN: stdout = %q; stderr = %q", stdout.String(), stderr.String())
	}
	for _, defaultValue := range []string{"127.0.0.1:8080", "engagement_state.db", "work"} {
		if !strings.Contains(combined, defaultValue) {
			t.Errorf("--help omitted non-secret default %q: %q", defaultValue, combined)
		}
	}
}

func TestCLIRejectsInvalidTransport(t *testing.T) {
	_, err := parseCLI([]string{"--config", "operator.cfg", "--transport", "sse"}, testEnvironment(nil), testHome(t.TempDir()), &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "transport") {
		t.Fatalf("invalid transport error = %v", err)
	}
}

func TestCLIGeneratedHTTPTokenIs32BytesAndPrintedOnce(t *testing.T) {
	var diagnostics bytes.Buffer
	config, err := parseCLI([]string{"--config", "operator.cfg", "--transport", "http"}, testEnvironment(nil), testHome(t.TempDir()), &diagnostics)
	if err != nil {
		t.Fatalf("parse HTTP config: %v", err)
	}
	decoded, err := hex.DecodeString(config.token)
	if err != nil {
		t.Fatalf("generated token is not hexadecimal: %v", err)
	}
	if len(decoded) != 32 {
		t.Fatalf("generated token length = %d bytes, want 32", len(decoded))
	}
	if got := strings.Count(diagnostics.String(), config.token); got != 1 {
		t.Fatalf("generated token printed %d times, want once; diagnostics = %q", got, diagnostics.String())
	}
}

func TestCLIPrivateDefaultDirectoriesAndDatabase(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not meaningful on Windows")
	}
	home := t.TempDir()
	config, err := parseCLI([]string{"--config", "operator.cfg"}, testEnvironment(nil), testHome(home), &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if err := preparePrivatePaths(config); err != nil {
		t.Fatalf("prepare private paths: %v", err)
	}
	store, err := state.Open(config.stateDB)
	if err != nil {
		t.Fatalf("open state database: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("close state database: %v", err)
	}
	for path, want := range map[string]os.FileMode{
		filepath.Dir(config.stateDB): 0o700,
		config.workDir:               0o700,
		config.stateDB:               0o600,
	} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatalf("stat %s: %v", path, err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %04o, want %04o", path, got, want)
		}
	}
}

func TestStdioTransportRunsRealMCPServer(t *testing.T) {
	if os.Getenv("SLIVER_MCP_STDIO_HELPER") == "1" {
		separator := 0
		for i, argument := range os.Args {
			if argument == "--" {
				separator = i + 1
				break
			}
		}
		if separator == 0 {
			os.Exit(2)
		}
		if err := run(context.Background(), os.Args[separator:], os.Getenv, os.UserHomeDir, os.Stderr); err != nil {
			_, _ = os.Stderr.WriteString(err.Error() + "\n")
			os.Exit(1)
		}
		os.Exit(0)
	}

	temporary := t.TempDir()
	command := exec.Command(os.Args[0], "-test.run=^TestStdioTransportRunsRealMCPServer$", "--",
		"--config", filepath.Join(temporary, "unused-lazy-operator.cfg"),
		"--state-db", filepath.Join(temporary, "state.db"),
		"--work-dir", filepath.Join(temporary, "work"),
	)
	command.Env = append(os.Environ(), "SLIVER_MCP_STDIO_HELPER=1")
	var stderr bytes.Buffer
	command.Stderr = &stderr
	client := mcp.NewClient(&mcp.Implementation{Name: "stdio-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &mcp.CommandTransport{Command: command}, nil)
	if err != nil {
		t.Fatalf("connect stdio MCP client: %v; stderr = %q", err, stderr.String())
	}
	result, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "sliver_help"})
	if err != nil {
		_ = session.Close()
		t.Fatalf("call tool over stdio: %v; stderr = %q", err, stderr.String())
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok || !strings.Contains(text.Text, `"total_tools": 83`) {
		_ = session.Close()
		t.Fatalf("unexpected stdio tool result: %#v", result.Content)
	}
	if err := session.Close(); err != nil {
		t.Fatalf("close stdio session: %v; stderr = %q", err, stderr.String())
	}
	if strings.Contains(stderr.String(), "SLIVER_MCP_TOKEN") {
		t.Fatalf("stdio emitted HTTP token diagnostics: %q", stderr.String())
	}
}

type cliTestBackend struct {
	closed bool
}

func (*cliTestBackend) Do(context.Context, func(context.Context, rpcpb.SliverRPCClient) error) error {
	return nil
}
func (*cliTestBackend) Reconnect(context.Context) (*clientpb.Version, error) {
	return &clientpb.Version{}, nil
}
func (b *cliTestBackend) Close() error {
	b.closed = true
	return nil
}

type cliAuthorizationTransport struct {
	token string
}

func (t cliAuthorizationTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	clone.Header.Set("Authorization", t.token)
	return http.DefaultTransport.RoundTrip(clone)
}

func countCLIServerSessions(server *mcp.Server) int {
	count := 0
	for range server.Sessions() {
		count++
	}
	return count
}

func TestHTTPServeFinalSweepClosesLateInitializingSession(t *testing.T) {
	backend := &cliTestBackend{}
	service := mcpserver.New(mcpserver.Options{Backend: backend, WorkDir: t.TempDir()})
	defer service.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	baseHandler := mcpserver.HTTPHandler(service.Server, "http-token")
	gateNext := atomic.Bool{}
	initializeEntered := make(chan struct{})
	releaseInitialize := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(releaseInitialize) })
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if gateNext.CompareAndSwap(true, false) {
			close(initializeEntered)
			<-releaseInitialize
		}
		baseHandler.ServeHTTP(response, request)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	var diagnostics bytes.Buffer
	go func() {
		served <- serveHTTP(ctx, listener, service.Server, handler, &diagnostics)
	}()
	endpoint := "http://" + listener.Addr().String() + "/mcp"
	httpClient := &http.Client{Transport: cliAuthorizationTransport{token: "http-token"}}

	client := mcp.NewClient(&mcp.Implementation{Name: "early-shutdown-test", Version: "1.0.0"}, nil)
	sentinel, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             endpoint,
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		t.Fatalf("connect sentinel client: %v", err)
	}
	defer sentinel.Close()
	if got := countCLIServerSessions(service.Server); got != 1 {
		t.Fatalf("sessions before shutdown = %d, want sentinel session", got)
	}

	gateNext.Store(true)
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"late-initialize","version":"1.0.0"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	type initializeResult struct {
		response *http.Response
		err      error
	}
	initialized := make(chan initializeResult, 1)
	go func() {
		response, err := httpClient.Do(request)
		initialized <- initializeResult{response: response, err: err}
	}()
	select {
	case <-initializeEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("late initialize did not reach gated handler")
	}

	cancel()
	deadline := time.Now().Add(5 * time.Second)
	for countCLIServerSessions(service.Server) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("early shutdown sweep did not close sentinel session")
		}
		time.Sleep(time.Millisecond)
	}
	// The early sweep has now taken its snapshot and closed the sentinel. Let
	// the already-active initialize register a session after that sweep.
	releaseOnce.Do(func() { close(releaseInitialize) })

	var lateSessionID string
	select {
	case result := <-initialized:
		if result.err != nil {
			t.Fatalf("late initialize request: %v", result.err)
		}
		_, _ = io.Copy(io.Discard, result.response.Body)
		_ = result.response.Body.Close()
		if result.response.StatusCode != http.StatusOK {
			t.Fatalf("late initialize status = %d, want 200", result.response.StatusCode)
		}
		lateSessionID = result.response.Header.Get("Mcp-Session-Id")
		if lateSessionID == "" {
			t.Fatal("late initialize did not register an MCP session")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("late initialize did not complete")
	}
	select {
	case err := <-served:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serve HTTP: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP server did not finish shutdown")
	}
	if got := countCLIServerSessions(service.Server); got != 0 {
		t.Fatalf("late session %q survived final shutdown sweep: %d session(s) remain before Service.Close", lateSessionID, got)
	}
	if backend.closed {
		t.Fatal("backend closed before final MCP session verification")
	}
	if err := service.Close(); err != nil {
		t.Fatalf("close service: %v", err)
	}
}

func TestHTTPServeForcedCloseRejectsAcceptedButUntrackedHandler(t *testing.T) {
	tracker := &httpHandlerTracker{}
	activeEntered := make(chan struct{})
	releaseActive := make(chan struct{})
	lateEntered := make(chan struct{})
	var requestNumber atomic.Int32
	handler := http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		if requestNumber.Add(1) == 1 {
			close(activeEntered)
			<-releaseActive
		} else {
			close(lateEntered)
		}
		response.WriteHeader(http.StatusOK)
	})
	tracked := tracker.wrap(handler)

	activeDone := make(chan struct{})
	go func() {
		tracked.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/active", nil))
		close(activeDone)
	}()
	select {
	case <-activeEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("active request did not enter handler")
	}

	// Shutdown closes admission before forced Close and the final Wait. This
	// request represents one already accepted by net/http but not yet tracked.
	tracker.closeAdmission()
	waitDone := make(chan struct{})
	go func() {
		tracker.handlers.Wait()
		close(waitDone)
	}()
	lateResponse := httptest.NewRecorder()
	tracked.ServeHTTP(lateResponse, httptest.NewRequest(http.MethodGet, "/late", nil))
	if lateResponse.Code != http.StatusServiceUnavailable {
		t.Fatalf("late response status = %d, want 503", lateResponse.Code)
	}
	select {
	case <-lateEntered:
		t.Fatal("late request entered the application handler during shutdown")
	default:
	}

	close(releaseActive)
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("handler wait did not finish")
	}
	select {
	case <-activeDone:
	case <-time.After(5 * time.Second):
		t.Fatal("active request did not finish")
	}
}

func TestHTTPServeForcedCloseWaitsForLateInitializeHandler(t *testing.T) {
	backend := &cliTestBackend{}
	service := mcpserver.New(mcpserver.Options{Backend: backend, WorkDir: t.TempDir()})
	defer service.Close()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	baseHandler := mcpserver.HTTPHandler(service.Server, "http-token")
	gateNext := atomic.Bool{}
	gateNext.Store(true)
	initializeEntered := make(chan struct{})
	initializeExited := make(chan struct{})
	releaseInitialize := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(releaseInitialize) })
	handler := http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if gateNext.CompareAndSwap(true, false) {
			close(initializeEntered)
			<-releaseInitialize
			baseHandler.ServeHTTP(response, request.WithContext(context.WithoutCancel(request.Context())))
			close(initializeExited)
			return
		}
		baseHandler.ServeHTTP(response, request)
	})

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	shutdownTimeout := 25 * time.Millisecond
	served := make(chan error, 1)
	var diagnostics bytes.Buffer
	go func() {
		served <- serveHTTPWithShutdownTimeout(ctx, listener, service.Server, handler, &diagnostics, shutdownTimeout)
	}()
	endpoint := "http://" + listener.Addr().String() + "/mcp"
	httpClient := &http.Client{Transport: cliAuthorizationTransport{token: "http-token"}}
	request, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"forced-close-initialize","version":"1.0.0"}}}`))
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json, text/event-stream")
	requestDone := make(chan struct{})
	go func() {
		response, _ := httpClient.Do(request)
		if response != nil {
			_, _ = io.Copy(io.Discard, response.Body)
			_ = response.Body.Close()
		}
		close(requestDone)
	}()
	select {
	case <-initializeEntered:
	case <-time.After(5 * time.Second):
		t.Fatal("initialize did not reach gated handler")
	}

	cancel()
	returnedEarly := false
	var serveErr error
	select {
	case serveErr = <-served:
		returnedEarly = true
		// Match run's deferred ownership: an early serveHTTP return permits
		// Service.Close even though the initialize handler is still blocked.
		_ = service.Close()
	case <-time.After(shutdownTimeout + 100*time.Millisecond):
	}
	releaseOnce.Do(func() { close(releaseInitialize) })
	select {
	case <-initializeExited:
	case <-time.After(5 * time.Second):
		t.Fatal("initialize handler did not exit after release")
	}
	if !returnedEarly {
		select {
		case serveErr = <-served:
		case <-time.After(5 * time.Second):
			t.Fatal("serveHTTP did not return after the initialize handler exited")
		}
	}
	select {
	case <-requestDone:
	case <-time.After(5 * time.Second):
		t.Fatal("initialize client did not finish")
	}
	if !errors.Is(serveErr, context.DeadlineExceeded) {
		t.Fatalf("serveHTTP error = %v, want Shutdown deadline exceeded as evidence of the forced Close branch", serveErr)
	}
	remaining := countCLIServerSessions(service.Server)
	if returnedEarly || remaining != 0 {
		t.Fatalf("forced Close lifecycle violation: serveHTTP returned before handler = %t, backend closed = %t, sessions after handler = %d", returnedEarly, backend.closed, remaining)
	}
	if backend.closed {
		t.Fatal("backend closed before the handler and final session sweep completed")
	}
	if err := service.Close(); err != nil {
		t.Fatalf("close service: %v", err)
	}
}

func TestHTTPServeGracefulShutdownClosesStandaloneSSE(t *testing.T) {
	backend := &cliTestBackend{}
	service := mcpserver.New(mcpserver.Options{Backend: backend, WorkDir: t.TempDir()})
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	var diagnostics bytes.Buffer
	go func() {
		served <- serveHTTP(ctx, listener, service.Server, mcpserver.HTTPHandler(service.Server, "http-token"), &diagnostics)
	}()

	client := mcp.NewClient(&mcp.Implementation{Name: "shutdown-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   "http://" + listener.Addr().String() + "/mcp",
		HTTPClient: &http.Client{Transport: cliAuthorizationTransport{token: "http-token"}},
		MaxRetries: -1,
	}, &mcp.ClientSessionOptions{ProtocolVersion: "2025-11-25"})
	if err != nil {
		cancel()
		<-served
		t.Fatalf("connect HTTP client: %v", err)
	}
	defer session.Close()
	if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "sliver_help"}); err != nil {
		t.Fatalf("call tool: %v", err)
	}
	waited := make(chan error, 1)
	go func() { waited <- session.Wait() }()
	cancel()
	select {
	case err := <-served:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			t.Fatalf("serve HTTP: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("HTTP server did not shut down")
	}
	select {
	case <-waited:
	case <-time.After(5 * time.Second):
		t.Fatal("standalone SSE did not close during graceful shutdown")
	}
	if backend.closed {
		t.Fatal("backend was closed by HTTP serving instead of owning service")
	}
	if err := service.Close(); err != nil {
		t.Fatalf("close service: %v", err)
	}
	if !backend.closed {
		t.Fatal("backend was not closed after HTTP shutdown")
	}
	if diagnostics.Len() != 0 {
		t.Fatalf("unexpected diagnostics: %q", diagnostics.String())
	}
}
