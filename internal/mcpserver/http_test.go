package mcpserver

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const testHTTPToken = "test-token-with-at-least-32-bytes"

type authorizationRoundTripper struct {
	base          http.RoundTripper
	authorization string
}

func (t authorizationRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	clone := request.Clone(request.Context())
	clone.Header = request.Header.Clone()
	clone.Header.Set("Authorization", t.authorization)
	base := t.base
	if base == nil {
		base = http.DefaultTransport
	}
	return base.RoundTrip(clone)
}

func newHTTPTestService(t *testing.T) (*Service, *fakeBackend) {
	t.Helper()
	backend := &fakeBackend{}
	service := New(Options{Backend: backend, WorkDir: t.TempDir(), Version: "http-test"})
	t.Cleanup(func() {
		if err := service.Close(); err != nil {
			t.Errorf("close service: %v", err)
		}
	})
	return service, backend
}

func newHTTPClientTransport(endpoint, authorization string, disableStandaloneSSE bool) *mcp.StreamableClientTransport {
	return &mcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{Transport: authorizationRoundTripper{
			authorization: authorization,
		}},
		DisableStandaloneSSE: disableStandaloneSSE,
		MaxRetries:           -1,
	}
}

func connectHTTPClient(t *testing.T, endpoint, authorization string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "http-test-client", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), newHTTPClientTransport(endpoint, authorization, true), nil)
	if err != nil {
		t.Fatalf("connect MCP client: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
}

func TestHTTPAuthenticationRequiredForEveryMCPMethod(t *testing.T) {
	service, _ := newHTTPTestService(t)
	server := httptest.NewServer(HTTPHandler(service.Server, testHTTPToken))
	t.Cleanup(server.Close)

	for _, method := range []string{http.MethodGet, http.MethodPost, http.MethodDelete} {
		for _, test := range []struct {
			name          string
			authorization string
		}{
			{name: "missing"},
			{name: "wrong", authorization: "wrong-token"},
			{name: "wrong Bearer", authorization: "Bearer wrong-token"},
		} {
			t.Run(method+" "+test.name, func(t *testing.T) {
				request, err := http.NewRequest(method, server.URL+"/mcp", strings.NewReader(`{}`))
				if err != nil {
					t.Fatal(err)
				}
				request.Header.Set("Content-Type", "application/json")
				request.Header.Set("Accept", "application/json, text/event-stream")
				if test.authorization != "" {
					request.Header.Set("Authorization", test.authorization)
				}
				response, err := server.Client().Do(request)
				if err != nil {
					t.Fatalf("request: %v", err)
				}
				defer response.Body.Close()
				_, _ = io.Copy(io.Discard, response.Body)
				if response.StatusCode != http.StatusUnauthorized {
					t.Fatalf("status = %d, want 401", response.StatusCode)
				}
			})
		}
	}
}

func TestHTTPRawAndBearerAuthenticationRunRealTool(t *testing.T) {
	service, _ := newHTTPTestService(t)
	server := httptest.NewServer(HTTPHandler(service.Server, testHTTPToken))
	t.Cleanup(server.Close)

	for _, test := range []struct {
		name          string
		authorization string
	}{
		{name: "raw", authorization: testHTTPToken},
		{name: "Bearer", authorization: "Bearer " + testHTTPToken},
	} {
		t.Run(test.name, func(t *testing.T) {
			session := connectHTTPClient(t, server.URL+"/mcp", test.authorization)
			result, err := session.CallTool(context.Background(), &mcp.CallToolParams{
				Name: "sliver_help",
			})
			if err != nil {
				t.Fatalf("call sliver_help: %v", err)
			}
			if result.IsError {
				t.Fatalf("sliver_help returned an error: %s", resultText(t, result))
			}
			if text := resultText(t, result); !strings.Contains(text, `"total_tools": 83`) {
				t.Fatalf("sliver_help result did not come from the real 83-tool service: %s", text)
			}
		})
	}
}

func TestHTTPAuthenticatedDELETERemovesSession(t *testing.T) {
	service, _ := newHTTPTestService(t)
	server := httptest.NewServer(HTTPHandler(service.Server, testHTTPToken))
	t.Cleanup(server.Close)

	session := connectHTTPClient(t, server.URL+"/mcp", testHTTPToken)
	if session.ID() == "" {
		t.Fatal("initialized MCP session has no ID")
	}
	if countServerSessions(service.Server) != 1 {
		t.Fatal("initialized MCP session was not registered")
	}

	request, err := http.NewRequest(http.MethodDelete, server.URL+"/mcp", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+testHTTPToken)
	request.Header.Set("Mcp-Session-Id", session.ID())
	response, err := server.Client().Do(request)
	if err != nil {
		t.Fatalf("DELETE: %v", err)
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE status = %d, want 204", response.StatusCode)
	}
	if got := countServerSessions(service.Server); got != 0 {
		t.Fatalf("server sessions after DELETE = %d, want 0", got)
	}
}

func countServerSessions(server *mcp.Server) int {
	count := 0
	for range server.Sessions() {
		count++
	}
	return count
}

func TestHTTPOnlyServesExactMCPPath(t *testing.T) {
	service, _ := newHTTPTestService(t)
	server := httptest.NewServer(HTTPHandler(service.Server, testHTTPToken))
	t.Cleanup(server.Close)

	for _, path := range []string{"/", "/sse", "/mcp/", "/messages", "/not-mcp"} {
		t.Run(path, func(t *testing.T) {
			response, err := server.Client().Get(server.URL + path)
			if err != nil {
				t.Fatalf("GET %s: %v", path, err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusNotFound {
				t.Fatalf("GET %s without authentication returned %d, want 404", path, response.StatusCode)
			}
		})
	}
}

func TestHTTPRejectsDNSRebindingHostAndMaliciousOrigin(t *testing.T) {
	service, _ := newHTTPTestService(t)
	server := httptest.NewServer(HTTPHandler(service.Server, testHTTPToken))
	t.Cleanup(server.Close)

	t.Run("Host", func(t *testing.T) {
		request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Host = "attacker.example"
		request.Header.Set("Authorization", testHTTPToken)
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", response.StatusCode)
		}
	})

	t.Run("Origin", func(t *testing.T) {
		request, err := http.NewRequest(http.MethodPost, server.URL+"/mcp", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", testHTTPToken)
		request.Header.Set("Origin", "https://attacker.example")
		response, err := server.Client().Do(request)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusForbidden {
			t.Fatalf("status = %d, want 403", response.StatusCode)
		}
	})
}

func TestHTTPShutdownClosesStandaloneSSEBeforeBackend(t *testing.T) {
	service, backend := newHTTPTestService(t)
	handler := HTTPHandler(service.Server, testHTTPToken)
	server := httptest.NewUnstartedServer(handler)
	server.Config.RegisterOnShutdown(func() {
		for session := range service.Server.Sessions() {
			_ = session.Close()
		}
	})
	server.Start()
	t.Cleanup(server.Close)

	client := mcp.NewClient(&mcp.Implementation{Name: "http-shutdown-test", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), newHTTPClientTransport(server.URL+"/mcp", testHTTPToken, false), &mcp.ClientSessionOptions{
		ProtocolVersion: "2025-11-25",
	})
	if err != nil {
		t.Fatalf("connect with standalone SSE: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	if _, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "sliver_help"}); err != nil {
		t.Fatalf("call tool: %v", err)
	}

	waited := make(chan error, 1)
	go func() { waited <- session.Wait() }()
	shutdownContext, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := server.Config.Shutdown(shutdownContext); err != nil {
		t.Fatalf("shutdown HTTP server: %v", err)
	}
	select {
	case err := <-waited:
		if err != nil {
			t.Logf("client session ended after server shutdown: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("standalone SSE client remained blocked after HTTP shutdown")
	}
	if got := countServerSessions(service.Server); got != 0 {
		t.Fatalf("server sessions after shutdown = %d, want 0", got)
	}
	if backend.closed {
		t.Fatal("backend closed before MCP sessions and HTTP handlers exited")
	}
	if err := service.Close(); err != nil {
		t.Fatalf("close service: %v", err)
	}
	if !backend.closed {
		t.Fatal("service cleanup did not close backend")
	}
}
