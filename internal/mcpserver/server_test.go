package mcpserver

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func resultText(t *testing.T, result *mcp.CallToolResult) string {
	t.Helper()
	if result == nil || len(result.Content) != 1 {
		t.Fatalf("result content = %#v, want one item", result)
	}
	text, ok := result.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("content type = %T, want *mcp.TextContent", result.Content[0])
	}
	return text.Text
}

func TestJSONResultUsesIndentedText(t *testing.T) {
	result := jsonResult(map[string]any{"status": "ok", "count": 2})
	if result.IsError {
		t.Fatal("successful JSON result marked as error")
	}
	want := "{\n  \"count\": 2,\n  \"status\": \"ok\"\n}"
	if got := resultText(t, result); got != want {
		t.Fatalf("JSON text:\n%s\nwant:\n%s", got, want)
	}
}

func TestRPCResultPropagatesEmbeddedError(t *testing.T) {
	result := rpcResult(map[string]string{"status": "success"}, &commonpb.Response{Err: "implant denied"}, nil)
	if !result.IsError {
		t.Fatal("embedded RPC failure did not set IsError")
	}
	text := resultText(t, result)
	if text != "implant denied" {
		t.Fatalf("error text = %q, want embedded error", text)
	}
	if strings.Contains(text, "success") {
		t.Fatalf("error result contains fabricated success content: %q", text)
	}
}

func TestRPCResultPropagatesTransportError(t *testing.T) {
	result := rpcResult(map[string]string{"status": "success"}, nil, errors.New("rpc unavailable"))
	if !result.IsError {
		t.Fatal("transport failure did not set IsError")
	}
	if got := resultText(t, result); got != "rpc unavailable" {
		t.Fatalf("error text = %q", got)
	}
}

func TestJSONResultMarshalFailureIsError(t *testing.T) {
	result := jsonResult(make(chan int))
	if !result.IsError {
		t.Fatal("JSON marshal failure did not set IsError")
	}
	if got := resultText(t, result); !strings.Contains(got, "unsupported type") {
		t.Fatalf("marshal error text = %q", got)
	}
}

type fakeBackend struct {
	closed bool
}

func (*fakeBackend) Do(context.Context, func(context.Context, rpcpb.SliverRPCClient) error) error {
	return nil
}
func (*fakeBackend) Reconnect(context.Context) (*clientpb.Version, error) {
	return &clientpb.Version{}, nil
}
func (f *fakeBackend) Close() error {
	f.closed = true
	return nil
}

type recordingCloser struct {
	closed bool
}

func (c *recordingCloser) Close() error {
	c.closed = true
	return nil
}

func TestServiceConstructionAndClose(t *testing.T) {
	backend := &fakeBackend{}
	service := New(Options{Backend: backend, WorkDir: t.TempDir(), Version: "test-version"})
	if service.Server == nil {
		t.Fatal("Server is nil")
	}
	if service.backend != backend || service.workDir == "" {
		t.Fatal("Service did not retain its dependencies")
	}
	closer := &recordingCloser{}
	if err := service.addCloser(closer); err != nil {
		t.Fatalf("addCloser: %v", err)
	}
	if err := service.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if !closer.closed || !backend.closed {
		t.Fatal("Close did not close registered closer and backend")
	}
	if err := service.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	lateCloser := &recordingCloser{}
	if err := service.addCloser(lateCloser); err != nil {
		t.Fatalf("addCloser after Close: %v", err)
	}
	if !lateCloser.closed {
		t.Fatal("closer registered after Close was not closed immediately")
	}
}

var _ io.Closer = (*recordingCloser)(nil)
