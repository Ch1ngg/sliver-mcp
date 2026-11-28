package mcpserver

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"golang.org/x/text/encoding/simplifiedchinese"
	"google.golang.org/grpc"
)

type consoleBackend struct{ rpc *consoleRPC }

func (b *consoleBackend) Do(ctx context.Context, fn func(context.Context, rpcpb.SliverRPCClient) error) error {
	return fn(ctx, b.rpc)
}
func (b *consoleBackend) Reconnect(context.Context) (*clientpb.Version, error) {
	return &clientpb.Version{Major: 1, Minor: 7, Patch: 9}, nil
}
func (b *consoleBackend) Close() error { return nil }

type consoleRPC struct {
	rpcpb.SliverRPCClient
	mu         sync.Mutex
	page       int
	stdout     []byte
	stderr     []byte
	status     uint32
	queryErr   error
	chcpCalls  int
	totalCalls int
}

func (r *consoleRPC) Execute(_ context.Context, req *sliverpb.ExecuteReq, _ ...grpc.CallOption) (*sliverpb.Execute, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.totalCalls++
	if req.Path == "cmd.exe" && len(req.Args) == 2 && req.Args[0] == "/c" && req.Args[1] == "chcp" {
		r.chcpCalls++
		if r.queryErr != nil {
			return nil, r.queryErr
		}
		return &sliverpb.Execute{Stdout: []byte("Console code page: " + strconv.Itoa(r.page)), Response: &commonpb.Response{}}, nil
	}
	return &sliverpb.Execute{Stdout: r.stdout, Stderr: r.stderr, Status: r.status, Response: &commonpb.Response{}}, nil
}

func gbkBytes(t *testing.T, value string) []byte {
	t.Helper()
	encoded, err := simplifiedchinese.GB18030.NewEncoder().Bytes([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestExecuteDecodesCP936AndCachesCodePage(t *testing.T) {
	rpc := &consoleRPC{page: 936, stdout: gbkBytes(t, "Microsoft Windows [版本 10.0.19044.1620]")}
	service := &Service{backend: &consoleBackend{rpc: rpc}}
	for range 2 {
		result, _, err := service.execute(context.Background(), nil, executeInput{SessionID: "windows", Exe: "cmd.exe", Args: "/c ver"})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError || !strings.Contains(resultText(t, result), "版本 10.0.19044.1620") {
			t.Fatalf("decoded output = %q (isError=%t)", resultText(t, result), result.IsError)
		}
	}
	if rpc.chcpCalls != 1 {
		t.Fatalf("chcp calls = %d, want 1 cached query", rpc.chcpCalls)
	}
}

func TestExecutePreservesUTF8WithoutCodePageQuery(t *testing.T) {
	rpc := &consoleRPC{page: 936, stdout: []byte("版本")}
	service := &Service{backend: &consoleBackend{rpc: rpc}}
	result, _, err := service.execute(context.Background(), nil, executeInput{SessionID: "windows", Exe: "cmd.exe", Args: "/c ver"})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(resultText(t, result), "版本") {
		t.Fatalf("output = %q", resultText(t, result))
	}
	if rpc.chcpCalls != 0 {
		t.Fatalf("chcp calls = %d, want 0 for valid UTF-8", rpc.chcpCalls)
	}
}

func TestExecuteDecodesWindows1252(t *testing.T) {
	rpc := &consoleRPC{page: 1252, stdout: []byte{0xE9}}
	service := &Service{backend: &consoleBackend{rpc: rpc}}
	result, _, err := service.execute(context.Background(), nil, executeInput{SessionID: "windows", Exe: "cmd.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError || !strings.Contains(resultText(t, result), "é") {
		t.Fatalf("output = %q", resultText(t, result))
	}
}

func TestExecuteRejectsUnknownCodePage(t *testing.T) {
	rpc := &consoleRPC{page: 42424, stdout: []byte{0xFF}}
	service := &Service{backend: &consoleBackend{rpc: rpc}}
	result, _, err := service.execute(context.Background(), nil, executeInput{SessionID: "windows", Exe: "cmd.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(resultText(t, result), "unsupported console code page 42424") {
		t.Fatalf("output = %q", resultText(t, result))
	}
}

func TestExecuteReportsCodePageQueryFailure(t *testing.T) {
	rpc := &consoleRPC{page: 936, stdout: []byte{0xFF}, queryErr: errors.New("chcp unavailable")}
	service := &Service{backend: &consoleBackend{rpc: rpc}}
	result, _, err := service.execute(context.Background(), nil, executeInput{SessionID: "windows", Exe: "cmd.exe"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(resultText(t, result), "chcp unavailable") {
		t.Fatalf("output = %q", resultText(t, result))
	}
}

func TestExecuteStatusErrorDecodesCP936Stderr(t *testing.T) {
	rpc := &consoleRPC{page: 936, status: 1, stderr: gbkBytes(t, "拒绝访问")}
	service := &Service{backend: &consoleBackend{rpc: rpc}}
	_, err := service.executeOnSession(context.Background(), "windows", "cmd.exe", []string{"/c", "dir"})
	if err == nil || !strings.Contains(err.Error(), "拒绝访问") || !strings.Contains(err.Error(), "status 1") {
		t.Fatalf("error = %v", err)
	}
	if rpc.chcpCalls != 1 {
		t.Fatalf("chcp calls = %d, want 1", rpc.chcpCalls)
	}
}
