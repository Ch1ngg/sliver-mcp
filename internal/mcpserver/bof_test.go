package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"google.golang.org/grpc"
)

type bofBackend struct{ rpc *bofRPC }

func (b *bofBackend) Do(ctx context.Context, fn func(context.Context, rpcpb.SliverRPCClient) error) error {
	return fn(ctx, b.rpc)
}
func (b *bofBackend) Reconnect(context.Context) (*clientpb.Version, error) {
	return &clientpb.Version{Major: 1, Minor: 7, Patch: 9}, nil
}
func (b *bofBackend) Close() error { return nil }

type bofRPC struct {
	rpcpb.SliverRPCClient
	req         *sliverpb.CallExtensionReq
	result      *sliverpb.CallExtension
	responseErr string
	calls       int
}

func (r *bofRPC) CallExtension(_ context.Context, req *sliverpb.CallExtensionReq, _ ...grpc.CallOption) (*sliverpb.CallExtension, error) {
	r.calls++
	r.req = req
	if r.result != nil {
		return r.result, nil
	}
	return &sliverpb.CallExtension{
		Output: []byte("BOF_OK"), Response: &commonpb.Response{Err: r.responseErr},
		BOFOutputs: []*sliverpb.BOFOutput{{Type: 0, Data: []byte("BOF_OK")}, {Type: 1, Data: []byte{0xFF}}},
	}, nil
}

func TestExecuteBOFRequestAndTypedOutput(t *testing.T) {
	t.Setenv("SLIVER_OPSEC_MODE", "silent")
	rpc := &bofRPC{}
	service := &Service{backend: &bofBackend{rpc: rpc}}
	path := binaryFixture(t, "test.obj", []byte{0x4d, 0x5a})
	result, _, err := service.executeBOF(context.Background(), nil, executeBOFInput{SessionID: "windows", BOFPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("result = %q", resultText(t, result))
	}
	if rpc.req.Export != "go" || !rpc.req.IsBOF || !rpc.req.WantBOFOutputs || rpc.req.Request.SessionID != "windows" {
		t.Fatalf("request = %#v", rpc.req)
	}
	digest := sha256.Sum256([]byte{0x4d, 0x5a})
	if rpc.req.Name != hex.EncodeToString(digest[:]) {
		t.Fatalf("name = %q", rpc.req.Name)
	}
	if len(rpc.req.Args) != 4 {
		t.Fatalf("args = %v, want four-byte empty buffer", rpc.req.Args)
	}
	text := resultText(t, result)
	if !strings.Contains(text, `"status": "completed"`) || !strings.Contains(text, "BOF_OK") || !strings.Contains(text, base64.StdEncoding.EncodeToString([]byte{0xFF})) {
		t.Fatalf("output = %q", text)
	}
}

func TestExecuteBOFArgumentValidation(t *testing.T) {
	t.Setenv("SLIVER_OPSEC_MODE", "silent")
	rpc := &bofRPC{}
	service := &Service{backend: &bofBackend{rpc: rpc}}
	path := binaryFixture(t, "test.obj", []byte{1})
	packed := base64.StdEncoding.EncodeToString([]byte{4, 0, 0, 0, 1, 2, 3, 4})
	result, _, err := service.executeBOF(context.Background(), nil, executeBOFInput{SessionID: "windows", BOFPath: path, ArgsBase64: packed, EntryPoint: "start"})
	if err != nil || result.IsError {
		t.Fatalf("result/error = %q / %v", resultText(t, result), err)
	}
	if rpc.req.Export != "start" || len(rpc.req.Args) != 8 {
		t.Fatalf("request = %#v", rpc.req)
	}
	for _, encoded := range []string{"not-base64", base64.StdEncoding.EncodeToString([]byte{1}), base64.StdEncoding.EncodeToString([]byte{9, 0, 0, 0, 1})} {
		result, _, err = service.executeBOF(context.Background(), nil, executeBOFInput{SessionID: "windows", BOFPath: path, ArgsBase64: encoded})
		if err != nil {
			t.Fatal(err)
		}
		if !result.IsError {
			t.Fatalf("invalid args %q succeeded: %q", encoded, resultText(t, result))
		}
	}
	if rpc.calls != 1 {
		t.Fatalf("RPC calls = %d, want only valid argument call", rpc.calls)
	}
	rpc.responseErr = "load BOF failed"
	result, _, err = service.executeBOF(context.Background(), nil, executeBOFInput{SessionID: "windows", BOFPath: path})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || !strings.Contains(resultText(t, result), "load BOF failed") {
		t.Fatalf("embedded error = %q", resultText(t, result))
	}
}

func TestDefaultHostProcessAndSideloadFlags(t *testing.T) {
	rpc := &executionRPC{}
	client := executionClient(t, rpc)
	assembly := binaryFixture(t, "assembly.exe", []byte{1})
	dll := binaryFixture(t, "library.dll", []byte{2})
	result := client.call("sliver_execute_assembly", map[string]any{"session_id": "s1", "assembly_path": assembly})
	if result.IsError || rpc.assemblyReq.Process != defaultWindowsHostProcess {
		t.Fatalf("assembly process = %q, result = %q", rpc.assemblyReq.Process, resultText(t, result))
	}
	result = client.call("sliver_sideload", map[string]any{"session_id": "s1", "dll_path": dll})
	if result.IsError || rpc.sideloadReq.ProcessName != defaultWindowsHostProcess || !rpc.sideloadReq.IsDLL || !rpc.sideloadReq.Kill {
		t.Fatalf("sideload request = %#v, result = %q", rpc.sideloadReq, resultText(t, result))
	}
}

func TestPackedBOFArgumentsRejectsLengthMismatch(t *testing.T) {
	if _, err := packedBOFArguments(base64.StdEncoding.EncodeToString([]byte{2, 0, 0, 0, 1})); err == nil {
		t.Fatal("expected packed argument length mismatch to fail")
	}
}
