package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
)

type websitesRPC struct {
	rpcpb.SliverRPCClient

	addReq         *clientpb.WebsiteAddContent
	websitesResult *clientpb.Websites
	rpcErr         error
	calls          []string
}

func (f *websitesRPC) WebsiteAddContent(_ context.Context, req *clientpb.WebsiteAddContent, _ ...grpc.CallOption) (*clientpb.Website, error) {
	f.addReq = req
	f.calls = append(f.calls, "website_add")
	return &clientpb.Website{Name: req.Name, Contents: req.Contents}, f.rpcErr
}

func (f *websitesRPC) Websites(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Websites, error) {
	f.calls = append(f.calls, "websites")
	if f.websitesResult != nil {
		return f.websitesResult, f.rpcErr
	}
	return &clientpb.Websites{}, f.rpcErr
}

func websitesClient(t *testing.T, rpc *websitesRPC) (*mcp.ClientSession, *inventoryBackend) {
	t.Helper()
	backend := &inventoryBackend{rpc: rpc}
	return connectInventoryClient(t, backend, nil), backend
}

func TestWebsiteAddContentMapDefaultAndCustomType(t *testing.T) {
	data := []byte{0, 1, 2, 0xff}
	localPath := binaryFixture(t, "payload.bin", data)
	rpc := &websitesRPC{}
	client, _ := websitesClient(t, rpc)

	result := callInventoryTool(t, client, "sliver_website_add", map[string]any{
		"website_name": "staging", "web_path": "/payload.bin", "local_path": localPath,
	})
	output := decodeInventoryResult(t, result)
	if output["status"] != "added" || output["website"] != "staging" || output["path"] != "/payload.bin" || output["size"] != float64(4) || output["content_type"] != "application/octet-stream" {
		t.Fatalf("website add output = %#v", output)
	}
	if rpc.addReq.Name != "staging" || len(rpc.addReq.Contents) != 1 {
		t.Fatalf("website add request = %#v", rpc.addReq)
	}
	content := rpc.addReq.Contents["/payload.bin"]
	if content == nil || content.Path != "/payload.bin" || content.ContentType != "application/octet-stream" || !reflect.DeepEqual(content.Content, data) || content.OriginalFile != "payload.bin" || !content.ReplaceContent {
		t.Fatalf("website content = %#v", content)
	}

	result = callInventoryTool(t, client, "sliver_website_add", map[string]any{
		"website_name": "staging", "web_path": "/custom", "local_path": localPath, "content_type": "text/plain",
	})
	if result.IsError || rpc.addReq.Contents["/custom"].ContentType != "text/plain" {
		t.Fatalf("custom content type result/request = %q / %#v", resultText(t, result), rpc.addReq)
	}
}

func TestWebsiteAddEmptyFileReplacesContent(t *testing.T) {
	localPath := binaryFixture(t, "empty.bin", []byte{})
	rpc := &websitesRPC{}
	client, _ := websitesClient(t, rpc)
	result := callInventoryTool(t, client, "sliver_website_add", map[string]any{
		"website_name": "staging", "web_path": "/empty", "local_path": localPath,
	})
	if result.IsError || rpc.addReq.Contents["/empty"] == nil || len(rpc.addReq.Contents["/empty"].Content) != 0 || !rpc.addReq.Contents["/empty"].ReplaceContent {
		t.Fatalf("empty website content result/request = %q / %#v", resultText(t, result), rpc.addReq)
	}
}

func TestWebsitesListingAndEmptyResult(t *testing.T) {
	rpc := &websitesRPC{websitesResult: &clientpb.Websites{Websites: []*clientpb.Website{
		{Name: "one", Contents: map[string]*clientpb.WebContent{"/a": {Path: "/a"}, "/b": {Path: "/b"}}},
		{Name: "two", Contents: map[string]*clientpb.WebContent{}},
	}}}
	client, _ := websitesClient(t, rpc)
	result := callInventoryTool(t, client, "sliver_websites", nil)
	var rows []map[string]any
	if err := json.Unmarshal([]byte(resultText(t, result)), &rows); err != nil {
		t.Fatalf("websites JSON: %v", err)
	}
	if result.IsError || len(rows) != 2 || rows[0]["name"] != "one" || rows[0]["content_count"] != float64(2) || rows[1]["name"] != "two" || rows[1]["content_count"] != float64(0) {
		t.Fatalf("website rows = %#v", rows)
	}

	rpc.websitesResult = &clientpb.Websites{}
	result = callInventoryTool(t, client, "sliver_websites", nil)
	if result.IsError || resultText(t, result) != "No websites configured." {
		t.Fatalf("empty websites result = %q", resultText(t, result))
	}
}

func TestWebsiteAddValidatesBeforeReadingOrRPC(t *testing.T) {
	localPath := binaryFixture(t, "payload.bin", []byte{1})
	tests := []struct {
		name string
		args map[string]any
	}{
		{"website_name", map[string]any{"website_name": "", "web_path": "/payload", "local_path": localPath}},
		{"web_path", map[string]any{"website_name": "staging", "web_path": "", "local_path": localPath}},
		{"local_path", map[string]any{"website_name": "staging", "web_path": "/payload", "local_path": ""}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			rpc := &websitesRPC{}
			client, backend := websitesClient(t, rpc)
			result := callInventoryTool(t, client, "sliver_website_add", test.args)
			if !result.IsError || backend.doCalls != 0 {
				t.Fatalf("validation result/calls = %q / %d", resultText(t, result), backend.doCalls)
			}
		})
	}

	t.Run("missing_file", func(t *testing.T) {
		rpc := &websitesRPC{}
		client, backend := websitesClient(t, rpc)
		missing := filepath.Join(t.TempDir(), "missing.bin")
		result := callInventoryTool(t, client, "sliver_website_add", map[string]any{"website_name": "staging", "web_path": "/missing", "local_path": missing})
		if !result.IsError || !strings.Contains(resultText(t, result), "no such file") || backend.doCalls != 0 {
			t.Fatalf("missing file result/calls = %q / %d", resultText(t, result), backend.doCalls)
		}
	})
}

func TestWebsiteTransportErrors(t *testing.T) {
	localPath := binaryFixture(t, "payload.bin", []byte{1})
	for _, tool := range []struct {
		name string
		args map[string]any
	}{
		{"sliver_website_add", map[string]any{"website_name": "staging", "web_path": "/payload", "local_path": localPath}},
		{"sliver_websites", nil},
	} {
		t.Run(tool.name, func(t *testing.T) {
			rpc := &websitesRPC{rpcErr: errors.New("website unavailable")}
			client, _ := websitesClient(t, rpc)
			result := callInventoryTool(t, client, tool.name, tool.args)
			if !result.IsError || resultText(t, result) != "website unavailable" {
				t.Fatalf("transport error result = %q", resultText(t, result))
			}
		})
	}
}
