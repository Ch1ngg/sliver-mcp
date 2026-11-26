package mcpserver

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func textResult(text string, isError bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{
		Content: []mcp.Content{&mcp.TextContent{Text: text}},
		IsError: isError,
	}
}

func errorResult(err error) *mcp.CallToolResult {
	return textResult(err.Error(), true)
}

// jsonResult returns stable, indented JSON as MCP text content.
func jsonResult(value any) *mcp.CallToolResult {
	encoded, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return errorResult(fmt.Errorf("encode tool result: %w", err))
	}
	return textResult(string(encoded), false)
}

// rpcResult converts transport and embedded Sliver failures to MCP tool
// errors rather than allowing a response body to masquerade as success.
func rpcResult(value any, response *commonpb.Response, rpcErr error) *mcp.CallToolResult {
	if rpcErr != nil {
		return errorResult(rpcErr)
	}
	if response != nil && response.Err != "" {
		return errorResult(errors.New(response.Err))
	}
	return jsonResult(value)
}
