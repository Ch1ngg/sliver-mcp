package mcpserver

import (
	"context"

	"github.com/Ch1ngg/sliver-mcp/internal/pivot"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type socksStartInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Bind      string `json:"bind,omitempty" jsonschema:"local SOCKS bind address (default 127.0.0.1:1081; port 0 selects a free port)"`
	Username  string `json:"username,omitempty" jsonschema:"optional SOCKS username"`
	Password  string `json:"password,omitempty" jsonschema:"optional SOCKS password"`
}

type socksStopInput struct {
	SocksID   uint64 `json:"socks_id,omitempty" jsonschema:"local SOCKS proxy ID"`
	SessionID string `json:"session_id,omitempty" jsonschema:"stop all SOCKS proxies for this session"`
}

type portfwdAddInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Bind      string `json:"bind" jsonschema:"local TCP bind address; port 0 selects a free port"`
	Remote    string `json:"remote" jsonschema:"remote host:port reached through the implant"`
}

type portfwdListInput struct {
	SessionID string `json:"session_id,omitempty" jsonschema:"optional exact session filter"`
}

type portfwdRemoveInput struct {
	PortfwdID uint64 `json:"portfwd_id" jsonschema:"local port-forward ID"`
	SessionID string `json:"session_id,omitempty" jsonschema:"optional owning session ID"`
}

type socksStopOutput struct {
	Status  string            `json:"status"`
	Count   int               `json:"count"`
	Stopped []pivot.SOCKSInfo `json:"stopped"`
}

type portfwdRemoveOutput struct {
	Status  string                `json:"status"`
	Removed pivot.PortForwardInfo `json:"removed"`
}

func (s *Service) socksStart(ctx context.Context, _ *mcp.CallToolRequest, input socksStartInput) (*mcp.CallToolResult, any, error) {
	info, err := s.pivots.StartSOCKS(ctx, input.SessionID, input.Bind, input.Username, input.Password)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(info), nil, nil
}

func (s *Service) socksStop(_ context.Context, _ *mcp.CallToolRequest, input socksStopInput) (*mcp.CallToolResult, any, error) {
	stopped, err := s.pivots.StopSOCKS(input.SocksID, input.SessionID)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(socksStopOutput{Status: "stopped", Count: len(stopped), Stopped: stopped}), nil, nil
}

func (s *Service) portfwdAdd(ctx context.Context, _ *mcp.CallToolRequest, input portfwdAddInput) (*mcp.CallToolResult, any, error) {
	info, err := s.pivots.AddPortForward(ctx, input.SessionID, input.Bind, input.Remote)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(info), nil, nil
}

func (s *Service) portfwdList(_ context.Context, _ *mcp.CallToolRequest, input portfwdListInput) (*mcp.CallToolResult, any, error) {
	return jsonResult(s.pivots.ListPortForwards(input.SessionID)), nil, nil
}

func (s *Service) portfwdRemove(_ context.Context, _ *mcp.CallToolRequest, input portfwdRemoveInput) (*mcp.CallToolResult, any, error) {
	removed, err := s.pivots.RemovePortForward(input.PortfwdID, input.SessionID)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(portfwdRemoveOutput{Status: "removed", Removed: removed}), nil, nil
}

func (s *Service) registerPivotTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_socks_start", Description: "Start a local SOCKS5 proxy through a Sliver session."}, s.socksStart)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_socks_stop", Description: "Stop a local SOCKS proxy by ID or all proxies for a session."}, s.socksStop)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_portfwd_add", Description: "Add a local TCP listener forwarded through a Sliver session."}, s.portfwdAdd)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_portfwd_list", Description: "List local port forwards, optionally filtered by session."}, s.portfwdList)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_portfwd_rm", Description: "Remove a local port forward and close its connections."}, s.portfwdRemove)
}
