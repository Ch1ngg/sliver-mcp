package mcpserver

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/Ch1ngg/sliver-mcp/internal/pivot"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type socksStartInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
}

type socksStopInput struct {
	SessionID string `json:"session_id" jsonschema:"stop all SOCKS proxies for this session"`
}

type portfwdAddInput struct {
	SessionID  string `json:"session_id" jsonschema:"active session ID"`
	RemoteHost string `json:"remote_host" jsonschema:"remote host reached through the implant"`
	RemotePort uint32 `json:"remote_port" jsonschema:"remote TCP port"`
	BindHost   string `json:"bind_host,omitempty" jsonschema:"local bind host (default 127.0.0.1)"`
	BindPort   uint32 `json:"bind_port,omitempty" jsonschema:"local bind port (default 0, selecting a free port)"`
}

type portfwdListInput struct {
	SessionID string `json:"session_id" jsonschema:"owning session ID"`
}

type portfwdRemoveInput struct {
	PortFwdID uint64 `json:"port_fwd_id" jsonschema:"local port-forward ID"`
	SessionID string `json:"session_id" jsonschema:"owning session ID"`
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
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	info, err := s.pivots.StartSOCKS(ctx, input.SessionID, "", "", "")
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(info), nil, nil
}

func (s *Service) socksStop(_ context.Context, _ *mcp.CallToolRequest, input socksStopInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	stopped, err := s.pivots.StopSOCKS(0, input.SessionID)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(socksStopOutput{Status: "stopped", Count: len(stopped), Stopped: stopped}), nil, nil
}

func (s *Service) portfwdAdd(ctx context.Context, _ *mcp.CallToolRequest, input portfwdAddInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.RemoteHost, "remote_host"); err != nil {
		return errorResult(err), nil, nil
	}
	if input.RemotePort == 0 || input.RemotePort > 65535 {
		return errorResult(fmt.Errorf("remote_port must be between 1 and 65535")), nil, nil
	}
	if input.BindPort > 65535 {
		return errorResult(fmt.Errorf("bind_port must be between 0 and 65535")), nil, nil
	}
	bindHost := input.BindHost
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	bind := net.JoinHostPort(bindHost, strconv.FormatUint(uint64(input.BindPort), 10))
	remote := net.JoinHostPort(input.RemoteHost, strconv.FormatUint(uint64(input.RemotePort), 10))
	info, err := s.pivots.AddPortForward(ctx, input.SessionID, bind, remote)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(info), nil, nil
}

func (s *Service) portfwdList(_ context.Context, _ *mcp.CallToolRequest, input portfwdListInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(s.pivots.ListPortForwards(input.SessionID)), nil, nil
}

func (s *Service) portfwdRemove(_ context.Context, _ *mcp.CallToolRequest, input portfwdRemoveInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	removed, err := s.pivots.RemovePortForward(input.PortFwdID, input.SessionID)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(portfwdRemoveOutput{Status: "removed", Removed: removed}), nil, nil
}

func (s *Service) registerPivotTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_socks_start", Description: "Start a local SOCKS5 proxy through a Sliver session."}, s.socksStart)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_socks_stop", Description: "Stop all local SOCKS proxies for a Sliver session."}, s.socksStop)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_portfwd_add", Description: "Add a local TCP listener forwarded through a Sliver session."}, s.portfwdAdd)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_portfwd_list", Description: "List local port forwards for a Sliver session."}, s.portfwdList)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_portfwd_rm", Description: "Remove a local port forward and close its connections."}, s.portfwdRemove)
}
