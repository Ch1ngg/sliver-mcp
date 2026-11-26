package mcpserver

import (
	"context"
	"fmt"
	"net"
	"strconv"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type netstatInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	TCP       *bool  `json:"tcp,omitempty" jsonschema:"include TCP connections, default true"`
	UDP       *bool  `json:"udp,omitempty" jsonschema:"include UDP connections, default true"`
	Listening *bool  `json:"listening,omitempty" jsonschema:"include listening ports, default true"`
}

type processOutput struct {
	PID          int32  `json:"pid"`
	PPID         int32  `json:"ppid"`
	Executable   string `json:"executable"`
	Owner        string `json:"owner"`
	Architecture string `json:"architecture"`
}

type netstatOutput struct {
	Protocol      string `json:"protocol"`
	LocalAddress  string `json:"local_address"`
	RemoteAddress string `json:"remote_address"`
	State         string `json:"state"`
	PID           int32  `json:"pid"`
}

type ifconfigOutput struct {
	Index       int32    `json:"index"`
	Name        string   `json:"name"`
	MAC         string   `json:"mac"`
	IPAddresses []string `json:"ip_addresses"`
	MTU         int32    `json:"mtu"`
}

func socketAddress(address *sliverpb.SockTabEntry_SockAddr) string {
	if address == nil {
		return ":"
	}
	return net.JoinHostPort(address.Ip, strconv.FormatUint(uint64(address.Port), 10))
}

func (s *Service) ps(ctx context.Context, _ *mcp.CallToolRequest, input sessionIDInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Ps
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Ps(ctx, &sliverpb.PsReq{Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("ps returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	processes := make([]processOutput, 0, len(result.Processes))
	for _, process := range result.Processes {
		if process == nil {
			continue
		}
		processes = append(processes, processOutput{
			PID: process.Pid, PPID: process.Ppid, Executable: process.Executable,
			Owner: process.Owner, Architecture: process.Architecture,
		})
	}
	if len(processes) == 0 {
		return textResult("No processes returned.", false), nil, nil
	}
	return jsonResult(processes), nil, nil
}

func (s *Service) netstat(ctx context.Context, _ *mcp.CallToolRequest, input netstatInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	tcp := input.TCP == nil || *input.TCP
	udp := input.UDP == nil || *input.UDP
	listening := input.Listening == nil || *input.Listening
	var result *sliverpb.Netstat
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Netstat(ctx, &sliverpb.NetstatReq{
			TCP: tcp, UDP: udp, IP4: true, IP6: true, Listening: listening,
			Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("netstat returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	entries := make([]netstatOutput, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if entry == nil {
			continue
		}
		row := netstatOutput{
			Protocol: entry.Protocol, LocalAddress: socketAddress(entry.LocalAddr),
			RemoteAddress: socketAddress(entry.RemoteAddr), State: entry.SkState,
		}
		if entry.Process != nil {
			row.PID = entry.Process.Pid
		}
		entries = append(entries, row)
	}
	if len(entries) == 0 {
		return textResult("No network connections returned.", false), nil, nil
	}
	return jsonResult(entries), nil, nil
}

func (s *Service) ifconfig(ctx context.Context, _ *mcp.CallToolRequest, input sessionIDInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Ifconfig
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Ifconfig(ctx, &sliverpb.IfconfigReq{Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("ifconfig returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	interfaces := make([]ifconfigOutput, 0, len(result.NetInterfaces))
	for _, iface := range result.NetInterfaces {
		if iface == nil {
			continue
		}
		interfaces = append(interfaces, ifconfigOutput{
			Index: iface.Index, Name: iface.Name, MAC: iface.MAC,
			IPAddresses: append([]string{}, iface.IPAddresses...),
		})
	}
	if len(interfaces) == 0 {
		return textResult("No network interfaces returned.", false), nil, nil
	}
	return jsonResult(interfaces), nil, nil
}

func (s *Service) registerNetworkTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_ps", Description: "List processes on a remote system."}, s.ps)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_netstat", Description: "Show TCP, UDP, IPv4, and IPv6 network connections."}, s.netstat)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_ifconfig", Description: "Show remote network interface configuration."}, s.ifconfig)
}
