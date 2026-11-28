package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type emptyInput struct{}

type listenerInput struct {
	LHost string  `json:"lhost" jsonschema:"IP address or hostname to bind the listener to"`
	LPort *uint32 `json:"lport,omitempty" jsonschema:"listener port"`
}

type dnsListenerInput struct {
	Domains string  `json:"domains,omitempty" jsonschema:"comma-separated C2 domains"`
	LPort   *uint32 `json:"lport,omitempty" jsonschema:"listener port"`
	Host    *string `json:"host,omitempty" jsonschema:"interface to bind"`
}

type stopJobInput struct {
	JobID uint32 `json:"job_id" jsonschema:"numeric job ID to stop"`
}

type statusOutput struct {
	Connected  bool   `json:"connected"`
	Version    string `json:"version"`
	Commit     string `json:"commit"`
	Dirty      bool   `json:"dirty"`
	CompiledAt string `json:"compiled_at"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
}

type reconnectOutput struct {
	Status  string `json:"status"`
	Version string `json:"version"`
}

type jobOutput struct {
	ID          uint32 `json:"id"`
	Name        string `json:"name"`
	Protocol    string `json:"protocol"`
	Port        uint32 `json:"port"`
	Description string `json:"description"`
}

type listenerOutput struct {
	Status  string   `json:"status"`
	JobID   uint32   `json:"job_id"`
	LHost   string   `json:"lhost,omitempty"`
	LPort   uint32   `json:"lport"`
	Domains []string `json:"domains,omitempty"`
}

type operatorOutput struct {
	Name   string `json:"name"`
	Online bool   `json:"online"`
}

func versionString(version *clientpb.Version) string {
	return fmt.Sprintf("%d.%d.%d", version.Major, version.Minor, version.Patch)
}

func (s *Service) status(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var version *clientpb.Version
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		version, err = rpc.GetVersion(ctx, &commonpb.Empty{})
		return err
	})
	if err != nil {
		return jsonResult(struct {
			Connected bool   `json:"connected"`
			Error     string `json:"error"`
		}{Connected: false, Error: err.Error()}), nil, nil
	}
	return jsonResult(statusOutput{
		Connected: true, Version: versionString(version), Commit: version.Commit,
		Dirty: version.Dirty, CompiledAt: formatTimestamp(version.CompiledAt), OS: version.OS, Arch: version.Arch,
	}), nil, nil
}

func (s *Service) reconnect(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var version *clientpb.Version
	err := s.pivots.Reconnect(func() error {
		var reconnectErr error
		version, reconnectErr = s.backend.Reconnect(ctx)
		return reconnectErr
	})
	s.clearConsoleCodePages()
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(reconnectOutput{Status: "reconnected", Version: versionString(version)}), nil, nil
}

func (s *Service) jobs(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var jobs *clientpb.Jobs
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		jobs, err = rpc.GetJobs(ctx, &commonpb.Empty{})
		return err
	})
	if err != nil {
		return errorResult(err), nil, nil
	}
	if len(jobs.Active) == 0 {
		return textResult("No active jobs.", false), nil, nil
	}
	rows := make([]jobOutput, 0, len(jobs.Active))
	for _, job := range jobs.Active {
		rows = append(rows, jobOutput{ID: job.ID, Name: job.Name, Protocol: job.Protocol, Port: job.Port, Description: job.Description})
	}
	return jsonResult(rows), nil, nil
}

func (s *Service) startHTTPListener(ctx context.Context, input listenerInput, secure bool) *mcp.CallToolResult {
	port := uint32(80)
	protocol := "HTTP"
	if secure {
		port = 443
		protocol = "HTTPS"
	}
	if input.LPort != nil {
		port = *input.LPort
	}
	req := &clientpb.HTTPListenerReq{Host: input.LHost, Port: port, Secure: secure}
	var job *clientpb.ListenerJob
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		if secure {
			job, err = rpc.StartHTTPSListener(ctx, req)
		} else {
			job, err = rpc.StartHTTPListener(ctx, req)
		}
		return err
	})
	if err != nil {
		return textResult(fmt.Sprintf("Failed to start %s listener: %v", protocol, err), true)
	}
	return jsonResult(listenerOutput{Status: "started", JobID: job.JobID, LHost: input.LHost, LPort: port})
}

func (s *Service) startDNSListener(ctx context.Context, _ *mcp.CallToolRequest, input dnsListenerInput) (*mcp.CallToolResult, any, error) {
	port := uint32(53)
	if input.LPort != nil {
		port = *input.LPort
	}
	host := "0.0.0.0"
	if input.Host != nil {
		host = *input.Host
	}
	var domains []string
	if input.Domains != "" {
		for _, domain := range strings.Split(input.Domains, ",") {
			if domain = strings.TrimSpace(domain); domain != "" {
				domains = append(domains, domain)
			}
		}
	}
	req := &clientpb.DNSListenerReq{Domains: domains, Host: host, Port: port}
	var job *clientpb.ListenerJob
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		job, err = rpc.StartDNSListener(ctx, req)
		return err
	})
	if err != nil {
		return textResult(fmt.Sprintf("Failed to start DNS listener: %v", err), true), nil, nil
	}
	outputDomains := domains
	if len(outputDomains) == 0 {
		outputDomains = []string{"(none - IP direct)"}
	}
	return jsonResult(listenerOutput{Status: "started", JobID: job.JobID, LPort: port, Domains: outputDomains}), nil, nil
}

func (s *Service) stopJob(ctx context.Context, _ *mcp.CallToolRequest, input stopJobInput) (*mcp.CallToolResult, any, error) {
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		_, err := rpc.KillJob(ctx, &clientpb.KillJobReq{ID: input.JobID})
		return err
	})
	if err != nil {
		return textResult(fmt.Sprintf("Failed to stop job %d: %v", input.JobID, err), true), nil, nil
	}
	return textResult(fmt.Sprintf("Job %d stopped.", input.JobID), false), nil, nil
}

func (s *Service) operators(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var operators *clientpb.Operators
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		operators, err = rpc.GetOperators(ctx, &commonpb.Empty{})
		return err
	})
	if err != nil {
		return textResult(fmt.Sprintf("Failed to list operators: %v", err), true), nil, nil
	}
	if len(operators.Operators) == 0 {
		return textResult("No operators connected.", false), nil, nil
	}
	rows := make([]operatorOutput, 0, len(operators.Operators))
	for _, operator := range operators.Operators {
		rows = append(rows, operatorOutput{Name: operator.Name, Online: operator.Online})
	}
	return jsonResult(rows), nil, nil
}

func (s *Service) registerConnectionTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_status", Description: "Show Sliver server connection status and version info."}, s.status)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_reconnect", Description: "Force-reset the gRPC connection to the Sliver server."}, s.reconnect)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_jobs", Description: "List all active Sliver jobs."}, s.jobs)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_start_https_listener", Description: "Start an HTTPS C2 listener."}, func(ctx context.Context, req *mcp.CallToolRequest, input listenerInput) (*mcp.CallToolResult, any, error) {
		return s.startHTTPListener(ctx, input, true), nil, nil
	})
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_start_http_listener", Description: "Start a plain HTTP C2 listener."}, func(ctx context.Context, req *mcp.CallToolRequest, input listenerInput) (*mcp.CallToolResult, any, error) {
		return s.startHTTPListener(ctx, input, false), nil, nil
	})
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_start_dns_listener", Description: "Start a DNS C2 listener."}, s.startDNSListener)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_stop_job", Description: "Stop a running listener or stager job by ID."}, s.stopJob)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_operators", Description: "List operators connected to the Sliver teamserver."}, s.operators)
}
