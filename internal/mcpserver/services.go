package mcpserver

import (
	"context"
	"fmt"

	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type startServiceInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Name      string `json:"name" jsonschema:"service name"`
	Exe       string `json:"exe" jsonschema:"service executable path"`
	Hostname  string `json:"hostname,omitempty" jsonschema:"remote hostname, default local"`
}

type serviceNameInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Name      string `json:"name" jsonschema:"service name"`
}

type getEnvInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Name      string `json:"name,omitempty" jsonschema:"variable name, or empty for all variables"`
}

type setEnvInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Name      string `json:"name" jsonschema:"environment variable name"`
	Value     string `json:"value" jsonschema:"environment variable value"`
}

type environmentOutput struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

func validateServiceName(sessionID, name string) error {
	if err := validateRequired(sessionID, "session_id"); err != nil {
		return err
	}
	return validateRequired(name, "name")
}

func (s *Service) startService(ctx context.Context, _ *mcp.CallToolRequest, input startServiceInput) (*mcp.CallToolResult, any, error) {
	if err := validateServiceName(input.SessionID, input.Name); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.Exe, "exe"); err != nil {
		return errorResult(err), nil, nil
	}
	warning, blocked := s.opsecPreflight(ctx, input.SessionID, "sliver_start_service")
	if blocked != nil {
		return blocked, nil, nil
	}
	var result *sliverpb.ServiceInfo
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.StartService(ctx, &sliverpb.StartServiceReq{
			ServiceName: input.Name, BinPath: input.Exe, Hostname: input.Hostname,
			Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("start service returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	text := fmt.Sprintf("Service '%s' started on session %s.", input.Name, input.SessionID)
	return textResult(withOPSECWarning(warning, text), false), nil, nil
}

func (s *Service) stopService(ctx context.Context, _ *mcp.CallToolRequest, input serviceNameInput) (*mcp.CallToolResult, any, error) {
	if err := validateServiceName(input.SessionID, input.Name); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.ServiceInfo
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.StopService(ctx, &sliverpb.StopServiceReq{
			ServiceInfo: &sliverpb.ServiceInfoReq{ServiceName: input.Name},
			Request:     sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("stop service returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Service '%s' stopped on session %s.", input.Name, input.SessionID), false), nil, nil
}

func (s *Service) removeService(ctx context.Context, _ *mcp.CallToolRequest, input serviceNameInput) (*mcp.CallToolResult, any, error) {
	if err := validateServiceName(input.SessionID, input.Name); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.ServiceInfo
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.RemoveService(ctx, &sliverpb.RemoveServiceReq{
			ServiceInfo: &sliverpb.ServiceInfoReq{ServiceName: input.Name},
			Request:     sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("remove service returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Service '%s' removed from session %s.", input.Name, input.SessionID), false), nil, nil
}

func (s *Service) getEnv(ctx context.Context, _ *mcp.CallToolRequest, input getEnvInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.EnvInfo
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.GetEnv(ctx, &sliverpb.EnvReq{Name: input.Name, Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("get env returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	variables := make([]environmentOutput, 0, len(result.Variables))
	for _, variable := range result.Variables {
		if variable != nil {
			variables = append(variables, environmentOutput{Key: variable.Key, Value: variable.Value})
		}
	}
	if len(variables) == 0 {
		return textResult(fmt.Sprintf("No environment variables returned for '%s'.", input.Name), false), nil, nil
	}
	return jsonResult(variables), nil, nil
}

func (s *Service) setEnv(ctx context.Context, _ *mcp.CallToolRequest, input setEnvInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.Name, "name"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.SetEnv
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.SetEnv(ctx, &sliverpb.SetEnvReq{
			Variable: &commonpb.EnvVar{Key: input.Name, Value: input.Value},
			Request:  sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("set env returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Environment variable set: %s=%s", input.Name, input.Value), false), nil, nil
}

func (s *Service) registerServiceTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_start_service", Description: "Create and start a Windows service on a remote system."}, s.startService)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_stop_service", Description: "Stop a Windows service on a remote system."}, s.stopService)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_remove_service", Description: "Remove a Windows service from a remote system."}, s.removeService)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_get_env", Description: "Get one or all environment variables from a remote system."}, s.getEnv)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_set_env", Description: "Set an environment variable on a remote system."}, s.setEnv)
}
