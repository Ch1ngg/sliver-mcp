package mcpserver

import (
	"context"
	"fmt"
	"strings"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type registryReadInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Hive      string `json:"hive" jsonschema:"registry hive, for example HKLM, HKCU, or HKCR"`
	RegPath   string `json:"reg_path" jsonschema:"registry key path"`
	Key       string `json:"key" jsonschema:"registry value name"`
	Hostname  string `json:"hostname,omitempty" jsonschema:"remote hostname, default local"`
}

type registryWriteInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Hive      string `json:"hive" jsonschema:"registry hive, for example HKLM or HKCU"`
	RegPath   string `json:"reg_path" jsonschema:"registry key path"`
	Key       string `json:"key" jsonschema:"registry value name"`
	Value     string `json:"value" jsonschema:"string value data"`
	Hostname  string `json:"hostname,omitempty" jsonschema:"remote hostname, default local"`
}

type registryCreateKeyInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Hive      string `json:"hive" jsonschema:"registry hive, for example HKLM or HKCU"`
	RegPath   string `json:"reg_path" jsonschema:"full registry path for the new key"`
	Hostname  string `json:"hostname,omitempty" jsonschema:"remote hostname, default local"`
}

type registryReadOutput struct {
	Hive  string `json:"hive"`
	Path  string `json:"path"`
	Key   string `json:"key"`
	Value string `json:"value"`
}

func validateRegistryFields(sessionID, hive, regPath string) error {
	if err := validateRequired(sessionID, "session_id"); err != nil {
		return err
	}
	if err := validateRequired(hive, "hive"); err != nil {
		return err
	}
	return validateRequired(regPath, "reg_path")
}

func splitRegistryCreatePath(regPath string) (string, string, error) {
	parent, key, ok := strings.CutLast(regPath, `\`)
	if !ok || strings.TrimSpace(parent) == "" || strings.TrimSpace(key) == "" {
		return "", "", fmt.Errorf("reg_path must include a non-empty parent path and key name")
	}
	return parent, key, nil
}

func (s *Service) registryRead(ctx context.Context, _ *mcp.CallToolRequest, input registryReadInput) (*mcp.CallToolResult, any, error) {
	if err := validateRegistryFields(input.SessionID, input.Hive, input.RegPath); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.Key, "key"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.RegistryRead
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.RegistryRead(ctx, &sliverpb.RegistryReadReq{
			Hive: input.Hive, Path: input.RegPath, Key: input.Key, Hostname: input.Hostname,
			Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("registry read returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(registryReadOutput{Hive: input.Hive, Path: input.RegPath, Key: input.Key, Value: result.Value}), nil, nil
}

func (s *Service) registryWrite(ctx context.Context, _ *mcp.CallToolRequest, input registryWriteInput) (*mcp.CallToolResult, any, error) {
	if err := validateRegistryFields(input.SessionID, input.Hive, input.RegPath); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.Key, "key"); err != nil {
		return errorResult(err), nil, nil
	}
	warning, blocked := s.opsecPreflight(ctx, input.SessionID, "sliver_registry_write")
	if blocked != nil {
		return blocked, nil, nil
	}
	var result *sliverpb.RegistryWrite
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.RegistryWrite(ctx, &sliverpb.RegistryWriteReq{
			Hive: input.Hive, Path: input.RegPath, Key: input.Key, Hostname: input.Hostname,
			StringValue: input.Value, Type: sliverpb.RegistryTypeString,
			Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("registry write returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	text := fmt.Sprintf(`Registry value written: %s\%s\%s = %s`, input.Hive, input.RegPath, input.Key, input.Value)
	return textResult(withOPSECWarning(warning, text), false), nil, nil
}

func (s *Service) registryCreateKey(ctx context.Context, _ *mcp.CallToolRequest, input registryCreateKeyInput) (*mcp.CallToolResult, any, error) {
	if err := validateRegistryFields(input.SessionID, input.Hive, input.RegPath); err != nil {
		return errorResult(err), nil, nil
	}
	parentPath, key, err := splitRegistryCreatePath(input.RegPath)
	if err != nil {
		return errorResult(err), nil, nil
	}
	warning, blocked := s.opsecPreflight(ctx, input.SessionID, "sliver_registry_create_key")
	if blocked != nil {
		return blocked, nil, nil
	}
	var result *sliverpb.RegistryCreateKey
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.RegistryCreateKey(ctx, &sliverpb.RegistryCreateKeyReq{
			Hive: input.Hive, Path: parentPath, Key: key, Hostname: input.Hostname,
			Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("registry create key returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	text := fmt.Sprintf(`Registry key created: %s\%s`, input.Hive, input.RegPath)
	return textResult(withOPSECWarning(warning, text), false), nil, nil
}

func (s *Service) registerRegistryTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_registry_read", Description: "Read a Windows registry value from a remote system."}, s.registryRead)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_registry_write", Description: "Write a REG_SZ string value to the Windows registry."}, s.registryWrite)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_registry_create_key", Description: "Create a Windows registry key on a remote system."}, s.registryCreateKey)
}
