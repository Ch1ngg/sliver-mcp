package mcpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/bishopfox/sliver/util/encoders"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type lsInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Path      string `json:"path,omitempty" jsonschema:"remote path to list, default current directory"`
}

type cdInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	Path      string `json:"path" jsonschema:"remote working directory"`
}

type uploadInput struct {
	SessionID  string `json:"session_id" jsonschema:"active session ID"`
	RemotePath string `json:"remote_path" jsonschema:"destination path on the target"`
	LocalPath  string `json:"local_path" jsonschema:"source path on the operator machine"`
}

type downloadInput struct {
	SessionID  string `json:"session_id" jsonschema:"active session ID"`
	RemotePath string `json:"remote_path" jsonschema:"file path on the target"`
	SaveTo     string `json:"save_to,omitempty" jsonschema:"output path relative to the server work directory, or empty for base64"`
}

type rmInput struct {
	SessionID  string `json:"session_id" jsonschema:"active session ID"`
	RemotePath string `json:"remote_path" jsonschema:"path to delete on the target"`
	Recursive  bool   `json:"recursive,omitempty" jsonschema:"recursively delete directories"`
	Force      bool   `json:"force,omitempty" jsonschema:"force deletion"`
}

type mkdirInput struct {
	SessionID  string `json:"session_id" jsonschema:"active session ID"`
	RemotePath string `json:"remote_path" jsonschema:"directory path to create on the target"`
}

type screenshotInput struct {
	SessionID string `json:"session_id" jsonschema:"active session ID"`
	SaveTo    string `json:"save_to,omitempty" jsonschema:"PNG output path relative to the server work directory"`
}

type fileInfoOutput struct {
	Name     string `json:"name"`
	Size     int64  `json:"size"`
	IsDir    bool   `json:"is_dir"`
	Mode     string `json:"mode"`
	Modified string `json:"modified"`
}

func validateSessionRemotePath(sessionID, remotePath string) error {
	if err := validateRequired(sessionID, "session_id"); err != nil {
		return err
	}
	return validateRequired(remotePath, "remote_path")
}

func (s *Service) ls(ctx context.Context, _ *mcp.CallToolRequest, input lsInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if input.Path == "" {
		input.Path = "."
	}
	var result *sliverpb.Ls
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Ls(ctx, &sliverpb.LsReq{Path: input.Path, Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("ls returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	files := make([]fileInfoOutput, 0, len(result.Files))
	for _, file := range result.Files {
		if file == nil {
			continue
		}
		files = append(files, fileInfoOutput{
			Name: file.Name, Size: file.Size, IsDir: file.IsDir, Mode: file.Mode,
			Modified: formatTimestamp(file.ModTime),
		})
	}
	if len(files) == 0 {
		return textResult(fmt.Sprintf("Empty directory: %s", result.Path), false), nil, nil
	}
	encoded, err := json.MarshalIndent(files, "", "  ")
	if err != nil {
		return errorResult(fmt.Errorf("encode tool result: %w", err)), nil, nil
	}
	return textResult(fmt.Sprintf("Directory: %s\n%s", result.Path, encoded), false), nil, nil
}

func (s *Service) cd(ctx context.Context, _ *mcp.CallToolRequest, input cdInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.Path, "path"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Pwd
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Cd(ctx, &sliverpb.CdReq{Path: input.Path, Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("cd returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Changed directory to: %s", result.Path), false), nil, nil
}

func (s *Service) pwd(ctx context.Context, _ *mcp.CallToolRequest, input sessionIDInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Pwd
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Pwd(ctx, &sliverpb.PwdReq{Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("pwd returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Current directory: %s", result.Path), false), nil, nil
}

func (s *Service) upload(ctx context.Context, _ *mcp.CallToolRequest, input uploadInput) (*mcp.CallToolResult, any, error) {
	if err := validateSessionRemotePath(input.SessionID, input.RemotePath); err != nil {
		return errorResult(err), nil, nil
	}
	data, failed := readLocalBinary(input.LocalPath, "local_path")
	if failed != nil {
		return failed, nil, nil
	}
	var result *sliverpb.Upload
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Upload(ctx, &sliverpb.UploadReq{
			Path: input.RemotePath, Data: data, Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("upload returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Uploaded %d bytes to %s on session %s.", len(data), input.RemotePath, input.SessionID), false), nil, nil
}

func (s *Service) downloadData(ctx context.Context, sessionID, remotePath string) ([]byte, error) {
	if err := validateSessionRemotePath(sessionID, remotePath); err != nil {
		return nil, err
	}
	var result *sliverpb.Download
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Download(ctx, &sliverpb.DownloadReq{Path: remotePath, Request: sessionRequest(sessionID)})
		return err
	})
	if rpcErr != nil {
		return nil, rpcErr
	}
	if result == nil {
		return nil, fmt.Errorf("download returned no response")
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return nil, err
	}
	data := result.Data
	if result.Encoder == "gzip" {
		decoded, err := (encoders.Gzip{}).Decode(data)
		if err != nil {
			return nil, fmt.Errorf("decode gzip download: %w", err)
		}
		data = decoded
	} else if result.Encoder != "" {
		return nil, fmt.Errorf("unsupported download encoder %q", result.Encoder)
	}
	return data, nil
}

func (s *Service) download(ctx context.Context, _ *mcp.CallToolRequest, input downloadInput) (*mcp.CallToolResult, any, error) {
	data, err := s.downloadData(ctx, input.SessionID, input.RemotePath)
	if err != nil {
		return errorResult(err), nil, nil
	}
	if len(data) == 0 {
		return textResult(fmt.Sprintf("Downloaded empty file from %s.", input.RemotePath), false), nil, nil
	}
	if input.SaveTo != "" {
		if _, err := s.writeArtifact(input.SaveTo, "download.bin", data); err != nil {
			return errorResult(err), nil, nil
		}
		return textResult(fmt.Sprintf("Downloaded %d bytes from %s to %s.", len(data), input.RemotePath, input.SaveTo), false), nil, nil
	}
	if base64.StdEncoding.EncodedLen(len(data)) > 10000 {
		return textResult(fmt.Sprintf("Downloaded %d bytes from %s. File too large to display. Call again with save_to parameter.", len(data), input.RemotePath), false), nil, nil
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	return textResult(fmt.Sprintf("Downloaded %d bytes from %s:\n[base64]\n%s", len(data), input.RemotePath, encoded), false), nil, nil
}

func (s *Service) rm(ctx context.Context, _ *mcp.CallToolRequest, input rmInput) (*mcp.CallToolResult, any, error) {
	if err := validateSessionRemotePath(input.SessionID, input.RemotePath); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Rm
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Rm(ctx, &sliverpb.RmReq{
			Path: input.RemotePath, Recursive: input.Recursive, Force: input.Force,
			Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("rm returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Removed %s on session %s.", input.RemotePath, input.SessionID), false), nil, nil
}

func (s *Service) mkdir(ctx context.Context, _ *mcp.CallToolRequest, input mkdirInput) (*mcp.CallToolResult, any, error) {
	if err := validateSessionRemotePath(input.SessionID, input.RemotePath); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Mkdir
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Mkdir(ctx, &sliverpb.MkdirReq{Path: input.RemotePath, Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("mkdir returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Created directory: %s", result.Path), false), nil, nil
}

func (s *Service) screenshot(ctx context.Context, _ *mcp.CallToolRequest, input screenshotInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	var result *sliverpb.Screenshot
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Screenshot(ctx, &sliverpb.ScreenshotReq{Request: sessionRequest(input.SessionID)})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("screenshot returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	if len(result.Data) == 0 {
		return textResult("Screenshot returned empty data (no active desktop?).", false), nil, nil
	}
	if input.SaveTo == "" {
		input.SaveTo = "screenshot.png"
	}
	if _, err := s.writeArtifact(input.SaveTo, "screenshot.png", result.Data); err != nil {
		return errorResult(err), nil, nil
	}
	return textResult(fmt.Sprintf("Screenshot saved to %s (%d bytes).", input.SaveTo, len(result.Data)), false), nil, nil
}

func (s *Service) registerFilesystemTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_ls", Description: "List directory contents on a remote system."}, s.ls)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_cd", Description: "Change the implant working directory."}, s.cd)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_pwd", Description: "Get the implant current working directory."}, s.pwd)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_upload", Description: "Upload a local file to a remote target."}, s.upload)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_download", Description: "Download a remote file as base64 or a private local artifact."}, s.download)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_rm", Description: "Delete a file or directory on a remote target."}, s.rm)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_mkdir", Description: "Create a directory on a remote target."}, s.mkdir)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_screenshot", Description: "Save a remote desktop screenshot as a private local artifact."}, s.screenshot)
}
