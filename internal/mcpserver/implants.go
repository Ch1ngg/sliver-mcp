package mcpserver

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type generateInput struct {
	C2URL        string `json:"c2_url" jsonschema:"C2 callback URL"`
	TargetOS     string `json:"target_os,omitempty" jsonschema:"target operating system (windows, linux, darwin)"`
	Arch         string `json:"arch,omitempty" jsonschema:"target architecture"`
	OutputFormat string `json:"output_format,omitempty" jsonschema:"exe, shellcode, shared, or service"`
	SavePath     string `json:"save_path,omitempty" jsonschema:"output path relative to the server work directory"`
	SkipSymbols  *bool  `json:"skip_symbols,omitempty" jsonschema:"strip debug symbols"`
	Name         string `json:"name,omitempty" jsonschema:"name under which to save the implant build"`
}

type regenerateInput struct {
	ImplantName string `json:"implant_name" jsonschema:"existing implant build name"`
	SavePath    string `json:"save_path,omitempty" jsonschema:"output path relative to the server work directory"`
}

type generateOutput struct {
	Status    string `json:"status"`
	Name      string `json:"name"`
	SavePath  string `json:"save_path"`
	SizeBytes int    `json:"size_bytes"`
	OS        string `json:"os,omitempty"`
	Arch      string `json:"arch,omitempty"`
	Format    string `json:"format,omitempty"`
}

type implantBuildOutput struct {
	Name   string           `json:"name"`
	OS     string           `json:"os"`
	Arch   string           `json:"arch"`
	Format string           `json:"format"`
	C2     []implantBuildC2 `json:"c2"`
}

type implantBuildC2 struct {
	URL      string `json:"url"`
	Priority uint32 `json:"priority"`
}

func (s *Service) writeArtifact(requestedPath, defaultName string, data []byte) (string, error) {
	if s.workDir == "" {
		return "", fmt.Errorf("server work directory is not configured")
	}
	workDir, err := filepath.Abs(s.workDir)
	if err != nil {
		return "", fmt.Errorf("resolve work directory: %w", err)
	}
	if err := os.MkdirAll(workDir, 0o700); err != nil {
		return "", fmt.Errorf("create work directory: %w", err)
	}
	workDir, err = filepath.EvalSymlinks(workDir)
	if err != nil {
		return "", fmt.Errorf("resolve real work directory: %w", err)
	}
	path := requestedPath
	if path == "" {
		path = defaultName
	}
	var rel string
	if filepath.IsAbs(path) {
		path, err = filepath.Abs(path)
		if err != nil {
			return "", fmt.Errorf("resolve output path: %w", err)
		}
		rel, err = filepath.Rel(workDir, path)
	} else {
		rel = filepath.Clean(path)
	}
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
		return "", fmt.Errorf("output path must be under the server work directory")
	}
	return secureWriteArtifact(workDir, rel, data)
}

func normalizeC2URL(raw string) (string, error) {
	candidate := raw
	if !strings.Contains(candidate, "://") {
		candidate = "https://" + candidate
	}
	parsed, err := url.Parse(candidate)
	if err != nil {
		return "", fmt.Errorf("invalid c2_url: %w", err)
	}
	supported := map[string]bool{
		"http": true, "https": true, "dns": true, "mtls": true,
		"wg": true, "namedpipe": true, "tcp": true,
	}
	if !supported[strings.ToLower(parsed.Scheme)] {
		return "", fmt.Errorf("invalid c2_url: unsupported scheme %q", parsed.Scheme)
	}
	if parsed.Hostname() == "" {
		return "", fmt.Errorf("invalid c2_url: hostname is required")
	}
	return candidate, nil
}

func (s *Service) generate(ctx context.Context, _ *mcp.CallToolRequest, input generateInput) (*mcp.CallToolResult, any, error) {
	output, err := s.generateArtifact(ctx, input)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(output), nil, nil
}

func (s *Service) generateArtifact(ctx context.Context, input generateInput) (generateOutput, error) {
	if err := validateRequired(input.C2URL, "c2_url"); err != nil {
		return generateOutput{}, err
	}
	if input.TargetOS == "" {
		input.TargetOS = "windows"
	}
	if input.Arch == "" {
		input.Arch = "amd64"
	}
	if input.OutputFormat == "" {
		input.OutputFormat = "shellcode"
	}
	skipSymbols := input.SkipSymbols == nil || *input.SkipSymbols
	formats := map[string]clientpb.OutputFormat{
		"shared": clientpb.OutputFormat_SHARED_LIB, "shellcode": clientpb.OutputFormat_SHELLCODE,
		"exe": clientpb.OutputFormat_EXECUTABLE, "service": clientpb.OutputFormat_SERVICE,
	}
	format, ok := formats[input.OutputFormat]
	if !ok {
		return generateOutput{}, fmt.Errorf("invalid output_format %q", input.OutputFormat)
	}
	c2URL, err := normalizeC2URL(input.C2URL)
	if err != nil {
		return generateOutput{}, err
	}
	req := &clientpb.GenerateReq{Name: input.Name, Config: &clientpb.ImplantConfig{
		GOOS: input.TargetOS, GOARCH: input.Arch, ObfuscateSymbols: skipSymbols,
		C2: []*clientpb.ImplantC2{{URL: c2URL}}, Format: format,
		IsShellcode: format == clientpb.OutputFormat_SHELLCODE,
		IsSharedLib: format == clientpb.OutputFormat_SHARED_LIB,
		IsService:   format == clientpb.OutputFormat_SERVICE, HTTPC2ConfigName: "default",
	}}
	var generated *clientpb.Generate
	err = s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		generated, err = rpc.Generate(ctx, req)
		return err
	})
	if err != nil {
		return generateOutput{}, fmt.Errorf("Failed to generate implant: %w", err)
	}
	if generated == nil || generated.File == nil {
		return generateOutput{}, fmt.Errorf("generate returned no file")
	}
	path, err := s.writeArtifact(input.SavePath, "implant.bin", generated.File.Data)
	if err != nil {
		return generateOutput{}, err
	}
	name := generated.File.Name
	if name == "" {
		name = generated.ImplantName
	}
	return generateOutput{Status: "generated", Name: name, SavePath: path, SizeBytes: len(generated.File.Data), OS: input.TargetOS, Arch: input.Arch, Format: input.OutputFormat}, nil
}

func (s *Service) regenerateImplant(ctx context.Context, _ *mcp.CallToolRequest, input regenerateInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.ImplantName, "implant_name"); err != nil {
		return errorResult(err), nil, nil
	}
	var generated *clientpb.Generate
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		generated, err = rpc.Regenerate(ctx, &clientpb.RegenerateReq{ImplantName: input.ImplantName})
		return err
	})
	if err != nil {
		return errorResult(fmt.Errorf("regenerate_implant failed: %w", err)), nil, nil
	}
	if generated == nil || generated.File == nil {
		return errorResult(fmt.Errorf("regenerate returned no file")), nil, nil
	}
	path, err := s.writeArtifact(input.SavePath, "implant_regen.bin", generated.File.Data)
	if err != nil {
		return errorResult(err), nil, nil
	}
	return jsonResult(generateOutput{Status: "regenerated", Name: generated.File.Name, SavePath: path, SizeBytes: len(generated.File.Data)}), nil, nil
}

func (s *Service) implantBuilds(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var builds *clientpb.ImplantBuilds
	err := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		builds, err = rpc.ImplantBuilds(ctx, &commonpb.Empty{})
		return err
	})
	if err != nil {
		return errorResult(fmt.Errorf("Failed to list implant builds: %w", err)), nil, nil
	}
	if builds == nil || len(builds.Configs) == 0 {
		return textResult("No implant builds found.", false), nil, nil
	}
	names := make([]string, 0, len(builds.Configs))
	for name := range builds.Configs {
		names = append(names, name)
	}
	sort.Strings(names)
	rows := make([]implantBuildOutput, 0, len(names))
	for _, name := range names {
		config := builds.Configs[name]
		row := implantBuildOutput{Name: name, C2: make([]implantBuildC2, 0)}
		if config != nil {
			row.OS, row.Arch, row.Format = config.GOOS, config.GOARCH, config.Format.String()
			for _, c2 := range config.C2 {
				row.C2 = append(row.C2, implantBuildC2{URL: c2.URL, Priority: c2.Priority})
			}
		}
		rows = append(rows, row)
	}
	return jsonResult(rows), nil, nil
}

func (s *Service) registerImplantTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_generate", Description: "Generate and privately save a Sliver implant."}, s.generate)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_regenerate_implant", Description: "Regenerate an existing implant build."}, s.regenerateImplant)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_implant_builds", Description: "List historical implant builds."}, s.implantBuilds)
}
