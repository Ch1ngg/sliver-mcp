package mcpserver

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const defaultWebsiteContentType = "application/octet-stream"

type websiteAddInput struct {
	WebsiteName string `json:"website_name" jsonschema:"website name, created if absent"`
	WebPath     string `json:"web_path" jsonschema:"URL path at which to serve the content"`
	LocalPath   string `json:"local_path" jsonschema:"local file containing the content"`
	ContentType string `json:"content_type,omitempty" jsonschema:"HTTP Content-Type, default application/octet-stream"`
}

type websiteAddOutput struct {
	Status      string `json:"status"`
	Website     string `json:"website"`
	Path        string `json:"path"`
	Size        int    `json:"size"`
	ContentType string `json:"content_type"`
}

type websiteOutput struct {
	Name         string `json:"name"`
	ContentCount int    `json:"content_count"`
}

func (s *Service) websiteAdd(ctx context.Context, _ *mcp.CallToolRequest, input websiteAddInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.WebsiteName, "website_name"); err != nil {
		return errorResult(err), nil, nil
	}
	if err := validateRequired(input.WebPath, "web_path"); err != nil {
		return errorResult(err), nil, nil
	}
	data, failure := readLocalBinary(input.LocalPath, "website content")
	if failure != nil {
		return failure, nil, nil
	}
	if input.ContentType == "" {
		input.ContentType = defaultWebsiteContentType
	}
	var result *clientpb.Website
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.WebsiteAddContent(ctx, &clientpb.WebsiteAddContent{
			Name: input.WebsiteName,
			Contents: map[string]*clientpb.WebContent{
				input.WebPath: {
					Path: input.WebPath, ContentType: input.ContentType, OriginalFile: filepath.Base(input.LocalPath),
					Content: data, ReplaceContent: true,
				},
			},
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("website add returned no response")), nil, nil
	}
	return jsonResult(websiteAddOutput{
		Status: "added", Website: input.WebsiteName, Path: input.WebPath,
		Size: len(data), ContentType: input.ContentType,
	}), nil, nil
}

func (s *Service) websites(ctx context.Context, _ *mcp.CallToolRequest, _ emptyInput) (*mcp.CallToolResult, any, error) {
	var result *clientpb.Websites
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.Websites(ctx, &commonpb.Empty{})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("websites returned no response")), nil, nil
	}
	sites := make([]websiteOutput, 0, len(result.Websites))
	for _, site := range result.Websites {
		if site != nil {
			sites = append(sites, websiteOutput{Name: site.Name, ContentCount: len(site.Contents)})
		}
	}
	if len(sites) == 0 {
		return textResult("No websites configured.", false), nil, nil
	}
	return jsonResult(sites), nil, nil
}

func (s *Service) registerWebsiteTools() {
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_website_add", Description: "Host a local file on a Sliver listener website."}, s.websiteAdd)
	mcp.AddTool(s.Server, &mcp.Tool{Name: "sliver_websites", Description: "List websites hosted on Sliver listeners."}, s.websites)
}
