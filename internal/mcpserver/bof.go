package mcpserver

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"unicode/utf8"

	"github.com/bishopfox/sliver/protobuf/rpcpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

type executeBOFInput struct {
	SessionID  string `json:"session_id" jsonschema:"active session ID"`
	BOFPath    string `json:"bof_path" jsonschema:"local .o or .obj file"`
	EntryPoint string `json:"entry_point,omitempty" jsonschema:"BOF entry point, default go"`
	ArgsBase64 string `json:"args_base64,omitempty" jsonschema:"complete packed BOF argument buffer as base64, including the outer uint32 length"`
}

type bofOutputRecord struct {
	Type       int32  `json:"type"`
	Text       string `json:"text,omitempty"`
	DataBase64 string `json:"data_base64,omitempty"`
}

func packedBOFArguments(encoded string) ([]byte, error) {
	if encoded == "" {
		return []byte{0, 0, 0, 0}, nil
	}
	packed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode args_base64: %w", err)
	}
	if len(packed) < 4 {
		return nil, fmt.Errorf("args_base64 must include the outer uint32 length")
	}
	declared := binary.LittleEndian.Uint32(packed[:4])
	if uint64(declared) != uint64(len(packed)-4) {
		return nil, fmt.Errorf("packed BOF argument length %d does not match buffer size %d", declared, len(packed)-4)
	}
	return packed, nil
}

func (s *Service) executeBOF(ctx context.Context, _ *mcp.CallToolRequest, input executeBOFInput) (*mcp.CallToolResult, any, error) {
	if err := validateRequired(input.SessionID, "session_id"); err != nil {
		return errorResult(err), nil, nil
	}
	data, failure := readLocalBinary(input.BOFPath, "bof_path")
	if failure != nil {
		return failure, nil, nil
	}
	arguments, err := packedBOFArguments(input.ArgsBase64)
	if err != nil {
		return errorResult(err), nil, nil
	}
	entryPoint := input.EntryPoint
	if entryPoint == "" {
		entryPoint = "go"
	}
	warning, blocked := s.opsecPreflight(ctx, input.SessionID, "sliver_execute_bof")
	if blocked != nil {
		return blocked, nil, nil
	}
	digest := sha256.Sum256(data)
	var result *sliverpb.CallExtension
	rpcErr := s.backend.Do(ctx, func(ctx context.Context, rpc rpcpb.SliverRPCClient) error {
		var err error
		result, err = rpc.CallExtension(ctx, &sliverpb.CallExtensionReq{
			Name: hex.EncodeToString(digest[:]), Export: entryPoint, Args: arguments,
			BOFData: data, IsBOF: true, WantBOFOutputs: true, Request: sessionRequest(input.SessionID),
		})
		return err
	})
	if rpcErr != nil {
		return errorResult(rpcErr), nil, nil
	}
	if result == nil {
		return errorResult(fmt.Errorf("execute BOF returned no response")), nil, nil
	}
	if err := embeddedResponseError(result.Response, nil); err != nil {
		return errorResult(err), nil, nil
	}
	if len(result.BOFOutputs) > 0 {
		outputs := make([]bofOutputRecord, 0, len(result.BOFOutputs))
		for _, output := range result.BOFOutputs {
			if output == nil {
				continue
			}
			record := bofOutputRecord{Type: output.Type}
			if utf8.Valid(output.Data) {
				record.Text = string(output.Data)
			} else {
				record.DataBase64 = base64.StdEncoding.EncodeToString(output.Data)
			}
			outputs = append(outputs, record)
		}
		return jsonResult(struct {
			OPSECWarning string            `json:"opsec_warning,omitempty"`
			Status       string            `json:"status"`
			Outputs      []bofOutputRecord `json:"outputs"`
		}{OPSECWarning: warning, Status: "completed", Outputs: outputs}), nil, nil
	}
	if len(result.Output) > 0 {
		if utf8.Valid(result.Output) {
			return textResult(withOPSECWarning(warning, string(result.Output)), false), nil, nil
		}
		return jsonResult(struct {
			OPSECWarning string `json:"opsec_warning,omitempty"`
			Status       string `json:"status"`
			OutputBase64 string `json:"output_base64"`
		}{OPSECWarning: warning, Status: "completed", OutputBase64: base64.StdEncoding.EncodeToString(result.Output)}), nil, nil
	}
	return textResult(withOPSECWarning(warning, "(BOF returned no output)"), false), nil, nil
}
