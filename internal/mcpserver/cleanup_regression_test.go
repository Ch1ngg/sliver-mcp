package mcpserver

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestCleanupTransportAndNilResponsesAreNotTargetNotFound(t *testing.T) {
	t.Run("gRPC NotFound is a session transport error", func(t *testing.T) {
		rpc := &workflowRPC{rmErrs: make(map[string]error)}
		for _, path := range expectedCleanupPaths {
			rpc.rmErrs[path] = status.Error(codes.NotFound, "session not found")
		}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_cleanup_target", map[string]any{"session_id": "missing-session"}))
		if len(rpc.rmReqs) != 6 || len(output["not_found"].([]any)) != 0 || len(output["deleted"].([]any)) != 0 || len(output["errors"].([]any)) != 6 {
			t.Fatalf("transport NotFound classification = %#v, calls %d", output, len(rpc.rmReqs))
		}
		if !strings.Contains(cleanupRemovalErrorsText(output), "rpc error: code = NotFound desc = session not found") {
			t.Fatalf("transport error hidden: %#v", output["errors"])
		}
	})

	t.Run("nil responses are errors", func(t *testing.T) {
		rpc := &workflowRPC{rmNilResponses: make(map[string]bool)}
		for _, path := range expectedCleanupPaths {
			rpc.rmNilResponses[path] = true
		}
		client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
		output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_cleanup_target", map[string]any{"session_id": "s1"}))
		if len(output["not_found"].([]any)) != 0 || len(output["deleted"].([]any)) != 0 || len(output["errors"].([]any)) != 6 {
			t.Fatalf("nil response classification = %#v", output)
		}
		if !strings.Contains(cleanupRemovalErrorsText(output), "rm returned no response") {
			t.Fatalf("nil response error hidden: %#v", output["errors"])
		}
	})
}

func cleanupRemovalErrorsText(output map[string]any) string {
	var text strings.Builder
	for _, item := range output["errors"].([]any) {
		text.WriteString(item.(map[string]any)["error"].(string))
		text.WriteByte('\n')
	}
	return text.String()
}
