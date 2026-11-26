package mcpserver

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
)

var expectedCleanupPaths = []string{
	`C:\Users\Public\loader_remote.exe`,
	`C:\Users\Public\loader_local.exe`,
	`C:\Users\Public\payload.enc`,
	`C:\Temp\payload.enc`,
	`C:\Temp\loader_remote.exe`,
	`C:\Temp\loader_local.exe`,
}

func TestCleanupManifestValidation(t *testing.T) {
	paths, err := parseCleanupManifest([]byte(`[
		"C:\\Users\\Public\\loader_remote.exe",
		"C:\\Users\\Public\\loader_local.exe",
		"C:\\Users\\Public\\payload.enc",
		"C:\\Temp\\payload.enc",
		"C:\\Temp\\loader_remote.exe",
		"C:\\Temp\\loader_local.exe"
	]`))
	if err != nil || !reflect.DeepEqual(paths, expectedCleanupPaths) {
		t.Fatalf("embedded manifest = %#v, %v", paths, err)
	}
	for _, malformed := range []string{"{", `{}`, `["ok", 3]`, `[""]`, `null`} {
		if paths, err := parseCleanupManifest([]byte(malformed)); err == nil || paths != nil {
			t.Errorf("malformed manifest %q = %#v, %v; want visible error", malformed, paths, err)
		}
	}
}

func TestCleanupTargetRestrictsPathsAndClassifiesRemovalErrors(t *testing.T) {
	rpc := &workflowRPC{
		rmErrs: map[string]error{
			expectedCleanupPaths[1]: errors.New("transport reset"),
		},
		rmResponseErrs: map[string]string{
			expectedCleanupPaths[0]: "The system cannot find the file specified.",
			expectedCleanupPaths[2]: "Access is denied",
			expectedCleanupPaths[4]: "permission denied",
			expectedCleanupPaths[5]: "no such file or directory",
		},
		executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
			switch req.Path {
			case "schtasks":
				return &sliverpb.Execute{Stdout: []byte("TaskName: \\loader_update\nTaskName: \\ordinary_backup\n")}, nil
			case "cmd.exe":
				return &sliverpb.Execute{}, nil
			default:
				return nil, errors.New("unexpected execute")
			}
		},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_cleanup_target", map[string]any{"session_id": "s1"}))
	if len(rpc.rmReqs) != len(expectedCleanupPaths) {
		t.Fatalf("rm calls = %d", len(rpc.rmReqs))
	}
	for i, path := range expectedCleanupPaths {
		req := rpc.rmReqs[i]
		if req.Path != path || !req.Force || req.Recursive || req.Request.SessionID != "s1" {
			t.Errorf("rm %d = %#v, want only forced %q", i, req, path)
		}
	}
	if deleted := output["deleted"].([]any); len(deleted) != 1 || deleted[0] != expectedCleanupPaths[3] {
		t.Fatalf("deleted = %#v", deleted)
	}
	notFound := output["not_found"].([]any)
	if len(notFound) != 2 || notFound[0] != expectedCleanupPaths[0] || notFound[1] != expectedCleanupPaths[5] {
		t.Fatalf("not_found = %#v", notFound)
	}
	removalErrors := output["errors"].([]any)
	if len(removalErrors) != 3 {
		t.Fatalf("cleanup errors = %#v", removalErrors)
	}
	encodedErrors := ""
	for _, item := range removalErrors {
		encodedErrors += item.(map[string]any)["path"].(string) + ":" + item.(map[string]any)["error"].(string) + "\n"
	}
	for _, want := range []string{expectedCleanupPaths[1] + ":transport reset", expectedCleanupPaths[2] + ":Access is denied", expectedCleanupPaths[4] + ":permission denied"} {
		if !strings.Contains(encodedErrors, want) {
			t.Errorf("cleanup errors %q missing %q", encodedErrors, want)
		}
	}
	suspicious := output["scheduled_task_check"].([]any)
	if len(suspicious) != 1 || suspicious[0] != `TaskName: \loader_update` {
		t.Fatalf("scheduled task check = %#v", suspicious)
	}
	if output["remaining_artifacts"] != "none" {
		t.Fatalf("remaining artifacts = %#v", output["remaining_artifacts"])
	}
	if len(rpc.executeReqs) != 2 || rpc.executeReqs[0].Path != "schtasks" || !reflect.DeepEqual(rpc.executeReqs[0].Args, []string{"/query", "/fo", "LIST"}) ||
		rpc.executeReqs[1].Path != "cmd.exe" || !reflect.DeepEqual(rpc.executeReqs[1].Args, []string{"/c", "dir", `C:\Users\Public\*.exe`, `C:\Users\Public\*.bat`, `C:\Users\Public\*.enc`}) {
		t.Fatalf("cleanup verification calls = %#v", rpc.executeReqs)
	}
}

func TestCleanupTargetVerificationErrorsRemainVisible(t *testing.T) {
	rpc := &workflowRPC{executeFunc: func(req *sliverpb.ExecuteReq) (*sliverpb.Execute, error) {
		if req.Path == "schtasks" {
			return &sliverpb.Execute{Response: &commonpb.Response{Err: "schedule access denied"}}, nil
		}
		return nil, errors.New("verification transport failed")
	}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_cleanup_target", map[string]any{"session_id": "s1"}))
	if !strings.Contains(output["scheduled_task_check"].(string), "schedule access denied") || !strings.Contains(output["remaining_artifacts"].(string), "verification transport failed") {
		t.Fatalf("verification errors hidden: %#v", output)
	}
	if len(output["deleted"].([]any)) != 6 || len(rpc.rmReqs) != 6 {
		t.Fatalf("cleanup did not attempt all paths: %#v / %d", output, len(rpc.rmReqs))
	}
}

func TestFullCleanupContinuesToJobsAfterSessionListFailure(t *testing.T) {
	rpc := &workflowRPC{
		sessionsErr: errors.New("list sessions denied"),
		jobs:        &clientpb.Jobs{Active: []*clientpb.Job{{ID: 11, Name: "http"}, {ID: 12, Name: "dns"}}},
		killJobErrs: map[uint32]error{11: errors.New("job stop denied")},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_full_cleanup", nil))
	if !reflect.DeepEqual(rpc.killedJobIDs, []uint32{11, 12}) || len(rpc.killedSessionIDs) != 0 {
		t.Fatalf("full cleanup calls = sessions %#v jobs %#v", rpc.killedSessionIDs, rpc.killedJobIDs)
	}
	stopped := output["jobs_stopped"].([]any)
	if len(stopped) != 1 || stopped[0].(map[string]any)["id"].(float64) != 12 {
		t.Fatalf("jobs stopped = %#v", stopped)
	}
	errorsText := cleanupErrorsText(output)
	if !strings.Contains(errorsText, "list sessions: list sessions denied") || !strings.Contains(errorsText, "kill job 11: job stop denied") || output["status"] != "cleanup completed with errors" {
		t.Fatalf("partial cleanup report = %#v", output)
	}
}

func TestFullCleanupContinuesAfterIndividualSessionAndJobListFailures(t *testing.T) {
	rpc := &workflowRPC{
		sessions:        &clientpb.Sessions{Sessions: []*clientpb.Session{{ID: "s1", Hostname: "one"}, {ID: "s2", Hostname: "two"}}},
		killSessionErrs: map[string]error{"s1": errors.New("kill denied")},
		jobsErr:         errors.New("list jobs unavailable"),
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_full_cleanup", nil))
	if !reflect.DeepEqual(rpc.killedSessionIDs, []string{"s1", "s2"}) {
		t.Fatalf("kill session calls = %#v", rpc.killedSessionIDs)
	}
	killed := output["sessions_killed"].([]any)
	if len(killed) != 1 || killed[0].(map[string]any)["id"] != "s2" {
		t.Fatalf("sessions killed = %#v", killed)
	}
	errorsText := cleanupErrorsText(output)
	if !strings.Contains(errorsText, "kill session s1: kill denied") || !strings.Contains(errorsText, "list jobs: list jobs unavailable") || output["status"] != "cleanup completed with errors" {
		t.Fatalf("partial cleanup report = %#v", output)
	}
}

func TestFullCleanupSuccess(t *testing.T) {
	rpc := &workflowRPC{
		sessions: &clientpb.Sessions{Sessions: []*clientpb.Session{{ID: "s1", Hostname: "one"}}},
		jobs:     &clientpb.Jobs{Active: []*clientpb.Job{{ID: 9, Name: "http"}}},
	}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_full_cleanup", map[string]any{}))
	if output["status"] != "cleanup complete" || len(output["errors"].([]any)) != 0 || len(output["sessions_killed"].([]any)) != 1 || len(output["jobs_stopped"].([]any)) != 1 {
		t.Fatalf("full cleanup success = %#v", output)
	}
}

func cleanupErrorsText(output map[string]any) string {
	var text strings.Builder
	for _, item := range output["errors"].([]any) {
		text.WriteString(item.(string))
		text.WriteByte('\n')
	}
	return text.String()
}
