package mcpserver

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func decodeStateValue(t *testing.T, result *mcp.CallToolResult, destination any) {
	t.Helper()
	if result.IsError {
		t.Fatalf("unexpected state tool error: %s", resultText(t, result))
	}
	if err := json.Unmarshal([]byte(resultText(t, result)), destination); err != nil {
		t.Fatalf("decode state result: %v\n%s", err, resultText(t, result))
	}
}

func TestStateToolsRoundTrip(t *testing.T) {
	store := openSessionState(t)
	client := connectInventoryClient(t, &inventoryBackend{rpc: &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{}}}, store)

	added := resultText(t, callInventoryTool(t, client, "sliver_state_add_target", map[string]any{
		"hostname": "host", "ip": "192.0.2.10", "os": "windows/amd64", "domain": "EXAMPLE",
		"access_level": "admin", "notes": "initial",
	}))
	if !strings.HasPrefix(added, "Added target 'host' (id=") {
		t.Fatalf("add target result = %q", added)
	}
	updated := resultText(t, callInventoryTool(t, client, "sliver_state_add_target", map[string]any{
		"hostname": "host", "ip": "", "os": "", "domain": "", "access_level": "user", "notes": "replacement",
	}))
	if !strings.HasPrefix(updated, "Updated target 'host' (id=") {
		t.Fatalf("update target result = %q", updated)
	}
	result := callInventoryTool(t, client, "sliver_state_add_target", map[string]any{"hostname": "second"})
	if result.IsError {
		t.Fatalf("add target defaults: %s", resultText(t, result))
	}
	var targets []map[string]any
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_targets", nil), &targets)
	if len(targets) != 2 || targets[0]["hostname"] != "host" || targets[0]["ip"] != "" || targets[0]["os"] != "" || targets[0]["domain"] != "" || targets[0]["notes"] != "replacement" || targets[1]["access_level"] != "none" {
		t.Fatalf("targets = %#v", targets)
	}

	secret := "p@ss'; DROP TABLE credentials; --\nroundtrip"
	credentialResult := resultText(t, callInventoryTool(t, client, "sliver_state_add_cred", map[string]any{
		"username": "alice", "secret": secret, "domain": "EXAMPLE", "source": "test", "target_hostname": "host",
	}))
	if !strings.HasPrefix(credentialResult, `Credential logged: EXAMPLE\alice (id=`) || !strings.HasSuffix(credentialResult, ", type=plaintext).") {
		t.Fatalf("credential result = %q", credentialResult)
	}
	result = callInventoryTool(t, client, "sliver_state_add_cred", map[string]any{
		"username": "bob", "secret": "hash", "domain": "OTHER", "cred_type": "ntlm", "target_hostname": "missing",
	})
	if result.IsError {
		t.Fatalf("add unknown-target credential: %s", resultText(t, result))
	}
	var credentials []map[string]any
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_creds", map[string]any{"domain": "EXAMPLE", "cred_type": "plaintext"}), &credentials)
	if len(credentials) != 1 || credentials[0]["secret"] != secret || credentials[0]["target"] != "host" {
		t.Fatalf("filtered credentials = %#v", credentials)
	}
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_creds", map[string]any{"cred_type": "ntlm"}), &credentials)
	if len(credentials) != 1 || credentials[0]["target"] != nil || credentials[0]["target_id"] != nil {
		t.Fatalf("unknown-target credential = %#v", credentials)
	}

	findingResult := resultText(t, callInventoryTool(t, client, "sliver_state_add_finding", map[string]any{
		"title": "default severity", "description": "details", "target_hostname": "host",
	}))
	if !strings.HasPrefix(findingResult, "Finding logged: [INFO] default severity (id=") {
		t.Fatalf("finding result = %q", findingResult)
	}
	result = callInventoryTool(t, client, "sliver_state_add_finding", map[string]any{"title": "critical issue", "severity": "critical", "target_hostname": "missing"})
	if result.IsError {
		t.Fatalf("add critical finding: %s", resultText(t, result))
	}
	var findings []map[string]any
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_findings", map[string]any{"severity": "critical"}), &findings)
	if len(findings) != 1 || findings[0]["title"] != "critical issue" || findings[0]["target"] != nil {
		t.Fatalf("critical findings = %#v", findings)
	}

	accessResult := resultText(t, callInventoryTool(t, client, "sliver_state_log_access", map[string]any{
		"session_id": "session-1", "target_hostname": "host", "method": "phishing",
	}))
	if !strings.HasPrefix(accessResult, "Access event logged (id=") || !strings.HasSuffix(accessResult, "): session=session-1, status=active.") {
		t.Fatalf("access result = %q", accessResult)
	}

	missingSource := resultText(t, callInventoryTool(t, client, "sliver_state_add_pivot", map[string]any{
		"source_hostname": "missing", "dest_hostname": "host", "method": "smb",
	}))
	if missingSource != "Source target 'missing' not found. Add it first with sliver_state_add_target." {
		t.Fatalf("missing source result = %q", missingSource)
	}
	missingDest := resultText(t, callInventoryTool(t, client, "sliver_state_add_pivot", map[string]any{
		"source_hostname": "host", "dest_hostname": "missing", "method": "smb",
	}))
	if missingDest != "Destination target 'missing' not found. Add it first with sliver_state_add_target." {
		t.Fatalf("missing destination result = %q", missingDest)
	}
	pivotResult := resultText(t, callInventoryTool(t, client, "sliver_state_add_pivot", map[string]any{
		"source_hostname": "host", "dest_hostname": "second", "method": "smb",
	}))
	if !strings.HasPrefix(pivotResult, "Pivot path logged: host -> second via smb (id=") {
		t.Fatalf("pivot result = %q", pivotResult)
	}

	var summary map[string]any
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_summary", nil), &summary)
	targetSummary := summary["targets"].(map[string]any)
	findingSummary := summary["findings"].(map[string]any)
	accessSummary := summary["access_events"].(map[string]any)
	if targetSummary["total"] != float64(2) || targetSummary["admin_or_system"] != float64(0) ||
		summary["credentials"].(map[string]any)["total"] != float64(2) || findingSummary["total"] != float64(2) ||
		findingSummary["critical"] != float64(1) || findingSummary["high"] != float64(0) ||
		accessSummary["total"] != float64(1) || accessSummary["active"] != float64(1) {
		t.Fatalf("summary = %#v", summary)
	}

	var exported map[string]any
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_export", nil), &exported)
	for _, table := range []string{"targets", "credentials", "findings", "access_log", "pivot_paths"} {
		if _, ok := exported[table].([]any); !ok {
			t.Fatalf("export %s is not an array: %#v", table, exported[table])
		}
	}
	if exported["exported_at"] == "" || len(exported["pivot_paths"].([]any)) != 1 || len(exported["access_log"].([]any)) != 1 {
		t.Fatalf("export = %#v", exported)
	}
	pivot := exported["pivot_paths"].([]any)[0].(map[string]any)
	if pivot["source"] != "host" || pivot["dest"] != "second" || pivot["status"] != "planned" {
		t.Fatalf("exported pivot = %#v", pivot)
	}
}

func TestStateEmptyListToolsAndExportArrays(t *testing.T) {
	store := openSessionState(t)
	client := connectInventoryClient(t, &inventoryBackend{rpc: &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{}}}, store)
	for tool, want := range map[string]string{
		"sliver_state_targets":  "No targets tracked yet.",
		"sliver_state_creds":    "No credentials logged yet.",
		"sliver_state_findings": "No findings logged yet.",
	} {
		if got := resultText(t, callInventoryTool(t, client, tool, nil)); got != want {
			t.Fatalf("%s empty result = %q, want %q", tool, got, want)
		}
	}
	var exported map[string]json.RawMessage
	decodeStateValue(t, callInventoryTool(t, client, "sliver_state_export", nil), &exported)
	for _, table := range []string{"targets", "credentials", "findings", "access_log", "pivot_paths"} {
		if string(exported[table]) != "[]" {
			t.Fatalf("empty export %s = %s, want []", table, exported[table])
		}
	}
}

func TestStateAutoDiscoverPreservesMetadataAndAppendsAccess(t *testing.T) {
	store := openSessionState(t)
	ctx := context.Background()
	if _, err := store.AddTarget(ctx, state.Target{
		Hostname: "EXISTING", IP: "192.0.2.20", OS: "windows/amd64", Domain: "OLD", AccessLevel: "user", Notes: "old",
	}); err != nil {
		t.Fatalf("AddTarget: %v", err)
	}
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{Sessions: []*clientpb.Session{
		{ID: "existing-session", Hostname: "EXISTING", Username: "Administrator"},
		{ID: "new-session", Hostname: "NEW", Username: `NT AUTHORITY\SYSTEM`, OS: "linux", Arch: "amd64", RemoteAddress: "198.51.100.4:443"},
	}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)

	first := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_state_auto_discover", nil))
	firstSummary := first["summary"].(map[string]any)
	if first["status"] != "ok" || first["count"] != float64(2) || firstSummary["added"] != float64(1) || firstSummary["updated"] != float64(1) || firstSummary["errors"] != float64(0) {
		t.Fatalf("first auto-discover = %#v", first)
	}
	second := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_state_auto_discover", nil))
	secondSummary := second["summary"].(map[string]any)
	if secondSummary["added"] != float64(0) || secondSummary["updated"] != float64(2) || secondSummary["errors"] != float64(0) {
		t.Fatalf("second auto-discover = %#v", second)
	}
	target, err := store.LookupTargetByHostname(ctx, "EXISTING")
	if err != nil || target.IP != "192.0.2.20" || target.OS != "windows/amd64" || target.Domain != "OLD" || target.AccessLevel != "admin" {
		t.Fatalf("automatic upsert did not preserve metadata: %#v, %v", target, err)
	}
	targets, err := store.ListTargets(ctx)
	if err != nil || len(targets) != 2 {
		t.Fatalf("auto-discover duplicated targets: %#v, %v", targets, err)
	}
	access, err := store.ListAccess(ctx)
	if err != nil || len(access) != 4 {
		t.Fatalf("auto-discover access events = %#v, %v", access, err)
	}
	for _, event := range access {
		if event.Method != "auto_discover" || event.Status != "active" {
			t.Fatalf("auto-discover method/status = %#v", event)
		}
	}
}

func TestStateAutoDiscoverContinuesAfterSessionError(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.db")
	store, err := state.Open(path)
	if err != nil {
		t.Fatalf("state.Open: %v", err)
	}
	raw, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, err = raw.Exec(`CREATE TRIGGER reject_bad_target BEFORE INSERT ON targets
		WHEN NEW.hostname = 'BAD' BEGIN SELECT RAISE(ABORT, 'rejected target'); END;`)
	closeErr := raw.Close()
	if err != nil || closeErr != nil {
		t.Fatalf("install trigger: %v / %v", err, closeErr)
	}
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{Sessions: []*clientpb.Session{
		{ID: "bad-session", Hostname: "BAD"}, {ID: "good-session", Hostname: "GOOD"},
	}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_state_auto_discover", nil))
	summary := output["summary"].(map[string]any)
	registered := output["registered"].([]any)
	if summary["added"] != float64(1) || summary["updated"] != float64(0) || summary["errors"] != float64(1) || len(registered) != 2 {
		t.Fatalf("auto-discover output = %#v", output)
	}
	bad := registered[0].(map[string]any)
	good := registered[1].(map[string]any)
	if bad["action"] != "error" || !strings.Contains(fmt.Sprint(bad["message"]), "rejected target") || good["action"] != "added" {
		t.Fatalf("per-session registrations = %#v / %#v", bad, good)
	}
	badTarget, err := store.LookupTargetByHostname(context.Background(), "BAD")
	if err != nil || badTarget != nil {
		t.Fatalf("bad target = %#v, %v", badTarget, err)
	}
	goodTarget, err := store.LookupTargetByHostname(context.Background(), "GOOD")
	if err != nil || goodTarget == nil {
		t.Fatalf("later session was not registered: %#v, %v", goodTarget, err)
	}
}

func TestStateAutoDiscoverEmptyAndMissingStore(t *testing.T) {
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, openSessionState(t))
	output := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_state_auto_discover", nil))
	if output["count"] != float64(0) || output["message"] != "No active sessions to discover." || len(output["registered"].([]any)) != 0 {
		t.Fatalf("empty auto-discover = %#v", output)
	}
	withoutState := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	result := callInventoryTool(t, withoutState, "sliver_state_targets", nil)
	if !result.IsError || resultText(t, result) != "state database is not configured" {
		t.Fatalf("missing state result = %#v / %q", result, resultText(t, result))
	}
}
