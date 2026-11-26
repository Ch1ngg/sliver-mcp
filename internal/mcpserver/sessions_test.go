package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Ch1ngg/sliver-mcp/internal/state"
	"github.com/bishopfox/sliver/protobuf/clientpb"
	"github.com/bishopfox/sliver/protobuf/commonpb"
	"github.com/bishopfox/sliver/protobuf/sliverpb"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"google.golang.org/grpc"
)

type sessionRPC struct {
	*inventoryRPC
	inventory *clientpb.Sessions
	beacons   *clientpb.Beacons
	killErr   error
}

func (f *sessionRPC) GetSessions(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Sessions, error) {
	return f.inventory, nil
}
func (f *sessionRPC) GetBeacons(context.Context, *commonpb.Empty, ...grpc.CallOption) (*clientpb.Beacons, error) {
	return f.beacons, nil
}
func (f *sessionRPC) Kill(ctx context.Context, req *sliverpb.KillReq, opts ...grpc.CallOption) (*commonpb.Empty, error) {
	if f.killErr != nil {
		return nil, f.killErr
	}
	return f.inventoryRPC.Kill(ctx, req, opts...)
}

func openSessionState(t *testing.T) *state.Store {
	t.Helper()
	store, err := state.Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	return store
}

func TestSessionAutoRegisterDefaultsAndInfoStateLinkage(t *testing.T) {
	store := openSessionState(t)
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{Sessions: []*clientpb.Session{{
		ID: "12345678-abcd", Name: "fallback", Hostname: "WORKSTATION", Username: `NT AUTHORITY\SYSTEM`,
		OS: "windows", Arch: "amd64", Transport: "mtls", RemoteAddress: "192.0.2.10:4444", PID: 420,
		Filename: `C:\implant.exe`, LastCheckin: 1700000000,
	}}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)

	listed := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_sessions", map[string]any{}))
	if listed["count"] != float64(1) {
		t.Fatalf("session list = %#v", listed)
	}
	stateDB := listed["state_db"].(map[string]any)
	if stateDB["auto_register"] != true {
		t.Fatalf("omitted auto_register did not default true: %#v", stateDB)
	}
	registered := stateDB["registered"].([]any)
	registration := registered[0].(map[string]any)
	if registration["action"] != "added" || registration["hostname"] != "WORKSTATION" || registration["session_id"] != "12345678-abcd" || registration["access_log_id"] == nil {
		t.Fatalf("registration = %#v", registration)
	}

	info := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_session_info", map[string]any{"session_id": "12345678-abcd"}))
	session := info["session"].(map[string]any)
	if info["status"] != "ok" || session["access_level"] != "system" || session["ip"] != "192.0.2.10" || session["last_checkin"] != "2023-11-14 22:13:20 UTC" {
		t.Fatalf("session info = %#v", info)
	}
	link := session["state_db"].(map[string]any)
	if link["target_id"] != registration["target_id"] || link["access_level"] != "system" || link["notes"] != "Auto-registered from session 12345678" {
		t.Fatalf("state linkage = %#v; registration = %#v", link, registration)
	}

	updated := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_sessions", map[string]any{"auto_register": true}))
	updatedRegistration := updated["state_db"].(map[string]any)["registered"].([]any)[0].(map[string]any)
	if updatedRegistration["action"] != "updated" || updatedRegistration["target_id"] != registration["target_id"] {
		t.Fatalf("second registration = %#v", updatedRegistration)
	}
}

func TestSessionAutoRegisterFalseDoesNotLinkTarget(t *testing.T) {
	store := openSessionState(t)
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{Sessions: []*clientpb.Session{{ID: "session-1", Hostname: "unregistered"}}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	listed := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_sessions", map[string]any{"auto_register": false}))
	if listed["state_db"].(map[string]any)["auto_register"] != false {
		t.Fatalf("state_db = %#v", listed["state_db"])
	}
	info := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_session_info", map[string]any{"session_id": "session-1"}))
	if info["session"].(map[string]any)["state_db"] != nil {
		t.Fatalf("auto_register=false created target: %#v", info)
	}
}

func TestSessionInfoUsesNameFallbackStateLinkage(t *testing.T) {
	store := openSessionState(t)
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{Sessions: []*clientpb.Session{{ID: "named-session", Name: "NAMED-TARGET"}}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, store)
	listed := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_sessions", nil))
	registration := listed["state_db"].(map[string]any)["registered"].([]any)[0].(map[string]any)
	if registration["action"] != "added" || registration["hostname"] != "NAMED-TARGET" {
		t.Fatalf("name fallback registration = %#v", registration)
	}
	info := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_session_info", map[string]any{"session_id": "named-session"}))
	link := info["session"].(map[string]any)["state_db"]
	if link == nil || link.(map[string]any)["target_id"] != registration["target_id"] {
		t.Fatalf("name fallback state linkage = %#v; registration = %#v", link, registration)
	}
}

func TestSessionInfoUnknownSession(t *testing.T) {
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	result := callInventoryTool(t, client, "sliver_session_info", map[string]any{"session_id": "missing"})
	if result.IsError {
		t.Fatalf("unknown active session should return structured not_found: %s", resultText(t, result))
	}
	info := decodeInventoryResult(t, result)
	if info["status"] != "not_found" || info["session_id"] != "missing" || info["message"] != "Session not found among active sessions." {
		t.Fatalf("unknown session result = %#v", info)
	}
	hints := info["hints"].([]any)
	want := []any{"Run sliver_sessions to list currently active session IDs.", "The session may have died; check beacons with sliver_beacons."}
	if !reflect.DeepEqual(hints, want) {
		t.Fatalf("hints = %#v", hints)
	}
}

func TestSessionEmptyInventoryHasStableShape(t *testing.T) {
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	listed := decodeInventoryResult(t, callInventoryTool(t, client, "sliver_sessions", nil))
	if listed["count"] != float64(0) || listed["message"] != "No active sessions." || len(listed["sessions"].([]any)) != 0 {
		t.Fatalf("empty sessions = %#v", listed)
	}
}

func TestBeaconInventoryFormatting(t *testing.T) {
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, beacons: &clientpb.Beacons{Beacons: []*clientpb.Beacon{{
		ID: "beacon-1", Name: "BEACON", Hostname: "HOST", Username: "user", OS: "linux", Arch: "amd64",
		Transport: "https", RemoteAddress: "198.51.100.2:443", Interval: 60, Jitter: 5, NextCheckin: 1700000000,
	}}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	text := resultText(t, callInventoryTool(t, client, "sliver_beacons", nil))
	var rows []map[string]any
	if err := json.Unmarshal([]byte(text), &rows); err != nil {
		t.Fatalf("beacons JSON: %v", err)
	}
	if len(rows) != 1 || rows[0]["beacon_id"] != "beacon-1" || rows[0]["next_checkin"] != "2023-11-14 22:13:20 UTC" || rows[0]["interval"] != float64(60) {
		t.Fatalf("beacon rows = %#v", rows)
	}
}

func TestSessionAndBeaconKillAndRenameRequests(t *testing.T) {
	base := &inventoryRPC{}
	rpc := &sessionRPC{inventoryRPC: base}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	for _, test := range []struct {
		tool, idKey, id, want string
	}{
		{"sliver_kill_session", "session_id", "session-9", "Session session-9 killed."},
		{"sliver_kill_beacon", "beacon_id", "beacon-7", "Beacon beacon-7 killed."},
	} {
		result := callInventoryTool(t, client, test.tool, map[string]any{test.idKey: test.id})
		if result.IsError || resultText(t, result) != test.want {
			t.Fatalf("%s result = %q", test.tool, resultText(t, result))
		}
	}
	if len(base.killRequests) != 2 || base.killRequests[0].Request.SessionID != "session-9" || base.killRequests[0].Request.BeaconID != "" || base.killRequests[1].Request.BeaconID != "beacon-7" || base.killRequests[1].Request.SessionID != "" {
		t.Fatalf("kill requests = %#v", base.killRequests)
	}
	for _, test := range []struct {
		tool, idKey, id, newName, want string
	}{
		{"sliver_rename_session", "session_id", "session-9", "SESSION-NEW", "Session session-9 renamed to 'SESSION-NEW'."},
		{"sliver_rename_beacon", "beacon_id", "beacon-7", "BEACON-NEW", "Beacon beacon-7 renamed to 'BEACON-NEW'."},
	} {
		result := callInventoryTool(t, client, test.tool, map[string]any{test.idKey: test.id, "new_name": test.newName})
		if result.IsError || resultText(t, result) != test.want {
			t.Fatalf("%s result = %q, want %q", test.tool, resultText(t, result), test.want)
		}
	}
	if len(base.renameRequests) != 2 || base.renameRequests[0].SessionID != "session-9" || base.renameRequests[0].Name != "SESSION-NEW" || base.renameRequests[1].BeaconID != "beacon-7" || base.renameRequests[1].Name != "BEACON-NEW" {
		t.Fatalf("rename requests = %#v", base.renameRequests)
	}
}

func TestSessionKillRPCFailureIsToolError(t *testing.T) {
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, killErr: errors.New("implant unavailable")}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	result := callInventoryTool(t, client, "sliver_kill_session", map[string]any{"session_id": "dead"})
	if !result.IsError || resultText(t, result) != "Failed to kill session dead: implant unavailable" {
		t.Fatalf("kill error = %#v / %q", result, resultText(t, result))
	}
}

func TestSessionRequiredInputsFailBeforeRPC(t *testing.T) {
	tests := []struct {
		name, tool, wantError string
		arguments             map[string]any
	}{
		{"session info ID", "sliver_session_info", "session_id is required", map[string]any{"session_id": ""}},
		{"kill session ID", "sliver_kill_session", "session_id is required", map[string]any{"session_id": " "}},
		{"kill beacon ID", "sliver_kill_beacon", "beacon_id is required", map[string]any{"beacon_id": ""}},
		{"rename session ID", "sliver_rename_session", "session_id is required", map[string]any{"session_id": "", "new_name": "new"}},
		{"rename session name", "sliver_rename_session", "new_name is required", map[string]any{"session_id": "id", "new_name": " "}},
		{"rename beacon ID", "sliver_rename_beacon", "beacon_id is required", map[string]any{"beacon_id": "", "new_name": "new"}},
		{"rename beacon name", "sliver_rename_beacon", "new_name is required", map[string]any{"beacon_id": "id", "new_name": ""}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			backend := &inventoryBackend{rpc: &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{}, beacons: &clientpb.Beacons{}}}
			client := connectInventoryClient(t, backend, nil)
			result := callInventoryTool(t, client, test.tool, test.arguments)
			if !result.IsError || resultText(t, result) != test.wantError {
				t.Fatalf("validation result = %#v / %q, want %q", result, resultText(t, result), test.wantError)
			}
			if backend.doCalls != 0 {
				t.Fatalf("validation made %d backend calls, want zero", backend.doCalls)
			}
		})
	}
}

func TestSessionResourceReflectsChangedInventory(t *testing.T) {
	rpc := &sessionRPC{inventoryRPC: &inventoryRPC{}, inventory: &clientpb.Sessions{Sessions: []*clientpb.Session{{ID: "first", Hostname: "ONE"}}}}
	client := connectInventoryClient(t, &inventoryBackend{rpc: rpc}, nil)
	read := func() map[string]any {
		t.Helper()
		result, err := client.ReadResource(context.Background(), &mcp.ReadResourceParams{URI: "sliver://sessions"})
		if err != nil {
			t.Fatalf("ReadResource: %v", err)
		}
		if len(result.Contents) != 1 || result.Contents[0].MIMEType != "application/json" || result.Contents[0].URI != "sliver://sessions" {
			t.Fatalf("resource metadata = %#v", result.Contents)
		}
		var body map[string]any
		if err := json.Unmarshal([]byte(result.Contents[0].Text), &body); err != nil {
			t.Fatalf("resource JSON: %v\n%s", err, result.Contents[0].Text)
		}
		return body
	}
	first := read()
	if first["status"] != "ok" || len(first["sessions"].(map[string]any)["Sessions"].([]any)) != 1 {
		t.Fatalf("first resource = %#v", first)
	}
	rpc.inventory.Sessions = append(rpc.inventory.Sessions, &clientpb.Session{ID: "second", Hostname: "TWO"})
	second := read()
	if len(second["sessions"].(map[string]any)["Sessions"].([]any)) != 2 {
		t.Fatalf("resource was not refreshed: %#v", second)
	}
}
