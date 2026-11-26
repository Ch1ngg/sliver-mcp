package state

import (
	"context"
	"path/filepath"
	"testing"
)

func TestTargetUpsertLookupAndAccessLog(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	ctx := context.Background()

	added, err := store.UpsertTarget(ctx, Target{
		Hostname: "host'; DROP TABLE targets; --", IP: "192.0.2.1", OS: "windows/amd64",
		Domain: "EXAMPLE", AccessLevel: "system", Notes: "initial",
	})
	if err != nil {
		t.Fatalf("UpsertTarget insert: %v", err)
	}
	if added.Action != "added" || added.TargetID == 0 || added.Hostname != "host'; DROP TABLE targets; --" {
		t.Fatalf("added = %#v", added)
	}

	updated, err := store.UpsertTarget(ctx, Target{
		Hostname: added.Hostname, IP: "", OS: "linux/arm64", Domain: "",
		AccessLevel: "user", Notes: "replacement",
	})
	if err != nil {
		t.Fatalf("UpsertTarget update: %v", err)
	}
	if updated.Action != "updated" || updated.TargetID != added.TargetID {
		t.Fatalf("updated = %#v", updated)
	}
	target, err := store.LookupTargetByHostname(ctx, added.Hostname)
	if err != nil {
		t.Fatalf("LookupTargetByHostname: %v", err)
	}
	if target == nil || target.ID != added.TargetID || target.IP != "192.0.2.1" || target.OS != "linux/arm64" || target.Domain != "EXAMPLE" || target.AccessLevel != "user" || target.Notes != "replacement" {
		t.Fatalf("target = %#v", target)
	}

	accessLogID, err := store.LogAccess(ctx, "session-1", added.Hostname, "session_discovered", "active")
	if err != nil || accessLogID == 0 {
		t.Fatalf("LogAccess = %d, %v", accessLogID, err)
	}
	var loggedTargetID int64
	var method, status string
	if err := store.db.QueryRowContext(ctx, "SELECT target_id, method, status FROM access_log WHERE id = ?", accessLogID).Scan(&loggedTargetID, &method, &status); err != nil {
		t.Fatalf("query access_log: %v", err)
	}
	if loggedTargetID != added.TargetID || method != "session_discovered" || status != "active" {
		t.Fatalf("access_log target/method/status = %d/%s/%s", loggedTargetID, method, status)
	}
}

func TestTargetEmptyHostnameAndUnknownLookup(t *testing.T) {
	store, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()
	ctx := context.Background()
	skipped, err := store.UpsertTarget(ctx, Target{})
	if err != nil || skipped.Action != "skipped" || skipped.TargetID != 0 {
		t.Fatalf("empty upsert = %#v, %v", skipped, err)
	}
	target, err := store.LookupTargetByHostname(ctx, "unknown")
	if err != nil || target != nil {
		t.Fatalf("unknown lookup = %#v, %v", target, err)
	}
}
