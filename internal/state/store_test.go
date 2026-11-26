package state

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOpenCreatesSecureWALSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "engagement.db")
	store, err := Open(path)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer store.Close()

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Fatalf("database mode = %04o, want 0600", got)
	}
	var journalMode string
	if err := store.db.QueryRow("PRAGMA journal_mode").Scan(&journalMode); err != nil {
		t.Fatalf("query journal mode: %v", err)
	}
	if journalMode != "wal" {
		t.Fatalf("journal mode = %q, want wal", journalMode)
	}
	var foreignKeys int
	if err := store.db.QueryRow("PRAGMA foreign_keys").Scan(&foreignKeys); err != nil {
		t.Fatalf("query foreign keys: %v", err)
	}
	if foreignKeys != 1 {
		t.Fatalf("foreign keys = %d, want 1", foreignKeys)
	}

	expectedColumns := map[string][]string{
		"targets":     {"id", "hostname", "ip", "os", "domain", "access_level", "notes", "created_at", "updated_at"},
		"credentials": {"id", "username", "secret", "domain", "cred_type", "source", "target_id", "created_at"},
		"access_log":  {"id", "session_id", "target_id", "method", "status", "timestamp"},
		"findings":    {"id", "title", "severity", "description", "evidence_path", "target_id", "created_at"},
		"pivot_paths": {"id", "source_target_id", "dest_target_id", "method", "status", "created_at"},
	}
	for table, want := range expectedColumns {
		rows, err := store.db.Query("SELECT name FROM pragma_table_info(?) ORDER BY cid", table)
		if err != nil {
			t.Errorf("columns for %s: %v", table, err)
			continue
		}
		var got []string
		for rows.Next() {
			var name string
			if err := rows.Scan(&name); err != nil {
				t.Errorf("scan column for %s: %v", table, err)
			}
			got = append(got, name)
		}
		if err := rows.Close(); err != nil {
			t.Errorf("close columns for %s: %v", table, err)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("columns for %s = %v, want %v", table, got, want)
		}
	}
	if _, err := store.db.Exec("INSERT INTO credentials (target_id, username, secret) VALUES (999, 'nobody', 'secret')"); err == nil {
		t.Fatal("inserted credential with missing target; foreign key was not enforced")
	}
	if err := store.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if err := store.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
}

func TestOpenRejectsEmptyPath(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("Open with empty path succeeded")
	}
}

func openStateTestStore(t *testing.T) *Store {
	t.Helper()
	store, err := Open(filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store
}

func addStateTestTarget(t *testing.T, store *Store, target Target) TargetUpdate {
	t.Helper()
	update, err := store.AddTarget(context.Background(), target)
	if err != nil {
		t.Fatalf("AddTarget(%s): %v", target.Hostname, err)
	}
	return update
}

func TestStatePublicTargetOverwriteAndList(t *testing.T) {
	store := openStateTestStore(t)
	ctx := context.Background()
	added := addStateTestTarget(t, store, Target{
		Hostname: "host'; DROP TABLE targets; --", IP: "192.0.2.1", OS: "windows/amd64",
		Domain: "EXAMPLE", AccessLevel: "system", Notes: "initial",
	})
	updated := addStateTestTarget(t, store, Target{
		Hostname: added.Hostname, AccessLevel: "user", Notes: "replacement",
	})
	if updated.Action != "updated" || updated.TargetID != added.TargetID {
		t.Fatalf("public update = %#v", updated)
	}
	target, err := store.LookupTargetByHostname(ctx, added.Hostname)
	if err != nil {
		t.Fatalf("LookupTargetByHostname: %v", err)
	}
	if target.IP != "" || target.OS != "" || target.Domain != "" || target.AccessLevel != "user" || target.Notes != "replacement" {
		t.Fatalf("public empty fields did not overwrite: %#v", target)
	}
	second := addStateTestTarget(t, store, Target{Hostname: "second", AccessLevel: "none"})
	targets, err := store.ListTargets(ctx)
	if err != nil {
		t.Fatalf("ListTargets: %v", err)
	}
	if len(targets) != 2 || targets[0].ID != added.TargetID || targets[1].ID != second.TargetID {
		t.Fatalf("targets are not in stable ID order: %#v", targets)
	}
}

func TestStateCredentialFindingAndAccessRoundTrips(t *testing.T) {
	store := openStateTestStore(t)
	ctx := context.Background()
	target := addStateTestTarget(t, store, Target{Hostname: "host", AccessLevel: "admin"})
	secret := "p@ss'; DROP TABLE credentials; --\n\x00secret"

	unknownCredID, err := store.AddCredential(ctx, Credential{Username: "unknown", Secret: "unknown-secret"}, "missing")
	if err != nil {
		t.Fatalf("AddCredential unknown target: %v", err)
	}
	firstCredID, err := store.AddCredential(ctx, Credential{
		Username: "alice", Secret: secret, Domain: "EXAMPLE", CredType: "ntlm", Source: "lsass",
	}, "host")
	if err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	secondCredID, err := store.AddCredential(ctx, Credential{
		Username: "alice", Secret: secret, Domain: "EXAMPLE", CredType: "ntlm", Source: "lsass",
	}, "host")
	if err != nil {
		t.Fatalf("AddCredential duplicate: %v", err)
	}
	if unknownCredID >= firstCredID || firstCredID >= secondCredID {
		t.Fatalf("credential IDs not append-only: %d, %d, %d", unknownCredID, firstCredID, secondCredID)
	}
	credentials, err := store.ListCredentials(ctx, "EXAMPLE", "ntlm")
	if err != nil {
		t.Fatalf("ListCredentials: %v", err)
	}
	if len(credentials) != 2 || credentials[0].ID != firstCredID || credentials[1].ID != secondCredID {
		t.Fatalf("filtered credentials = %#v", credentials)
	}
	for _, credential := range credentials {
		if credential.Secret != secret || credential.TargetID == nil || *credential.TargetID != target.TargetID || credential.Target == nil || *credential.Target != "host" {
			t.Fatalf("credential secret/target did not round trip: %#v", credential)
		}
	}
	plaintext, err := store.ListCredentials(ctx, "", "plaintext")
	if err != nil || len(plaintext) != 1 || plaintext[0].CredType != "plaintext" || plaintext[0].TargetID != nil || plaintext[0].Target != nil {
		t.Fatalf("default/unknown-target credentials = %#v, %v", plaintext, err)
	}

	firstFindingID, err := store.AddFinding(ctx, Finding{Title: "default", Description: "details"}, "host")
	if err != nil {
		t.Fatalf("AddFinding: %v", err)
	}
	criticalFindingID, err := store.AddFinding(ctx, Finding{Title: "critical", Severity: "critical", EvidencePath: "evidence.txt"}, "missing")
	if err != nil {
		t.Fatalf("AddFinding critical: %v", err)
	}
	duplicateFindingID, err := store.AddFinding(ctx, Finding{Title: "critical", Severity: "critical", EvidencePath: "evidence.txt"}, "missing")
	if err != nil || duplicateFindingID <= criticalFindingID {
		t.Fatalf("duplicate finding ID = %d, %v", duplicateFindingID, err)
	}
	findings, err := store.ListFindings(ctx, "critical")
	if err != nil || len(findings) != 2 || findings[0].ID != criticalFindingID || findings[1].ID != duplicateFindingID {
		t.Fatalf("critical findings = %#v, %v", findings, err)
	}
	if findings[0].TargetID != nil || findings[0].Target != nil {
		t.Fatalf("unknown finding target was linked: %#v", findings[0])
	}
	infoFindings, err := store.ListFindings(ctx, "info")
	if err != nil || len(infoFindings) != 1 || infoFindings[0].ID != firstFindingID || infoFindings[0].Severity != "info" {
		t.Fatalf("default finding = %#v, %v", infoFindings, err)
	}

	firstAccessID, err := store.LogAccess(ctx, "session-1", "host", "first", "")
	if err != nil {
		t.Fatalf("LogAccess: %v", err)
	}
	secondAccessID, err := store.LogAccess(ctx, "session-1", "host", "second", "lost")
	if err != nil || secondAccessID <= firstAccessID {
		t.Fatalf("second LogAccess = %d, %v", secondAccessID, err)
	}
	if _, err := store.LogAccess(ctx, "session-2", "missing", "unknown", ""); err != nil {
		t.Fatalf("LogAccess unknown target: %v", err)
	}
	access, err := store.ListAccess(ctx)
	if err != nil {
		t.Fatalf("ListAccess: %v", err)
	}
	if len(access) != 3 || access[0].ID != firstAccessID || access[1].ID != secondAccessID || access[0].Method != "first" || access[1].Method != "second" {
		t.Fatalf("access log is not chronological/append-only: %#v", access)
	}
	if access[0].Status != "active" || access[0].Target == nil || *access[0].Target != "host" || access[2].TargetID != nil || access[2].Target != nil {
		t.Fatalf("access defaults/target links = %#v", access)
	}
}

func TestStateSummaryAndExport(t *testing.T) {
	store := openStateTestStore(t)
	ctx := context.Background()
	admin := addStateTestTarget(t, store, Target{Hostname: "admin", AccessLevel: "system"})
	addStateTestTarget(t, store, Target{Hostname: "user", AccessLevel: "user"})
	secret := "plaintext-secret-roundtrip"
	if _, err := store.AddCredential(ctx, Credential{Username: "alice", Secret: secret, Domain: "EXAMPLE"}, "admin"); err != nil {
		t.Fatalf("AddCredential: %v", err)
	}
	if _, err := store.AddFinding(ctx, Finding{Title: "critical", Severity: "critical"}, "admin"); err != nil {
		t.Fatalf("AddFinding critical: %v", err)
	}
	if _, err := store.AddFinding(ctx, Finding{Title: "high", Severity: "high"}, "user"); err != nil {
		t.Fatalf("AddFinding high: %v", err)
	}
	if _, err := store.LogAccess(ctx, "session-1", "admin", "phishing", "active"); err != nil {
		t.Fatalf("LogAccess active: %v", err)
	}
	if _, err := store.LogAccess(ctx, "session-2", "user", "lateral", "lost"); err != nil {
		t.Fatalf("LogAccess lost: %v", err)
	}
	pivotID, err := store.AddPivot(ctx, PivotPath{SourceTargetID: admin.TargetID, DestTargetID: admin.TargetID + 1, Method: "smb"})
	if err != nil || pivotID == 0 {
		t.Fatalf("AddPivot = %d, %v", pivotID, err)
	}

	summary, err := store.Summary(ctx)
	if err != nil {
		t.Fatalf("Summary: %v", err)
	}
	if summary.Targets.Total != 2 || summary.Targets.AdminOrSystem != 1 ||
		summary.Credentials.Total != 1 || summary.Findings.Total != 2 ||
		summary.Findings.Critical != 1 || summary.Findings.High != 1 ||
		summary.AccessEvents.Total != 2 || summary.AccessEvents.Active != 1 {
		t.Fatalf("summary = %#v", summary)
	}
	exported, err := store.Export(ctx)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	if exported.ExportedAt == "" || len(exported.Targets) != 2 || len(exported.Credentials) != 1 || len(exported.Findings) != 2 || len(exported.AccessLog) != 2 || len(exported.PivotPaths) != 1 {
		t.Fatalf("export = %#v", exported)
	}
	if exported.Targets[0].ID >= exported.Targets[1].ID || exported.Findings[0].ID >= exported.Findings[1].ID || exported.AccessLog[0].ID >= exported.AccessLog[1].ID {
		t.Fatalf("export rows are not ID ordered: %#v", exported)
	}
	if exported.Credentials[0].Secret != secret || exported.Credentials[0].Target == nil || *exported.Credentials[0].Target != "admin" {
		t.Fatalf("exported credential = %#v", exported.Credentials[0])
	}
	pivot := exported.PivotPaths[0]
	if pivot.Status != "planned" || pivot.Source == nil || *pivot.Source != "admin" || pivot.Dest == nil || *pivot.Dest != "user" {
		t.Fatalf("exported pivot = %#v", pivot)
	}

	empty := openStateTestStore(t)
	emptyExport, err := empty.Export(ctx)
	if err != nil {
		t.Fatalf("empty Export: %v", err)
	}
	if emptyExport.Targets == nil || emptyExport.Credentials == nil || emptyExport.Findings == nil || emptyExport.AccessLog == nil || emptyExport.PivotPaths == nil {
		t.Fatalf("empty export contains nil arrays: %#v", emptyExport)
	}
}

func TestStateRegisterSessionTargetIsAtomic(t *testing.T) {
	store := openStateTestStore(t)
	ctx := context.Background()
	if _, err := store.db.ExecContext(ctx, `CREATE TRIGGER reject_session_access BEFORE INSERT ON access_log
		WHEN NEW.session_id = 'reject' BEGIN SELECT RAISE(ABORT, 'rejected access'); END;`); err != nil {
		t.Fatalf("create trigger: %v", err)
	}
	update, _, err := store.RegisterSessionTarget(ctx, Target{Hostname: "rollback", IP: "192.0.2.8", AccessLevel: "user"}, "reject", "auto_discover", "active")
	if err == nil {
		t.Fatalf("rejected access unexpectedly succeeded: %#v", update)
	}
	target, lookupErr := store.LookupTargetByHostname(ctx, "rollback")
	if lookupErr != nil || target != nil {
		t.Fatalf("target survived rolled-back registration: %#v, %v", target, lookupErr)
	}
	update, accessID, err := store.RegisterSessionTarget(ctx, Target{Hostname: "committed", AccessLevel: "user"}, "session-1", "auto_discover", "active")
	if err != nil || update.Action != "added" || accessID == 0 {
		t.Fatalf("RegisterSessionTarget = %#v, %d, %v", update, accessID, err)
	}
	access, err := store.ListAccess(ctx)
	if err != nil || len(access) != 1 || access[0].ID != accessID || access[0].Method != "auto_discover" {
		t.Fatalf("committed access = %#v, %v", access, err)
	}
}
