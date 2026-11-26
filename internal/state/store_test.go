package state

import (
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
