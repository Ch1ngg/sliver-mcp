// Package state persists engagement data in a local SQLite database.
// Credential secrets are deliberately stored unencrypted; the database file
// must therefore be protected as sensitive operator material.
package state

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"

	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    hostname TEXT,
    ip TEXT,
    os TEXT,
    domain TEXT,
    access_level TEXT DEFAULT 'none',
    notes TEXT DEFAULT '',
    created_at TEXT DEFAULT (datetime('now')),
    updated_at TEXT DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT,
    secret TEXT,
    domain TEXT DEFAULT '',
    cred_type TEXT DEFAULT 'plaintext',
    source TEXT DEFAULT '',
    target_id INTEGER,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (target_id) REFERENCES targets(id)
);

CREATE TABLE IF NOT EXISTS access_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT,
    target_id INTEGER,
    method TEXT DEFAULT '',
    status TEXT DEFAULT 'active',
    timestamp TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (target_id) REFERENCES targets(id)
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT,
    severity TEXT DEFAULT 'info',
    description TEXT DEFAULT '',
    evidence_path TEXT DEFAULT '',
    target_id INTEGER,
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (target_id) REFERENCES targets(id)
);

CREATE TABLE IF NOT EXISTS pivot_paths (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_target_id INTEGER,
    dest_target_id INTEGER,
    method TEXT DEFAULT '',
    status TEXT DEFAULT 'planned',
    created_at TEXT DEFAULT (datetime('now')),
    FOREIGN KEY (source_target_id) REFERENCES targets(id),
    FOREIGN KEY (dest_target_id) REFERENCES targets(id)
);
`

// Store is an open engagement-state database.
type Store struct {
	db *sql.DB
}

// Open creates or opens path with mode 0600, enables WAL and foreign keys,
// and installs the complete engagement-state schema.
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("state database path is required")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create state database directory: %w", err)
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create state database: %w", err)
	}
	if err := file.Close(); err != nil {
		return nil, fmt.Errorf("close state database file: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return nil, fmt.Errorf("secure state database: %w", err)
	}

	db, err := sql.Open("sqlite", path)
	if err != nil {
		return nil, fmt.Errorf("open state database: %w", err)
	}
	// A single connection makes connection-local PRAGMAs deterministic and
	// avoids SQLite writer contention for this small local engagement store.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	closeOnError := func(err error) (*Store, error) {
		_ = db.Close()
		return nil, err
	}
	if _, err := db.Exec("PRAGMA journal_mode = WAL"); err != nil {
		return closeOnError(fmt.Errorf("enable SQLite WAL: %w", err))
	}
	if _, err := db.Exec("PRAGMA foreign_keys = ON"); err != nil {
		return closeOnError(fmt.Errorf("enable SQLite foreign keys: %w", err))
	}
	if _, err := db.Exec(schema); err != nil {
		return closeOnError(fmt.Errorf("create state schema: %w", err))
	}
	return &Store{db: db}, nil
}

// Close releases the database handle. The on-disk state remains persistent.
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}
