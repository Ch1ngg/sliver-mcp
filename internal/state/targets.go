package state

import (
	"context"
	"database/sql"
	"fmt"
)

// Target is the engagement metadata associated with one host.
type Target struct {
	ID          int64
	Hostname    string
	IP          string
	OS          string
	Domain      string
	AccessLevel string
	Notes       string
	CreatedAt   string
	UpdatedAt   string
}

// TargetUpdate describes the result of an idempotent hostname upsert.
type TargetUpdate struct {
	Action   string
	TargetID int64
	Hostname string
	Reason   string
}

// UpsertTarget inserts a new hostname or updates its current metadata. Empty
// IP, OS, and domain values preserve the existing values, matching the
// engagement-state behavior of the reference server.
func (s *Store) UpsertTarget(ctx context.Context, target Target) (TargetUpdate, error) {
	if target.Hostname == "" {
		return TargetUpdate{Action: "skipped", Reason: "empty hostname"}, nil
	}
	var existingID int64
	err := s.db.QueryRowContext(ctx, "SELECT id FROM targets WHERE hostname = ?", target.Hostname).Scan(&existingID)
	switch {
	case err == nil:
		if _, err := s.db.ExecContext(ctx, `UPDATE targets
			SET ip = COALESCE(NULLIF(?, ''), ip),
			    os = COALESCE(NULLIF(?, ''), os),
			    domain = COALESCE(NULLIF(?, ''), domain),
			    access_level = ?, notes = ?, updated_at = datetime('now')
			WHERE id = ?`, target.IP, target.OS, target.Domain, target.AccessLevel, target.Notes, existingID); err != nil {
			return TargetUpdate{}, fmt.Errorf("update target %q: %w", target.Hostname, err)
		}
		return TargetUpdate{Action: "updated", TargetID: existingID, Hostname: target.Hostname}, nil
	case err != sql.ErrNoRows:
		return TargetUpdate{}, fmt.Errorf("look up target %q: %w", target.Hostname, err)
	}

	result, err := s.db.ExecContext(ctx, `INSERT INTO targets
		(hostname, ip, os, domain, access_level, notes) VALUES (?, ?, ?, ?, ?, ?)`,
		target.Hostname, target.IP, target.OS, target.Domain, target.AccessLevel, target.Notes)
	if err != nil {
		return TargetUpdate{}, fmt.Errorf("insert target %q: %w", target.Hostname, err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return TargetUpdate{}, fmt.Errorf("read inserted target ID: %w", err)
	}
	return TargetUpdate{Action: "added", TargetID: id, Hostname: target.Hostname}, nil
}

// LookupTargetByHostname returns nil when no target has this exact hostname.
func (s *Store) LookupTargetByHostname(ctx context.Context, hostname string) (*Target, error) {
	var target Target
	err := s.db.QueryRowContext(ctx, `SELECT id, hostname, ip, os, domain,
		access_level, notes, created_at, updated_at FROM targets WHERE hostname = ?`, hostname).Scan(
		&target.ID, &target.Hostname, &target.IP, &target.OS, &target.Domain,
		&target.AccessLevel, &target.Notes, &target.CreatedAt, &target.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up target %q: %w", hostname, err)
	}
	return &target, nil
}

// LogAccess records a session access event and links it to targetHostname when
// that target is registered. The returned ID identifies the access_log row.
func (s *Store) LogAccess(ctx context.Context, sessionID, targetHostname, method, status string) (int64, error) {
	var targetID any
	if targetHostname != "" {
		var id int64
		err := s.db.QueryRowContext(ctx, "SELECT id FROM targets WHERE hostname = ?", targetHostname).Scan(&id)
		if err != nil && err != sql.ErrNoRows {
			return 0, fmt.Errorf("look up access target %q: %w", targetHostname, err)
		}
		if err == nil {
			targetID = id
		}
	}
	result, err := s.db.ExecContext(ctx,
		"INSERT INTO access_log (session_id, target_id, method, status) VALUES (?, ?, ?, ?)",
		sessionID, targetID, method, status)
	if err != nil {
		return 0, fmt.Errorf("insert access log: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read inserted access log ID: %w", err)
	}
	return id, nil
}
