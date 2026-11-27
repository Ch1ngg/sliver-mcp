package state

import (
	"context"
	"database/sql"
	"fmt"
)

// Target is the engagement metadata associated with one host.
type Target struct {
	ID          int64  `json:"id"`
	Hostname    string `json:"hostname"`
	IP          string `json:"ip"`
	OS          string `json:"os"`
	Domain      string `json:"domain"`
	AccessLevel string `json:"access_level"`
	Notes       string `json:"notes"`
	CreatedAt   string `json:"created_at"`
	UpdatedAt   string `json:"updated_at"`
}

// TargetUpdate describes the result of an idempotent hostname upsert.
type TargetUpdate struct {
	Action   string
	TargetID int64
	Hostname string
	Reason   string
}

type queryer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func upsertTarget(ctx context.Context, db queryer, target Target, preserveMetadata bool) (TargetUpdate, error) {
	if target.Hostname == "" {
		return TargetUpdate{Action: "skipped", Reason: "empty hostname"}, nil
	}
	var existingID int64
	err := db.QueryRowContext(ctx, "SELECT id FROM targets WHERE hostname = ?", target.Hostname).Scan(&existingID)
	switch {
	case err == nil:
		ip, osName, domain := target.IP, target.OS, target.Domain
		if preserveMetadata {
			var current Target
			if err := db.QueryRowContext(ctx, "SELECT ip, os, domain FROM targets WHERE id = ?", existingID).Scan(&current.IP, &current.OS, &current.Domain); err != nil {
				return TargetUpdate{}, fmt.Errorf("read target %q metadata: %w", target.Hostname, err)
			}
			if ip == "" {
				ip = current.IP
			}
			if osName == "" {
				osName = current.OS
			}
			if domain == "" {
				domain = current.Domain
			}
		}
		if _, err := db.ExecContext(ctx, `UPDATE targets
			SET ip = ?, os = ?, domain = ?, access_level = ?, notes = ?, updated_at = datetime('now')
			WHERE id = ?`, ip, osName, domain, target.AccessLevel, target.Notes, existingID); err != nil {
			return TargetUpdate{}, fmt.Errorf("update target %q: %w", target.Hostname, err)
		}
		return TargetUpdate{Action: "updated", TargetID: existingID, Hostname: target.Hostname}, nil
	case err != sql.ErrNoRows:
		return TargetUpdate{}, fmt.Errorf("look up target %q: %w", target.Hostname, err)
	}

	result, err := db.ExecContext(ctx, `INSERT INTO targets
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

func (s *Store) updateTarget(ctx context.Context, target Target, preserveMetadata bool) (TargetUpdate, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TargetUpdate{}, fmt.Errorf("begin target transaction: %w", err)
	}
	defer tx.Rollback()
	update, err := upsertTarget(ctx, tx, target, preserveMetadata)
	if err != nil {
		return TargetUpdate{}, err
	}
	if err := tx.Commit(); err != nil {
		return TargetUpdate{}, fmt.Errorf("commit target transaction: %w", err)
	}
	return update, nil
}

// AddTarget inserts or updates a target using public tool semantics: empty IP,
// OS, and domain values deliberately overwrite existing metadata.
func (s *Store) AddTarget(ctx context.Context, target Target) (TargetUpdate, error) {
	return s.updateTarget(ctx, target, false)
}

// UpsertTarget inserts or updates a target using automatic-discovery
// semantics: empty IP, OS, and domain values preserve existing metadata.
func (s *Store) UpsertTarget(ctx context.Context, target Target) (TargetUpdate, error) {
	return s.updateTarget(ctx, target, true)
}

func listTargets(ctx context.Context, db queryer) ([]Target, error) {
	rows, err := db.QueryContext(ctx, `SELECT id, hostname, ip, os, domain,
		access_level, notes, created_at, updated_at FROM targets ORDER BY id`)
	if err != nil {
		return nil, fmt.Errorf("list targets: %w", err)
	}
	defer rows.Close()
	targets := make([]Target, 0)
	for rows.Next() {
		var target Target
		if err := rows.Scan(&target.ID, &target.Hostname, &target.IP, &target.OS, &target.Domain,
			&target.AccessLevel, &target.Notes, &target.CreatedAt, &target.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan target: %w", err)
		}
		targets = append(targets, target)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate targets: %w", err)
	}
	return targets, nil
}

// ListTargets returns every target in stable ID order.
func (s *Store) ListTargets(ctx context.Context) ([]Target, error) {
	return listTargets(ctx, s.db)
}

// RegisterSessionTarget atomically upserts automatic session metadata and its
// access event. A failed access insert also rolls back the target write.
func (s *Store) RegisterSessionTarget(ctx context.Context, target Target, sessionID, method, status string) (TargetUpdate, int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TargetUpdate{}, 0, fmt.Errorf("begin session target transaction: %w", err)
	}
	defer tx.Rollback()
	update, err := upsertTarget(ctx, tx, target, true)
	if err != nil {
		return TargetUpdate{}, 0, err
	}
	var accessID int64
	if (update.Action == "added" || update.Action == "updated") && target.Hostname != "" {
		accessID, err = logAccess(ctx, tx, sessionID, target.Hostname, method, status)
		if err != nil {
			return TargetUpdate{}, 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return TargetUpdate{}, 0, fmt.Errorf("commit session target transaction: %w", err)
	}
	return update, accessID, nil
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
