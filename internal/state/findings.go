package state

import (
	"context"
	"database/sql"
	"fmt"
)

// Finding is one engagement observation optionally linked to a target.
type Finding struct {
	ID           int64   `json:"id"`
	Title        string  `json:"title"`
	Severity     string  `json:"severity"`
	Description  string  `json:"description"`
	EvidencePath string  `json:"evidence_path"`
	TargetID     *int64  `json:"target_id"`
	CreatedAt    string  `json:"created_at"`
	Target       *string `json:"target"`
}

// AddFinding appends a finding. Unknown targets are stored with a null link
// and duplicate findings are not coalesced.
func (s *Store) AddFinding(ctx context.Context, finding Finding, targetHostname string) (int64, error) {
	if finding.Severity == "" {
		finding.Severity = "info"
	}
	var targetID any
	if targetHostname != "" {
		var id int64
		err := s.db.QueryRowContext(ctx, "SELECT id FROM targets WHERE hostname = ?", targetHostname).Scan(&id)
		if err != nil && err != sql.ErrNoRows {
			return 0, fmt.Errorf("look up finding target %q: %w", targetHostname, err)
		}
		if err == nil {
			targetID = id
		}
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO findings
		(title, severity, description, evidence_path, target_id) VALUES (?, ?, ?, ?, ?)`,
		finding.Title, finding.Severity, finding.Description, finding.EvidencePath, targetID)
	if err != nil {
		return 0, fmt.Errorf("insert finding: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read inserted finding ID: %w", err)
	}
	return id, nil
}

func listFindings(ctx context.Context, db queryer, severity string) ([]Finding, error) {
	query := `SELECT f.id, f.title, f.severity, f.description, f.evidence_path,
		f.target_id, f.created_at, t.hostname
		FROM findings f LEFT JOIN targets t ON f.target_id = t.id WHERE 1=1`
	params := make([]any, 0, 1)
	if severity != "" {
		query += " AND f.severity = ?"
		params = append(params, severity)
	}
	query += " ORDER BY f.id"
	rows, err := db.QueryContext(ctx, query, params...)
	if err != nil {
		return nil, fmt.Errorf("list findings: %w", err)
	}
	defer rows.Close()
	findings := make([]Finding, 0)
	for rows.Next() {
		var finding Finding
		var targetID sql.NullInt64
		var target sql.NullString
		if err := rows.Scan(&finding.ID, &finding.Title, &finding.Severity, &finding.Description,
			&finding.EvidencePath, &targetID, &finding.CreatedAt, &target); err != nil {
			return nil, fmt.Errorf("scan finding: %w", err)
		}
		finding.TargetID = int64Pointer(targetID)
		finding.Target = stringPointer(target)
		findings = append(findings, finding)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate findings: %w", err)
	}
	return findings, nil
}

// ListFindings applies the optional exact severity filter in stable ID order.
func (s *Store) ListFindings(ctx context.Context, severity string) ([]Finding, error) {
	return listFindings(ctx, s.db, severity)
}
