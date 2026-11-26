package state

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// CountSummary is a total-only dashboard group.
type CountSummary struct {
	Total int64 `json:"total"`
}

// TargetSummary counts all targets and privileged targets.
type TargetSummary struct {
	Total         int64 `json:"total"`
	AdminOrSystem int64 `json:"admin_or_system"`
}

// FindingSummary counts all findings and the two highest severity groups.
type FindingSummary struct {
	Total    int64 `json:"total"`
	Critical int64 `json:"critical"`
	High     int64 `json:"high"`
}

// AccessSummary counts all access events and currently active events.
type AccessSummary struct {
	Total  int64 `json:"total"`
	Active int64 `json:"active"`
}

// EngagementSummary is the engagement dashboard aggregate.
type EngagementSummary struct {
	Targets     TargetSummary  `json:"targets"`
	Credentials CountSummary   `json:"credentials"`
	Findings    FindingSummary `json:"findings"`
	AccessEvents AccessSummary `json:"access_events"`
}

// Summary computes all dashboard counts in one consistent SQLite statement.
func (s *Store) Summary(ctx context.Context) (EngagementSummary, error) {
	var summary EngagementSummary
	err := s.db.QueryRowContext(ctx, `SELECT
		(SELECT COUNT(*) FROM targets),
		(SELECT COUNT(*) FROM targets WHERE access_level IN ('admin', 'system')),
		(SELECT COUNT(*) FROM credentials),
		(SELECT COUNT(*) FROM findings),
		(SELECT COUNT(*) FROM findings WHERE severity = 'critical'),
		(SELECT COUNT(*) FROM findings WHERE severity = 'high'),
		(SELECT COUNT(*) FROM access_log),
		(SELECT COUNT(*) FROM access_log WHERE status = 'active')`).Scan(
		&summary.Targets.Total, &summary.Targets.AdminOrSystem, &summary.Credentials.Total,
		&summary.Findings.Total, &summary.Findings.Critical, &summary.Findings.High,
		&summary.AccessEvents.Total, &summary.AccessEvents.Active)
	if err != nil {
		return EngagementSummary{}, fmt.Errorf("summarize engagement: %w", err)
	}
	return summary, nil
}

// EngagementExport is a consistent snapshot of all five engagement tables.
type EngagementExport struct {
	ExportedAt  string       `json:"exported_at"`
	Targets     []Target     `json:"targets"`
	Credentials []Credential `json:"credentials"`
	Findings    []Finding    `json:"findings"`
	AccessLog   []AccessLog  `json:"access_log"`
	PivotPaths  []PivotPath  `json:"pivot_paths"`
}

// Export reads all tables through one read-only transaction. Query helpers
// initialize every slice, so empty tables export as [] rather than null.
func (s *Store) Export(ctx context.Context) (EngagementExport, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return EngagementExport{}, fmt.Errorf("begin export transaction: %w", err)
	}
	defer tx.Rollback()
	exported := EngagementExport{ExportedAt: time.Now().UTC().Format("2006-01-02T15:04:05.000000+00:00")}
	if exported.Targets, err = listTargets(ctx, tx); err != nil {
		return EngagementExport{}, err
	}
	if exported.Credentials, err = listCredentials(ctx, tx, "", ""); err != nil {
		return EngagementExport{}, err
	}
	if exported.Findings, err = listFindings(ctx, tx, ""); err != nil {
		return EngagementExport{}, err
	}
	if exported.AccessLog, err = listAccess(ctx, tx); err != nil {
		return EngagementExport{}, err
	}
	if exported.PivotPaths, err = listPivotPaths(ctx, tx); err != nil {
		return EngagementExport{}, err
	}
	if err := tx.Commit(); err != nil {
		return EngagementExport{}, fmt.Errorf("commit export transaction: %w", err)
	}
	return exported, nil
}
