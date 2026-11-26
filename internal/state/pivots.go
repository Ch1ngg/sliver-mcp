package state

import (
	"context"
	"database/sql"
	"fmt"
)

// PivotPath links a registered source target to a registered destination.
type PivotPath struct {
	ID             int64   `json:"id"`
	SourceTargetID int64   `json:"source_target_id"`
	DestTargetID   int64   `json:"dest_target_id"`
	Method         string  `json:"method"`
	Status         string  `json:"status"`
	CreatedAt      string  `json:"created_at"`
	Source         *string `json:"source"`
	Dest           *string `json:"dest"`
}

// AddPivot appends a pivot path. Foreign keys reject missing endpoint IDs
// without writing a row.
func (s *Store) AddPivot(ctx context.Context, pivot PivotPath) (int64, error) {
	if pivot.Status == "" {
		pivot.Status = "planned"
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO pivot_paths
		(source_target_id, dest_target_id, method, status) VALUES (?, ?, ?, ?)`,
		pivot.SourceTargetID, pivot.DestTargetID, pivot.Method, pivot.Status)
	if err != nil {
		return 0, fmt.Errorf("insert pivot path: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read inserted pivot path ID: %w", err)
	}
	return id, nil
}

func listPivotPaths(ctx context.Context, db queryer) ([]PivotPath, error) {
	rows, err := db.QueryContext(ctx, `SELECT p.id, p.source_target_id,
		p.dest_target_id, p.method, p.status, p.created_at, s.hostname, d.hostname
		FROM pivot_paths p
		LEFT JOIN targets s ON p.source_target_id = s.id
		LEFT JOIN targets d ON p.dest_target_id = d.id ORDER BY p.id`)
	if err != nil {
		return nil, fmt.Errorf("list pivot paths: %w", err)
	}
	defer rows.Close()
	pivots := make([]PivotPath, 0)
	for rows.Next() {
		var pivot PivotPath
		var source, dest sql.NullString
		if err := rows.Scan(&pivot.ID, &pivot.SourceTargetID, &pivot.DestTargetID,
			&pivot.Method, &pivot.Status, &pivot.CreatedAt, &source, &dest); err != nil {
			return nil, fmt.Errorf("scan pivot path: %w", err)
		}
		pivot.Source = stringPointer(source)
		pivot.Dest = stringPointer(dest)
		pivots = append(pivots, pivot)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate pivot paths: %w", err)
	}
	return pivots, nil
}

// ListPivotPaths returns pivot paths in stable ID order.
func (s *Store) ListPivotPaths(ctx context.Context) ([]PivotPath, error) {
	return listPivotPaths(ctx, s.db)
}
