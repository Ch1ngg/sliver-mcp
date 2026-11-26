package state

import (
	"context"
	"database/sql"
	"fmt"
)

// AccessLog records one session access event. Unknown target hostnames are
// intentionally stored with a null target link, matching the reference API.
type AccessLog struct {
	ID        int64   `json:"id"`
	SessionID string  `json:"session_id"`
	TargetID  *int64  `json:"target_id"`
	Method    string  `json:"method"`
	Status    string  `json:"status"`
	Timestamp string  `json:"timestamp"`
	Target    *string `json:"target"`
}

func logAccess(ctx context.Context, db queryer, sessionID, targetHostname, method, status string) (int64, error) {
	if status == "" {
		status = "active"
	}
	var targetID any
	if targetHostname != "" {
		var id int64
		err := db.QueryRowContext(ctx, "SELECT id FROM targets WHERE hostname = ?", targetHostname).Scan(&id)
		if err != nil && err != sql.ErrNoRows {
			return 0, fmt.Errorf("look up access target %q: %w", targetHostname, err)
		}
		if err == nil {
			targetID = id
		}
	}
	result, err := db.ExecContext(ctx,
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

// LogAccess appends a session access event and links targetHostname when that
// exact target is registered.
func (s *Store) LogAccess(ctx context.Context, sessionID, targetHostname, method, status string) (int64, error) {
	return logAccess(ctx, s.db, sessionID, targetHostname, method, status)
}

func listAccess(ctx context.Context, db queryer) ([]AccessLog, error) {
	rows, err := db.QueryContext(ctx, `SELECT a.id, a.session_id, a.target_id,
		a.method, a.status, a.timestamp, t.hostname
		FROM access_log a LEFT JOIN targets t ON a.target_id = t.id ORDER BY a.id`)
	if err != nil {
		return nil, fmt.Errorf("list access log: %w", err)
	}
	defer rows.Close()
	events := make([]AccessLog, 0)
	for rows.Next() {
		var event AccessLog
		var targetID sql.NullInt64
		var target sql.NullString
		if err := rows.Scan(&event.ID, &event.SessionID, &targetID, &event.Method, &event.Status, &event.Timestamp, &target); err != nil {
			return nil, fmt.Errorf("scan access log: %w", err)
		}
		event.TargetID = int64Pointer(targetID)
		event.Target = stringPointer(target)
		events = append(events, event)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate access log: %w", err)
	}
	return events, nil
}

// ListAccess returns access events in chronological insertion order.
func (s *Store) ListAccess(ctx context.Context) ([]AccessLog, error) {
	return listAccess(ctx, s.db)
}
