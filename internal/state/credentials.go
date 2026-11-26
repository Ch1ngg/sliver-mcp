package state

import (
	"context"
	"database/sql"
	"fmt"
)

// Credential is harvested secret material. Secret is deliberately plaintext;
// Store.Open protects the containing database with mode 0600.
type Credential struct {
	ID       int64   `json:"id"`
	Username string  `json:"username"`
	Secret   string  `json:"secret"`
	Domain   string  `json:"domain"`
	CredType string  `json:"cred_type"`
	Source   string  `json:"source"`
	TargetID *int64  `json:"target_id"`
	CreatedAt string `json:"created_at"`
	Target   *string `json:"target"`
}

func int64Pointer(value sql.NullInt64) *int64 {
	if !value.Valid {
		return nil
	}
	result := value.Int64
	return &result
}

func stringPointer(value sql.NullString) *string {
	if !value.Valid {
		return nil
	}
	result := value.String
	return &result
}

// AddCredential appends a credential. An unknown target hostname produces a
// null target link rather than an error, and duplicates remain separate rows.
func (s *Store) AddCredential(ctx context.Context, credential Credential, targetHostname string) (int64, error) {
	if credential.CredType == "" {
		credential.CredType = "plaintext"
	}
	var targetID any
	if targetHostname != "" {
		var id int64
		err := s.db.QueryRowContext(ctx, "SELECT id FROM targets WHERE hostname = ?", targetHostname).Scan(&id)
		if err != nil && err != sql.ErrNoRows {
			return 0, fmt.Errorf("look up credential target %q: %w", targetHostname, err)
		}
		if err == nil {
			targetID = id
		}
	}
	result, err := s.db.ExecContext(ctx, `INSERT INTO credentials
		(username, secret, domain, cred_type, source, target_id) VALUES (?, ?, ?, ?, ?, ?)`,
		credential.Username, credential.Secret, credential.Domain, credential.CredType, credential.Source, targetID)
	if err != nil {
		return 0, fmt.Errorf("insert credential: %w", err)
	}
	id, err := result.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("read inserted credential ID: %w", err)
	}
	return id, nil
}

func listCredentials(ctx context.Context, db queryer, domain, credType string) ([]Credential, error) {
	query := `SELECT c.id, c.username, c.secret, c.domain, c.cred_type,
		c.source, c.target_id, c.created_at, t.hostname
		FROM credentials c LEFT JOIN targets t ON c.target_id = t.id WHERE 1=1`
	params := make([]any, 0, 2)
	if domain != "" {
		query += " AND c.domain = ?"
		params = append(params, domain)
	}
	if credType != "" {
		query += " AND c.cred_type = ?"
		params = append(params, credType)
	}
	query += " ORDER BY c.id"
	rows, err := db.QueryContext(ctx, query, params...)
	if err != nil {
		return nil, fmt.Errorf("list credentials: %w", err)
	}
	defer rows.Close()
	credentials := make([]Credential, 0)
	for rows.Next() {
		var credential Credential
		var targetID sql.NullInt64
		var target sql.NullString
		if err := rows.Scan(&credential.ID, &credential.Username, &credential.Secret, &credential.Domain,
			&credential.CredType, &credential.Source, &targetID, &credential.CreatedAt, &target); err != nil {
			return nil, fmt.Errorf("scan credential: %w", err)
		}
		credential.TargetID = int64Pointer(targetID)
		credential.Target = stringPointer(target)
		credentials = append(credentials, credential)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("iterate credentials: %w", err)
	}
	return credentials, nil
}

// ListCredentials applies the optional exact domain/type filters and returns
// rows in stable ID order.
func (s *Store) ListCredentials(ctx context.Context, domain, credType string) ([]Credential, error) {
	return listCredentials(ctx, s.db, domain, credType)
}
