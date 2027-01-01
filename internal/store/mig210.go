package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/pressly/goose/v3"
)

// Migration 210 is Go because masking JSON for several people per row does not
// fit portable SQL. Without a file, the goose CLI leaves it to the panel's boot.
func goMigrations() []*goose.Migration {
	return []*goose.Migration{
		goose.NewGoMigration(210, &goose.GoFunc{RunTx: scrubErasedEmails}, nil),
	}
}

// scrubErasedEmails removes what erasures before it left behind. Redaction is
// one-way, and the deletion log is the only record of which address belonged to
// whom, so it is overwritten last.
func scrubErasedEmails(ctx context.Context, tx *sql.Tx) error {
	list, err := pastErasures(ctx, tx)
	if err != nil {
		return err
	}
	if len(list) > 0 {
		if err := EraseAudit(ctx, tx, list, nil); err != nil {
			return err
		}
	}
	for _, q := range []string{
		"UPDATE audit_log SET meta = NULL WHERE action = 'gdpr.delete'",
		"UPDATE data_deletions SET email = CONCAT('deleted-user-', user_id, '" + erasedDomain + "')",
	} {
		if _, err := tx.ExecContext(ctx, q); err != nil {
			return err
		}
	}
	return nil
}

func pastErasures(ctx context.Context, tx *sql.Tx) ([]AuditErasure, error) {
	var list []AuditErasure
	seen := map[string]bool{}
	add := func(e AuditErasure) {
		if !strings.HasSuffix(e.Email, erasedDomain) {
			list = append(list, e)
			seen[strconv.FormatInt(e.UserID, 10)+strings.ToLower(e.Email)] = true
		}
	}

	rows, err := tx.QueryContext(ctx, `SELECT d.user_id, d.email, COALESCE((SELECT a.id FROM audit_log a
			WHERE a.created_at <= COALESCE(d.completed_at, d.requested_at) ORDER BY a.created_at DESC, a.id DESC LIMIT 1), 0)
		FROM data_deletions d ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var e AuditErasure
		if err := rows.Scan(&e.UserID, &e.Email, &e.Through); err != nil {
			return nil, err
		}
		add(e)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// The erasure's own audit entry holds the address too.
	entries, err := tx.QueryContext(ctx, `SELECT id, entity_id, CAST(meta AS CHAR) FROM audit_log
		WHERE action = 'gdpr.delete' AND entity_id IS NOT NULL AND meta IS NOT NULL ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer entries.Close()
	for entries.Next() {
		var e AuditErasure
		var entityID, raw string
		if err := entries.Scan(&e.Through, &entityID, &raw); err != nil {
			return nil, err
		}
		var m struct {
			Email string `json:"original_email"`
		}
		id, err := strconv.ParseInt(entityID, 10, 64)
		if err != nil || json.Unmarshal([]byte(raw), &m) != nil || m.Email == "" {
			continue
		}
		if e.UserID, e.Email = id, m.Email; !seen[entityID+strings.ToLower(m.Email)] {
			add(e)
		}
	}
	if err := entries.Err(); err != nil {
		return nil, err
	}

	for i := range list {
		// Only while the account is still the erased one: SQLite reuses ids.
		err := tx.QueryRowContext(ctx, `SELECT c.id FROM clients c JOIN users u ON u.id = c.user_id
			WHERE u.id = ? AND u.email = ?`, list[i].UserID, ErasedEmail(list[i].UserID)).Scan(&list[i].ClientID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	return list, nil
}
