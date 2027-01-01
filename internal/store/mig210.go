package store

import (
	"context"
	"database/sql"
	"errors"
	"slices"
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

// pastErasure is an erasure together with the records that hold its address.
type pastErasure struct {
	AuditErasure
	deletionID int64 // data_deletions row, 0 without one
	entryID    int64 // gdpr.delete audit row, 0 without one
}

// scrubErasedEmails removes what erasures before it left behind. Redaction is
// one-way, and the deletion log is the only record of which address belonged to
// whom, so it is overwritten last, and only where it was read.
func scrubErasedEmails(ctx context.Context, tx *sql.Tx) error {
	past, err := pastErasures(ctx, tx)
	if err != nil || len(past) == 0 {
		return err
	}
	list := make([]AuditErasure, len(past))
	for i := range past {
		if err := boundPastErasure(ctx, tx, &past[i].AuditErasure, list[:i]); err != nil {
			return err
		}
		list[i] = past[i].AuditErasure
	}
	if err := EraseAudit(ctx, tx, list, nil); err != nil {
		return err
	}
	for _, p := range past {
		if _, err := tx.ExecContext(ctx, "UPDATE audit_log SET meta = NULL WHERE id = ?", p.entryID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "UPDATE data_deletions SET email = ? WHERE id = ?",
			ErasedEmail(p.UserID), p.deletionID); err != nil {
			return err
		}
	}
	return nil
}

// pastErasures returns the recorded erasures that still hold an address, oldest
// first. The erasure's own audit entry marks its end; without one it is the
// last row before the second of the deletion.
func pastErasures(ctx context.Context, tx *sql.Tx) ([]pastErasure, error) {
	entries, err := auditRows(ctx, tx, "action = 'gdpr.delete' AND meta IS NOT NULL ORDER BY id")
	if err != nil {
		return nil, err
	}
	var logged []pastErasure
	for _, r := range entries {
		id, _ := r.subject()
		email, _ := r.fields["original_email"].(string)
		if id > 0 && email != "" && !strings.HasSuffix(email, erasedDomain) {
			logged = append(logged, pastErasure{AuditErasure{UserID: id, Email: email, Through: r.id}, 0, r.id})
		}
	}

	rows, err := tx.QueryContext(ctx, `SELECT d.id, d.user_id, d.email, COALESCE((SELECT MAX(a.id) FROM audit_log a
			WHERE a.created_at < COALESCE(d.completed_at, d.requested_at)), 0)
		FROM data_deletions d ORDER BY d.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var past []pastErasure
	for rows.Next() {
		var p pastErasure
		if err := rows.Scan(&p.deletionID, &p.UserID, &p.Email, &p.Through); err != nil {
			return nil, err
		}
		if strings.HasSuffix(p.Email, erasedDomain) {
			continue
		}
		email := strings.ToLower(p.Email)
		if i := slices.IndexFunc(logged, func(l pastErasure) bool {
			return l.UserID == p.UserID && strings.ToLower(l.Email) == email && l.entryID > p.Through
		}); i >= 0 {
			p.entryID, p.Through = logged[i].entryID, logged[i].Through
			logged = slices.Delete(logged, i, i+1)
		}
		past = append(past, p)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	past = append(past, logged...)
	slices.SortStableFunc(past, func(a, b pastErasure) int {
		switch {
		case a.Through < b.Through:
			return -1
		case a.Through > b.Through:
			return 1
		}
		return 0
	})
	return past, nil
}

// boundPastErasure finds the first audit row of the erased account. The account
// row tells, while it is still the erased one. After that only the address does.
func boundPastErasure(ctx context.Context, tx *sql.Tx, e *AuditErasure, earlier []AuditErasure) error {
	var clientID int64
	err := tx.QueryRowContext(ctx, `SELECT COALESCE(c.id, 0) FROM users u LEFT JOIN clients c ON c.user_id = u.id
		WHERE u.id = ? AND u.email = ?`, e.UserID, ErasedEmail(e.UserID)).Scan(&clientID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil {
		e.ClientID = clientID
		if err := e.BoundByAccount(ctx, tx); err != nil {
			return err
		}
	}
	var after int64
	for _, p := range earlier {
		if p.UserID == e.UserID {
			after = max(after, p.Through)
		}
	}
	if err == nil && e.From <= e.Through {
		e.From = max(e.From, after+1)
		return nil
	}

	e.ClientID, e.ClientFrom, e.From, e.reused = 0, 0, 0, true
	rows, err := auditRows(ctx, tx, `id > ? AND id <= ? AND (user_id = ? OR (entity IN ('user', 'client') AND entity_id = ?))
		ORDER BY id`, after, e.Through, e.UserID, strconv.FormatInt(e.UserID, 10))
	if err != nil {
		return err
	}
	email := strings.ToLower(e.Email)
	for _, r := range rows {
		subject, _ := r.subject()
		if r.creates(false, e.UserID) || (r.action == "user.delete" && subject == e.UserID) {
			e.From = 0 // what came before was another account
		}
		// Nor is every change of owner logged by user id. Another address may mean one.
		if slices.ContainsFunc(r.holders(), func(h auditHolder) bool {
			return h.id == e.UserID && !h.client && strings.ToLower(h.addr) != email
		}) {
			e.From = 0
		}
		if e.From == 0 && r.action != "user.delete" && r.names(false, e.UserID, e.Email) {
			e.From = r.id
		}
	}
	if e.From == 0 {
		e.From = e.Through + 1 // no row can be tied to the account by its id
	}
	return nil
}
