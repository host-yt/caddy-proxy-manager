package handlers

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

func sqliteTables(t *testing.T, db *sql.DB) map[string][]string {
	t.Helper()
	rows, err := db.Query(`SELECT m.name, c.name FROM sqlite_master m JOIN pragma_table_info(m.name) c
		WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var table, column string
		if err := rows.Scan(&table, &column); err != nil {
			t.Fatal(err)
		}
		out[table] = append(out[table], column)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

// No column of any table may still hold the address after an erasure.
func TestGDPRDeleteLeavesNoEmail(t *testing.T) {
	_, db := registerTestHandlers(t, "erasure.db")
	db.SetMaxOpenConns(1)
	const email = "jan&co@example.test"
	for _, q := range []struct {
		stmt string
		args []any
	}{
		{"INSERT INTO users (id, email, password_hash, role, full_name) VALUES (5, ?, 'x', 'client', 'Jan')", []any{email}},
		{"INSERT INTO users (id, email, password_hash, role) VALUES (6, ?, 'x', 'client')", []any{"x" + email}},
		{"INSERT INTO clients (user_id, display_name) VALUES (5, ?)", []any{email}},
		{"INSERT INTO email_verifications (user_id, email, token_hash, expires_at) VALUES (5, ?, 'h', CURRENT_TIMESTAMP)", []any{email}},
		{"INSERT INTO oauth_identities (user_id, provider, issuer, subject, email) VALUES (5, 'oidc', 'i', 's', ?)", []any{email}},
		{"INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, ip) VALUES (1, 5, 'user', 'login.success', 'auth', ?, '192.0.2.1')", []any{email}},
		{"INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id) VALUES (2, 5, 'user', 'login.success', 'auth', 'before-change@example.test')", nil},
		{"INSERT INTO audit_log (id, actor_type, action, entity, entity_id, ip, user_agent) VALUES (3, 'user', 'sso_jump.denied', 'auth', ?, '192.0.2.1', 'ua')", []any{email}},
		{`INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, meta) VALUES (4, 1, 'user', 'user.update', 'user', '5', ?)`,
			[]any{`{"email":"jan\u0026co@example.test","n":9007199254740993,"list":["Jan&Co@example.test"]}`}},
		{`INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, meta) VALUES (5, 1, 'user', 'user.update', 'user', '6', ?)`,
			[]any{`{"email":"x` + email + `"}`}},
	} {
		packageExec(t, db, q.stmt, q.args...)
	}
	if code := runGDPRDelete(t, db); code != http.StatusSeeOther {
		t.Fatalf("status %d", code)
	}

	for table, columns := range sqliteTables(t, db) {
		for _, c := range columns {
			var n int
			if err := db.QueryRow(fmt.Sprintf(`SELECT COUNT(*) FROM "%s" WHERE LOWER(CAST("%s" AS TEXT)) LIKE '%%jan_co@example.test%%'
				AND CAST("%s" AS TEXT) NOT LIKE '%%xjan%%'`, table, c, c)).Scan(&n); err != nil {
				t.Fatalf("%s.%s: %v", table, c, err)
			}
			if n != 0 {
				t.Errorf("%s.%s still holds the address", table, c)
			}
		}
	}
	const mask = "deleted-user-5@hpg.invalid"
	if countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE id IN (1, 2, 3) AND entity_id = '"+mask+"' AND ip IS NULL AND user_agent IS NULL") != 3 {
		t.Error("sign-in rows not masked")
	}
	var meta string
	if err := db.QueryRow("SELECT meta FROM audit_log WHERE id = 4").Scan(&meta); err != nil || strings.Count(meta, mask) != 2 || !strings.Contains(meta, "9007199254740993") {
		t.Errorf("admin row: %s, %v", meta, err)
	}
	if countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE id = 5 AND meta LIKE '%xjan&co@example.test%'") != 1 {
		t.Error("another user's address was changed")
	}
	if countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE action = 'gdpr.delete' AND entity_id = '5' AND meta IS NULL") != 1 ||
		countRows(t, db, "SELECT COUNT(*) FROM data_deletions WHERE user_id = 5 AND email = '"+mask+"'") != 1 {
		t.Error("the erasure itself must stay on record by user id")
	}
}

// A new table that refers to a user needs a decision: erase it in GDPRDelete
// or state here why it stays.
func TestGDPRDeleteCoversUserTables(t *testing.T) {
	_, db := registerTestHandlers(t, "erasure-tables.db")
	erased := []string{
		"access_group_members", "ai_chat_sessions", "api_keys", "audit_log", "clients", "email_verifications",
		"idempotency_keys", "oauth_identities", "password_resets", "recovery_codes", "saved_filters", "users",
		"webauthn_credentials",
	}
	kept := map[string]string{
		"data_deletions": "record of the erasure, holds the mask",
	}
	for table, columns := range sqliteTables(t, db) {
		personal := slices.ContainsFunc(columns, func(c string) bool {
			return c == "user_id" || c == "email" || strings.HasPrefix(c, "phone") || c == "full_name"
		})
		if personal && !slices.Contains(erased, table) && kept[table] == "" {
			t.Errorf("table %s holds user data but GDPRDelete does not cover it", table)
		}
	}
}

// Addresses other than the current one, and IPs kept in meta.
func TestGDPRDeleteMasksOlderIdentity(t *testing.T) {
	_, db := registerTestHandlers(t, "erasure-older.db")
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES
			(5, 'now@example.test', 'x', 'client'), (6, 'other@example.test', 'x', 'client')`,
		"INSERT INTO clients (id, user_id) VALUES (50, 5), (5, 6)",
		`INSERT INTO oauth_identities (user_id, provider, issuer, subject, email) VALUES
			(5, 'oidc', 'i', 's', 'sso@example.test'), (5, 'google', 'g', 's', 'other@example.test')`,
		`INSERT INTO audit_log (id, user_id, actor_type, action, entity, entity_id, ip, meta) VALUES
			(1, NULL, 'user', 'oidc.login.denied', 'auth', 'sso@example.test', '192.0.2.1', NULL),
			(2, 1, 'user', 'user.update', 'user', '5', '198.51.100.1', '{"email":"old@example.test"}'),
			(3, 1, 'user', 'client.create', 'client', '5', NULL, '{"email":"old@example.test"}'),
			(4, 1, 'user', 'client.update', 'client', '50', NULL, '{"email":"old@example.test"}'),
			(5, 1, 'user', 'client.update', 'client', '5', NULL, '{"email":"other@example.test"}'),
			(6, 5, 'user', 'auth.register', 'user', 'old@example.test', '192.0.2.1', '{"actor":"self","ip":"192.0.2.1"}'),
			(7, 5, 'user', 'backend_server.create', 'backend_server', '1', '192.0.2.1', '{"ip":"10.0.0.7","name":"b"}'),
			(8, 6, 'user', 'login.success', 'auth', 'other@example.test', '192.0.2.6', '{"ip":"192.0.2.6"}'),
			(9, 5, 'user', 'logout', 'auth', 'else@example.test', NULL, '{"impersonated_user_id":7,"impersonated_email":"else@example.test"}'),
			(10, 1, 'user', 'route.update', 'route', '3', NULL, '{"impersonated_user_id":5,"impersonated_email":"old@example.test"}'),
			(11, 5, 'user', 'oauth.unlink', 'user', '5', NULL, '{"email":"unlinked@example.test"}'),
			(12, NULL, 'user', 'oidc.login.denied', 'auth', 'unlinked@example.test', '192.0.2.1', NULL),
			(13, NULL, 'user', 'broken', 'x', '1', NULL, 'now@example.test {')`,
	} {
		packageExec(t, db, q)
	}
	if code := runGDPRDelete(t, db); code != http.StatusSeeOther {
		t.Fatalf("status %d", code)
	}
	const mask = "deleted-user-5@hpg.invalid"
	for _, cond := range []string{
		"id = 1 AND entity_id = '" + mask + "' AND ip IS NULL",
		"id = 2 AND meta LIKE '%" + mask + "%' AND ip = '198.51.100.1'",
		"id = 3 AND meta LIKE '%" + mask + "%'",
		"id = 4 AND meta LIKE '%" + mask + "%'",
		"id = 5 AND meta LIKE '%other@example.test%'",
		"id = 6 AND entity_id = '" + mask + "' AND meta = '{\"actor\":\"self\"}'",
		"id = 7 AND meta LIKE '%10.0.0.7%'",
		"id = 8 AND entity_id = 'other@example.test' AND ip = '192.0.2.6' AND meta LIKE '%192.0.2.6%'",
		"id = 9 AND entity_id = 'else@example.test' AND meta LIKE '%else@example.test%'",
		"id = 10 AND meta LIKE '%" + mask + "%'",
		"id = 11 AND meta LIKE '%" + mask + "%'",
		"id = 12 AND entity_id = '" + mask + "' AND ip IS NULL",
		"id = 13 AND meta IS NULL",
	} {
		if countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE "+cond) != 1 {
			t.Errorf("not met: %s", cond)
		}
	}
}

// Rows and addresses that appear after the scan must still be masked.
func TestEraseAuditAfterPrescan(t *testing.T) {
	_, db := registerTestHandlers(t, "erasure-prescan.db")
	db.SetMaxOpenConns(1)
	ctx := t.Context()
	e := store.AuditErasure{UserID: 5, Email: "now@example.test", Through: store.AllAuditRows}
	add := func(id int, email string) {
		t.Helper()
		packageExec(t, db, `INSERT INTO audit_log (id, actor_type, action, entity, entity_id, meta) VALUES (?, 'user', 'x', 'x', '1', ?)`,
			id, `{"who":"`+email+`"}`)
	}
	for _, late := range []string{"", "late@example.test"} {
		packageExec(t, db, "DELETE FROM audit_log")
		add(1, e.Email)
		add(12000, "late@example.test") // another scan window
		pre, err := store.PrescanAudit(ctx, db, e)
		if err != nil {
			t.Fatal(err)
		}
		add(12001, e.Email)
		want := 2
		erasure := e
		if late != "" {
			erasure.Linked, want = []string{late}, 3
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := store.EraseAudit(ctx, tx, []store.AuditErasure{erasure}, pre); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE meta LIKE '%deleted-user-5@%'"); n != want {
			t.Errorf("late address %q: %d rows masked, want %d", late, n, want)
		}
	}
}

// The masking relies on JSON and collation behaviour that differs per database.
func TestEraseAuditMySQL(t *testing.T) {
	db := openTestDBHandlers(t)
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	const email, mask = "mask&me@example.test", "deleted-user-987654@hpg.invalid"
	insert := func(entityID, meta string) int64 {
		t.Helper()
		res, err := tx.Exec(`INSERT INTO audit_log (actor_type, action, entity, entity_id, meta) VALUES ('user', 'test', 'auth', ?, ?)`, entityID, meta)
		if err != nil {
			t.Fatal(err)
		}
		id, err := res.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	own := insert(email, `{"email":"mask\u0026me@example.test","n":9007199254740993}`)
	other := insert("xmask&me@example.test", `{"email":"xmask&me@example.test"}`)
	e := store.AuditErasure{UserID: 987654, Email: email, Through: store.AllAuditRows}
	if err := store.EraseAudit(t.Context(), tx, []store.AuditErasure{e}, nil); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int64]string{own: mask, other: "xmask&me@example.test"} {
		var entityID, meta string
		if err := tx.QueryRow("SELECT entity_id, meta FROM audit_log WHERE id = ?", id).Scan(&entityID, &meta); err != nil {
			t.Fatal(err)
		}
		if entityID != want || !strings.Contains(meta, want) {
			t.Errorf("row %d: %q %s, want %q", id, entityID, meta, want)
		}
	}
}
