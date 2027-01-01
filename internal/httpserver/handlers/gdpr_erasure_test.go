package handlers

import (
	"database/sql"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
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
		{"INSERT INTO audit_log (id, actor_type, action, entity, entity_id) VALUES (3, 'user', 'sso_jump.denied', 'auth', ?)", []any{email}},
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
	if countRows(t, db, "SELECT COUNT(*) FROM audit_log WHERE id IN (1, 2, 3) AND entity_id = '"+mask+"' AND ip IS NULL") != 3 {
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

// The masking relies on JSON and collation behaviour that differs per database.
func TestMaskAuditEmailMySQL(t *testing.T) {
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
	if err := maskAuditEmail(t.Context(), tx, 987654, email, mask); err != nil {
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
