package i18n

import (
	"context"
	"database/sql"
	"net/http"
	"strings"
	"time"
)

// Remember stores the signed-in user's language for e-mails sent later. A
// browser default only fills an empty value; an explicit choice replaces it.
func Remember(r *http.Request, db *sql.DB, userID int64) {
	c, err := r.Cookie("hpg_lang")
	explicit := supported[strings.ToLower(r.URL.Query().Get("lang"))] || (err == nil && supported[c.Value])
	if !explicit && r.Header.Get("Accept-Language") == "" {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	// Read first: on SQLite even a no-op UPDATE takes the write lock.
	var stored string
	if db.QueryRowContext(ctx, "SELECT lang FROM users WHERE id = ?", userID).Scan(&stored) != nil {
		return
	}
	lang := LangFromRequest(r)
	if stored == lang || (!explicit && stored != "") {
		return
	}
	// Best effort: a missed write only leaves the previous e-mail language.
	_, _ = db.ExecContext(ctx, "UPDATE users SET lang = ? WHERE id = ?", lang, userID)
}

// Recipient is the language to write to email in: the stored one, else fallback.
func Recipient(ctx context.Context, db *sql.DB, email, fallback string) string {
	var lang string
	if db != nil && db.QueryRowContext(ctx, "SELECT lang FROM users WHERE email = ?", email).Scan(&lang) == nil && supported[lang] {
		return lang
	}
	if supported[fallback] {
		return fallback
	}
	return LangEN
}
