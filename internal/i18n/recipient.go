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
	lang := LangFromRequest(r)
	query := "UPDATE users SET lang = ? WHERE id = ? AND lang <> ?"
	args := []any{lang, userID, lang}
	c, err := r.Cookie("hpg_lang")
	explicit := supported[strings.ToLower(r.URL.Query().Get("lang"))] || (err == nil && supported[c.Value])
	if !explicit {
		if r.Header.Get("Accept-Language") == "" {
			return
		}
		query, args = "UPDATE users SET lang = ? WHERE id = ? AND lang = ''", args[:2]
	}
	ctx, cancel := context.WithTimeout(r.Context(), 500*time.Millisecond)
	defer cancel()
	// Best effort: a missed write only leaves the previous e-mail language.
	_, _ = db.ExecContext(ctx, query, args...)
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
