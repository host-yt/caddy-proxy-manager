package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func mfaResetDB(t *testing.T) (*sql.DB, int64) {
	t.Helper()
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "mfa.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	res, err := db.Exec(`INSERT INTO users (email, password_hash, role, is_active, totp_enabled, sms_otp_enabled, email_otp_enabled)
		VALUES ('mfa@example.test', 'x', 'admin', 1, 1, 1, 1)`)
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	return db, id
}

// An MFA reset must retire the recovery codes with the factors: SMS and email
// enrollment do not reissue them, so a re-enrolled account would accept the
// old (possibly leaked) set again.
func TestUsersReset2FADeletesRecoveryCodes(t *testing.T) {
	db, id := mfaResetDB(t)
	if _, err := db.Exec(`INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, 'h1'), (?, 'h2')`, id, id); err != nil {
		t.Fatal(err)
	}
	h := limitedAdminHandlers(db)
	router := chi.NewRouter()
	router.Post("/admin/users/{id}/reset-2fa", h.UsersReset2FA)
	req := httptest.NewRequest(http.MethodPost, "/admin/users/"+itoa64(id)+"/reset-2fa", nil)
	req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: id + 1, Role: "super_admin"}))
	router.ServeHTTP(httptest.NewRecorder(), req)

	var generation, epoch int64
	if err := db.QueryRow("SELECT trust_generation, auth_epoch FROM users WHERE id = ?", id).Scan(&generation, &epoch); err != nil || generation != 1 || epoch != 0 {
		t.Errorf("generation=%d epoch=%d err=%v", generation, epoch, err)
	}
	var enrolled bool
	var codes int
	if err := db.QueryRow(`SELECT totp_enabled OR sms_otp_enabled OR email_otp_enabled FROM users WHERE id = ?`, id).Scan(&enrolled); err != nil || enrolled {
		t.Errorf("factors not cleared (enrolled=%v, err=%v)", enrolled, err)
	}
	if err := db.QueryRow(`SELECT COUNT(*) FROM recovery_codes WHERE user_id = ?`, id).Scan(&codes); err != nil || codes != 0 {
		t.Errorf("recovery codes survived the reset (n=%d, err=%v)", codes, err)
	}
}
