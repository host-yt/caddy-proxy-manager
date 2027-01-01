package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
)

// Every place a person can set a panel password must refuse short and common ones.
func TestPasswordPolicyOnEverySetPath(t *testing.T) {
	h, db := registerTestHandlers(t, "password-paths.db")
	for _, q := range []string{
		"INSERT INTO users (id, email, password_hash, role, is_active) VALUES (1, 'root@example.test', 'old', 'super_admin', 1)",
		"INSERT INTO users (id, email, password_hash, role, is_active) VALUES (5, 'staff@example.test', 'old', 'support', 1)",
		"INSERT INTO users (id, email, password_hash, role, is_active) VALUES (7, 'pending@example.test', '', 'client', 0)",
		"INSERT INTO users (id, email, password_hash, role, is_active) VALUES (42, 'sso@example.test', '', 'client', 1)",
		"UPDATE users SET password_set = 0 WHERE id IN (7, 42)",
		"INSERT INTO oauth_identities (user_id, provider, issuer, subject) VALUES (42, 'oidc', 'https://idp.example.test', 'sub')",
	} {
		packageExec(t, db, q)
	}
	dbf := func() *sql.DB { return db }
	root := &auth.Session{UserID: 1, Role: "super_admin"}
	admin := limitedAdminHandlers(db)
	admin.Resellers = reseller.New(dbf)
	api := &APIHandlers{DB: dbf, Logger: discardLoggerWP3(), Resellers: admin.Resellers}
	apiPost := func(handler http.HandlerFunc, body map[string]string) *httptest.ResponseRecorder {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, "/api/v1/", strings.NewReader(string(b)))
		rec := httptest.NewRecorder()
		handler(rec, r.WithContext(middleware.ContextWithAPICaller(r.Context(), &middleware.APICaller{UserID: 1, Role: "super_admin"})))
		return rec
	}
	reset, err := auth.CreateResetToken(t.Context(), db, 5, "")
	if err != nil {
		t.Fatal(err)
	}
	signup := signupToken(t, h, 7, "pending@example.test")
	wiz := newTestWizard(t)
	wizDB, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = wizDB.Close() })
	wizDB.SetMaxOpenConns(1)
	packageExec(t, wizDB, `CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT UNIQUE, password_hash TEXT,
		password_set INTEGER, role TEXT, full_name TEXT, is_active INTEGER)`)
	wiz.db = wizDB

	paths := map[string]func(pw string) *httptest.ResponseRecorder{
		"reset": func(pw string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			h.ResetSubmit(rec, portalPost("/auth/reset", url.Values{"token": {reset}, "password": {pw}, "password_confirm": {pw}}))
			return rec
		},
		"signup": func(pw string) *httptest.ResponseRecorder { return confirmSignup(h, signup, pw) },
		"portal password": func(pw string) *httptest.ResponseRecorder {
			r := portalPost("/auth/oidc/start", url.Values{"password": {pw}, "password_confirm": {pw}})
			sess := &auth.Session{UserID: 42, Role: "client", CSRFToken: "tok"}
			rec := httptest.NewRecorder()
			payload := map[string]string{}
			if h.preparePortalPassword(r.Context(), rec, r.WithContext(middleware.ContextWithSession(r.Context(), sess)), payload) || len(payload) != 0 {
				t.Errorf("portal password %q was staged", pw)
			}
			return rec
		},
		"wizard": func(pw string) *httptest.ResponseRecorder {
			rec := httptest.NewRecorder()
			wiz.AdminSubmit(rec, portalPost("/install/admin", url.Values{
				"email": {"a@example.test"}, "full_name": {"A"}, "password": {pw}, "password_confirm": {pw},
			}))
			return rec
		},
		"client create": func(pw string) *httptest.ResponseRecorder {
			return packagePost(admin.ClientsCreate, root, "", url.Values{"display_name": {"Acme"}, "email": {"new@example.test"}, "password": {pw}})
		},
		"user create": func(pw string) *httptest.ResponseRecorder {
			return packagePost(admin.UsersCreate, root, "", url.Values{
				"full_name": {"New"}, "email": {"new@example.test"}, "role": {"support"}, "password": {pw},
			})
		},
		"user edit": func(pw string) *httptest.ResponseRecorder {
			return packagePost(admin.UsersUpdate, root, "5", url.Values{
				"full_name": {"Staff"}, "email": {"staff@example.test"}, "role": {"support"}, "is_active": {"1"}, "password": {pw},
			})
		},
		"reseller create": func(pw string) *httptest.ResponseRecorder {
			return packagePost(admin.ResellersCreate, root, "", url.Values{
				"name": {"R"}, "slug": {"r"}, "owner_email": {"new@example.test"}, "owner_password": {pw},
			})
		},
		"API client create": func(pw string) *httptest.ResponseRecorder {
			return apiPost(api.ClientCreate, map[string]string{"name": "Acme", "email": "new@example.test", "password": pw})
		},
		"API reseller create": func(pw string) *httptest.ResponseRecorder {
			return apiPost(api.ResellerCreate, map[string]string{
				"name": "R", "slug": "r", "owner_email": "new@example.test", "owner_password": pw,
			})
		},
	}
	for name, post := range paths {
		for pw, want := range map[string]string{"Short-1": "12 characters", "PassWord1234": "too common"} {
			rec := post(pw)
			loc, err := url.QueryUnescape(rec.Header().Get("Location"))
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(rec.Body.String()+loc, want) {
				t.Errorf("%s with %q: %d %q %s", name, pw, rec.Code, loc, rec.Body.String())
			}
		}
	}
	if countRows(t, db, "SELECT COUNT(*) FROM users") != 4 || countRows(t, wizDB, "SELECT COUNT(*) FROM users") != 0 ||
		countRows(t, db, "SELECT COUNT(*) FROM users WHERE password_hash NOT IN ('', 'old')") != 0 {
		t.Fatal("a refused password was stored")
	}
	// A refusal must not burn the link.
	if rec := paths["reset"]("a fine passphrase here"); rec.Code == http.StatusBadRequest {
		t.Fatalf("reset after refusal: %d %s", rec.Code, rec.Body.String())
	}
	if rec := paths["signup"]("a fine passphrase here"); rec.Code != http.StatusSeeOther ||
		countRows(t, db, "SELECT COUNT(*) FROM users WHERE id = 7 AND is_active = 1 AND password_set = 1") != 1 {
		t.Fatalf("signup after refusal: %d %s", rec.Code, rec.Header().Get("Location"))
	}
}

// Resuming an install must accept the password the first attempt stored, even
// if the current policy would refuse it for a new account.
func TestInstallAdminResumesWithCommonPassword(t *testing.T) {
	_, db := registerTestHandlers(t, "wizard-resume.db")
	const password = "password1234"
	hash, err := auth.HashPassword(password)
	if err != nil {
		t.Fatal(err)
	}
	packageExec(t, db, "INSERT INTO users (email, password_hash, role, is_active) VALUES ('root@example.test', ?, 'super_admin', 1)", hash)
	if _, err := installAdmin(t.Context(), db, adminForm{Email: "root@example.test", FullName: "Root"}, password); err != nil {
		t.Fatalf("resume: %v", err)
	}
}

func TestPasswordErrorsTranslated(t *testing.T) {
	for _, pw := range []string{"short", "password1234"} {
		en, pl := newPasswordError(i18n.LangEN, pw), newPasswordError(i18n.LangPL, pw)
		if en == "" || pl == "" || en == pl || strings.HasPrefix(pl, "password.") {
			t.Errorf("%q: en %q, pl %q", pw, en, pl)
		}
	}
}
