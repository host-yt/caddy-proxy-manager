package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/redis/go-redis/v9"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

func TestUsersImpersonateAfterAdminEmailChange(t *testing.T) {
	db := mtlsTLSEditDB(t)
	if _, err := db.Exec(`INSERT INTO users (id, email, password_hash, role)
		VALUES (2, 'old@example.test', 'x', 'super_admin')`); err != nil {
		t.Fatal(err)
	}
	rdb := redis.NewClient(&redis.Options{})
	defer func() { _ = rdb.Close() }()
	rdb.AddHook(&deletionRedis{keys: make(map[string]string)})
	h := &AdminHandlers{
		DB: func() *sql.DB { return db }, Logger: discardLoggerWP3(),
		Sessions: auth.NewSessionManager(rdb, "session", false, "lax", time.Hour),
	}
	h.Sessions.SetEpochSource(db)
	req := httptest.NewRequest(http.MethodPost, "/impersonate/1", nil)
	start := httptest.NewRecorder()
	admin, err := h.Sessions.Create(req.Context(), start, req, auth.NewSession{
		UserID: 2, Email: "old@example.test", Role: "super_admin",
	})
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookieNamed(start, "session"))
	req = req.WithContext(middleware.ContextWithSession(req.Context(), admin))
	router := chi.NewRouter()
	router.Post("/impersonate/{id}", h.UsersImpersonate)

	// A failed lookup must leave the current session alone.
	if _, err := db.Exec("UPDATE users SET is_active = 0 WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	if len(rec.Header().Values("Set-Cookie")) != 0 {
		t.Fatal("administrator session changed despite failed lookup")
	}
	if _, err := db.Exec("UPDATE users SET is_active = 1, email = 'new@example.test' WHERE id = 2"); err != nil {
		t.Fatal(err)
	}
	if current, err := h.Sessions.Load(req.Context(), req); err != nil || current == nil {
		t.Fatalf("admin session lost before impersonation: %v", err)
	}
	rec = httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	cookie := cookieNamed(rec, "session")
	if cookie == nil || rec.Header().Get("Location") != "/app" {
		t.Fatalf("impersonation failed after email change, redirect %q", rec.Header().Get("Location"))
	}
	next := httptest.NewRequest(http.MethodGet, "/app", nil)
	next.AddCookie(cookie)
	sess, err := h.Sessions.Load(next.Context(), next)
	if err != nil || sess == nil || sess.UserID != 1 || sess.ImpersonatorUserID != 2 ||
		sess.ImpersonatorEmail != "new@example.test" || sess.ImpersonatorBinding != admin.Binding {
		t.Fatalf("expected client session with the current admin identity, err = %v", err)
	}
}

// A legacy-secret login that migrates the secret must not overwrite an
// authenticator enrolled after the secret was read.
func TestUpgradeTOTPSecretKeepsNewerEnrollment(t *testing.T) {
	db := openTestDBHandlers(t)
	ctx := context.Background()
	st, err := installstate.New(t.TempDir(), strings.Repeat("t", 32))
	if err != nil {
		t.Fatal(err)
	}
	id, _, cleanup := insertEpochTestUser(t, db, "admin")
	defer cleanup()
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET totp_secret = 'OLDSECRETOLDSECRET', totp_secret_enc = NULL, totp_enabled = 1 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}

	old, ok, needsMigrate := readTOTPSecret(ctx, db, st, id)
	if !ok || !needsMigrate || old != "OLDSECRETOLDSECRET" {
		t.Fatalf("legacy read: %q ok=%v migrate=%v", old, ok, needsMigrate)
	}
	// A concurrent re-enrollment commits before the migration write.
	if err := writeTOTPSecret(ctx, db, st, id, "NEWSECRETNEWSECRET"); err != nil {
		t.Fatal(err)
	}
	upgradeTOTPSecret(ctx, db, st, id, old)
	if got, _, _ := readTOTPSecret(ctx, db, st, id); got != "NEWSECRETNEWSECRET" {
		t.Fatalf("migration restored the replaced secret: got %q", got)
	}

	// The ordinary migration still happens.
	id2, _, cleanup2 := insertEpochTestUser(t, db, "admin")
	defer cleanup2()
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET totp_secret = 'LEGACYLEGACYLEGAC', totp_enabled = 1 WHERE id = ?", id2); err != nil {
		t.Fatal(err)
	}
	upgradeTOTPSecret(ctx, db, st, id2, "LEGACYLEGACYLEGAC")
	if got, ok, migrate := readTOTPSecret(ctx, db, st, id2); !ok || migrate || got != "LEGACYLEGACYLEGAC" {
		t.Fatalf("migration: got %q ok=%v migrate=%v", got, ok, migrate)
	}
}

// MySQL's unicode_ci collation makes "AbC", "abc" and "abc " equal; only the
// exact linked subject may resolve to the linked account.
func TestLinkedIdentityOwnerRequiresExactMatch(t *testing.T) {
	db := openTestDBHandlers(t)
	ctx := context.Background()
	id, _, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	const iss = "https://idp.example"
	subj := "SubJ-" + time.Now().Format("150405.000000000")
	if _, err := db.ExecContext(ctx,
		"INSERT INTO oauth_identities (user_id, provider, subject, issuer) VALUES (?, 'oidc', ?, ?)", id, subj, iss); err != nil {
		t.Fatal(err)
	}

	if got, err := linkedIdentityOwner(ctx, db, "oidc", iss, subj); err != nil || got != id {
		t.Fatalf("exact subject: got %d, %v; want %d", got, err, id)
	}
	for _, s := range []string{strings.ToLower(subj), subj + " "} {
		if got, err := linkedIdentityOwner(ctx, db, "oidc", iss, s); !errors.Is(err, errIdentityNotExact) {
			t.Errorf("subject %q: got %d, %v; want errIdentityNotExact", s, got, err)
		}
	}
	if _, err := linkedIdentityOwner(ctx, db, "oidc", strings.ToUpper(iss), subj); !errors.Is(err, errIdentityNotExact) {
		t.Errorf("case-folded issuer: got %v, want errIdentityNotExact", err)
	}
	if _, err := linkedIdentityOwner(ctx, db, "oidc", iss, "unknown-subject"); !errors.Is(err, sql.ErrNoRows) {
		t.Errorf("unknown subject: got %v, want sql.ErrNoRows", err)
	}
	// Linking a collation-equal subject hits the existing row; reporting it as
	// linked would promise a login that the exact check above refuses.
	if err := SaveIdentity(ctx, db, id, "oidc", strings.ToLower(subj), "", iss); !errors.Is(err, errIdentityNotExact) {
		t.Errorf("collation-equal link: got %v, want errIdentityNotExact", err)
	}
	if err := SaveIdentity(ctx, db, id, "oidc", subj, "", iss); err != nil {
		t.Errorf("exact re-link: %v", err)
	}
}

// The dedicated /auth/sms-otp and /auth/email-otp completions must refuse a
// factor that was disabled after its code was sent.
func TestLegacyOTPVerifyRequiresEnrolledFactor(t *testing.T) {
	db := openTestDBHandlers(t)
	rdb := portalTestRedis(t)
	ctx := context.Background()
	h := epochTestHandlers(db)
	h.RDB = rdb
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", false, "lax", time.Hour)

	for _, method := range []string{"sms", "email"} {
		t.Run(method, func(t *testing.T) {
			id, email, cleanup := insertEpochTestUser(t, db, "admin")
			defer cleanup()
			// Factor disabled (the column default); the code was sent while it was on.
			pending, err := h.issuePending2FA(ctx, id, email, "admin", 0)
			if err != nil {
				t.Fatal(err)
			}
			var (
				ticket, cookie, path string
				code                 = "123456"
			)
			if method == "sms" {
				cookie, path = "hpg_smsotp", "/auth/sms-otp"
				ticket, err = auth.StoreSMSOTP(ctx, rdb, id, code)
			} else {
				cookie, path = "hpg_emailotp", "/auth/email-otp"
				ticket, err = auth.StoreEmailOTP(ctx, rdb, id, code)
			}
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(url.Values{"code": {code}}.Encode()))
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.AddCookie(&http.Cookie{Name: "hpg_2fa_pending", Value: pending})
			req.AddCookie(&http.Cookie{Name: cookie, Value: ticket})
			rec := httptest.NewRecorder()
			if method == "sms" {
				h.SMSOTPVerify(rec, req)
			} else {
				h.EmailOTPVerify(rec, req)
			}
			if loc := rec.Header().Get("Location"); !strings.HasPrefix(loc, "/auth/login") {
				t.Fatalf("disabled %s factor completed login: status %d, Location %q", method, rec.Code, loc)
			}
			if c := cookieNamed(rec, "hpg_session"); c != nil && c.Value != "" {
				t.Fatal("session cookie issued for a disabled factor")
			}
		})
	}
}

// An SSO-jump 2FA ticket was issued under the admin-login policy for its role;
// a role rewritten without an epoch bump must void it.
func TestClaimsForPendingSSORejectsRoleChange(t *testing.T) {
	db := openTestDBHandlers(t)
	ctx := context.Background()
	id, email, cleanup := insertEpochTestUser(t, db, "support")
	defer cleanup()
	epoch, err := auth.UserEpoch(ctx, db, id)
	if err != nil {
		t.Fatal(err)
	}
	pend := pending2FA{UserID: id, Email: email, Role: "support", Epoch: epoch, Via: "sso"}
	// Reseller deletion confines bound users this way, without a bump.
	if _, err := db.ExecContext(ctx, "UPDATE users SET role = 'admin', is_restricted = 1 WHERE id = ?", id); err != nil {
		t.Fatal(err)
	}
	h := epochTestHandlers(db)
	req := httptest.NewRequest(http.MethodPost, "/auth/2fa", nil)
	if _, ok := h.claimsForPending(ctx, httptest.NewRecorder(), req, pend); ok {
		t.Fatal("SSO ticket completed after its role changed")
	}
	// A password ticket follows the epoch only, as before.
	pend.Via = "password"
	if _, ok := h.claimsForPending(ctx, httptest.NewRecorder(), req, pend); !ok {
		t.Fatal("password ticket rejected without an epoch change")
	}
}

// A disabled account must answer a wrong password exactly like any other
// wrong password; its specific message needs the right one.
func TestLoginHidesDisabledAccountWithoutPassword(t *testing.T) {
	db := openTestDBHandlers(t)
	ctx := context.Background()
	h := newLoginCSRFHandlers(t, "d")
	h.DB = func() *sql.DB { return db }

	id, email, cleanup := insertEpochTestUser(t, db, "client")
	defer cleanup()
	hash, err := auth.HashPassword("right-password-1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE users SET password_hash = ?, is_active = 0 WHERE id = ?", hash, id); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	h.LoginPage(w, httptest.NewRequest(http.MethodGet, "/auth/login", nil))
	ck := loginCSRFCookieFrom(w)
	post := func(pw string) *httptest.ResponseRecorder {
		form := url.Values{"email": {email}, "password": {pw}, "csrf_token": {ck.Value}}
		r := httptest.NewRequest(http.MethodPost, "/auth/login", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.AddCookie(ck)
		rec := httptest.NewRecorder()
		h.LoginSubmit(rec, r)
		return rec
	}
	if rec := post("wrong-password-1"); rec.Code != http.StatusUnauthorized || strings.Contains(rec.Body.String(), "disabled") {
		t.Errorf("wrong password on disabled account: got %d, want the generic 401", rec.Code)
	}
	if rec := post("right-password-1"); rec.Code != http.StatusForbidden {
		t.Errorf("right password on disabled account: got %d, want 403", rec.Code)
	}
}

// A revocation of the impersonating admin that lands after the session was
// loaded must not be laundered into a fresh admin session at the new epoch.
func TestEndImpersonationRejectsRevokedImpersonator(t *testing.T) {
	db := openTestDBHandlers(t)
	rdb := portalTestRedis(t)
	ctx := context.Background()
	adminID, _, cleanupAdmin := insertEpochTestUser(t, db, "super_admin")
	defer cleanupAdmin()
	clientID, _, cleanupClient := insertEpochTestUser(t, db, "client")
	defer cleanupClient()
	admin, err := loadSessionClaims(ctx, db, adminID)
	if err != nil {
		t.Fatal(err)
	}
	client, err := loadSessionClaims(ctx, db, clientID)
	if err != nil {
		t.Fatal(err)
	}

	h := epochTestHandlers(db)
	h.Sessions = auth.NewSessionManager(rdb, "hpg_session", false, "lax", time.Minute)
	h.Sessions.SetEpochSource(db)
	ns := newSessionFor(client)
	ns.ImpersonatorUserID, ns.ImpersonatorEpoch = adminID, admin.Epoch
	req := httptest.NewRequest(http.MethodPost, "/auth/end-impersonation", nil)
	start := httptest.NewRecorder()
	if _, err := h.Sessions.Create(ctx, start, req, ns); err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookieNamed(start, "hpg_session"))
	// The handler asks for its DB only after Load validated the session: bump
	// the admin's epoch there to land the revocation inside that window.
	h.DB = func() *sql.DB {
		if _, err := h.Sessions.BumpEpoch(ctx, db, adminID); err != nil {
			t.Fatal(err)
		}
		return db
	}

	rec := httptest.NewRecorder()
	h.EndImpersonation(rec, req)
	if loc := rec.Header().Get("Location"); loc != "/auth/login" {
		t.Fatalf("revoked impersonator restored: Location %q", loc)
	}
	if c := cookieNamed(rec, "hpg_session"); c != nil && c.Value != "" {
		t.Fatal("revoked impersonator got a replacement session cookie")
	}
}
