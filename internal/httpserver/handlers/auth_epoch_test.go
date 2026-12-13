package handlers

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	_ "github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// insertEpochTestUser creates an admin user and returns id + cleanup.
func insertEpochTestUser(t *testing.T, db *sql.DB, role string) (int64, string, func()) {
	t.Helper()
	email := fmt.Sprintf("epochtest_%d@example.com", time.Now().UnixNano())
	res, err := db.ExecContext(context.Background(),
		`INSERT INTO users (email, password_hash, role, is_active) VALUES (?, 'x', ?, 1)`, email, role)
	if err != nil {
		t.Fatalf("insert user: %v", err)
	}
	id, _ := res.LastInsertId()
	return id, email, func() { _, _ = db.ExecContext(context.Background(), "DELETE FROM users WHERE id = ?", id) }
}

func epochTestHandlers(db *sql.DB) *AuthHandlers {
	return &AuthHandlers{
		DB:     func() *sql.DB { return db },
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
}

// A pre-issued 2FA ticket must not mint a session after the user is deleted:
// the missing row is an explicit denial, never a permissive default.
func TestClaimsForPending_DeletedUserDenied(t *testing.T) {
	db := openTestDBHandlers(t)
	id, email, cleanup := insertEpochTestUser(t, db, "admin")
	ctx := context.Background()

	epoch, err := auth.UserEpoch(ctx, db, id)
	if err != nil {
		t.Fatalf("user epoch: %v", err)
	}
	pend := pending2FA{UserID: id, Email: email, Role: "admin", Epoch: epoch}
	cleanup() // user deleted while the challenge was outstanding

	h := epochTestHandlers(db)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/2fa", nil)
	if _, ok := h.claimsForPending(ctx, rr, req, pend); ok {
		t.Fatal("deleted user completed 2FA")
	}
	if rr.Code != http.StatusSeeOther {
		t.Errorf("want redirect to login, got %d", rr.Code)
	}

	// And the scope lookup must not map the missing row to a global admin.
	if _, err := loadSessionClaims(ctx, db, id); !errors.Is(err, auth.ErrUserGone) {
		t.Errorf("want ErrUserGone for a missing user, got %v", err)
	}
}

// A demotion during the challenge must invalidate the ticket, and the fresh
// read must carry the new lower role.
func TestClaimsForPending_DemotedUser(t *testing.T) {
	db := openTestDBHandlers(t)
	id, email, cleanup := insertEpochTestUser(t, db, "super_admin")
	defer cleanup()
	ctx := context.Background()

	epoch, _ := auth.UserEpoch(ctx, db, id)
	pend := pending2FA{UserID: id, Email: email, Role: "super_admin", Epoch: epoch}

	// Demotion the way the admin handler does it: role change + epoch bump.
	if _, err := db.ExecContext(ctx,
		"UPDATE users SET role = 'support', auth_epoch = auth_epoch + 1 WHERE id = ?", id); err != nil {
		t.Fatalf("demote: %v", err)
	}

	h := epochTestHandlers(db)
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/2fa", nil)
	if _, ok := h.claimsForPending(ctx, rr, req, pend); ok {
		t.Fatal("stale ticket accepted after demotion")
	}

	// A ticket issued after the demotion carries the new role, never the cached one.
	fresh, err := loadSessionClaims(ctx, db, id)
	if err != nil {
		t.Fatalf("load claims: %v", err)
	}
	if fresh.Role != "support" {
		t.Errorf("want role support from the fresh read, got %q", fresh.Role)
	}
	if fresh.Epoch == epoch {
		t.Error("epoch did not move on demotion")
	}
	pend.Epoch = fresh.Epoch
	got, ok := h.claimsForPending(ctx, httptest.NewRecorder(), req, pend)
	if !ok {
		t.Fatal("current ticket rejected")
	}
	if got.Role != "support" {
		t.Errorf("session would be minted with role %q", got.Role)
	}
}

// A deactivated user must not complete an outstanding challenge either.
func TestClaimsForPending_DeactivatedUserDenied(t *testing.T) {
	db := openTestDBHandlers(t)
	id, email, cleanup := insertEpochTestUser(t, db, "admin")
	defer cleanup()
	ctx := context.Background()

	epoch, _ := auth.UserEpoch(ctx, db, id)
	if _, err := db.ExecContext(ctx, "UPDATE users SET is_active = 0 WHERE id = ?", id); err != nil {
		t.Fatalf("deactivate: %v", err)
	}
	h := epochTestHandlers(db)
	if _, ok := h.claimsForPending(ctx, httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "/auth/2fa", nil),
		pending2FA{UserID: id, Email: email, Role: "admin", Epoch: epoch}); ok {
		t.Fatal("deactivated user completed 2FA")
	}
}

// A password proof must not be restampable with the epoch of the reset that
// was meant to invalidate it.
func TestFinalizeLoginAtRejectsMovedEpoch(t *testing.T) {
	db := openTestDBHandlers(t)
	uid, _, cleanup := insertEpochTestUser(t, db, "admin")
	defer cleanup()
	h := epochTestHandlers(db)
	ctx := context.Background()
	proof, err := auth.UserEpoch(ctx, db, uid)
	if err != nil {
		t.Fatalf("user epoch: %v", err)
	}
	// A password reset lands between the proof and the mint.
	if _, err := db.ExecContext(ctx, "UPDATE users SET auth_epoch = auth_epoch + 1 WHERE id = ?", uid); err != nil {
		t.Fatalf("bump: %v", err)
	}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/auth/login", nil)
	// Sessions is nil: reaching the mint would panic, so surviving proves denial.
	h.finalizeLoginAt(ctx, rr, req, uid, proof, "password", "none")

	for _, ck := range rr.Result().Cookies() {
		if ck.Name == "hpg_session" && ck.Value != "" {
			t.Fatal("session minted from a proof whose epoch had moved")
		}
	}
}

// Address changes invalidate a challenge even when the address is later changed
// back. A name edit that submits the same email must not reset authentication.
func TestStaffEmailChangeInvalidatesPendingMFA(t *testing.T) {
	db := openLimitedAdminDB(t)
	admin := limitedAdminHandlers(db)
	h := epochTestHandlers(db)
	ctx := context.Background()
	pend := pending2FA{UserID: 1, Email: "r@x", Epoch: 0}

	save := func(email string) {
		t.Helper()
		form := url.Values{"full_name": {"Edited"}, "email": {email}, "role": {"admin"}, "is_active": {"1"}}
		req := httptest.NewRequest(http.MethodPost, "/admin/users/1/edit", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rctx := chi.NewRouteContext()
		rctx.URLParams.Add("id", "1")
		req = req.WithContext(middleware.ContextWithSession(
			context.WithValue(req.Context(), chi.RouteCtxKey, rctx), &auth.Session{UserID: 3, Role: "admin"}))
		w := httptest.NewRecorder()
		admin.UsersUpdate(w, req)
		var stored, name string
		if err := db.QueryRow("SELECT email, full_name FROM users WHERE id = 1").Scan(&stored, &name); err != nil || stored != email || name != "Edited" {
			t.Fatalf("staff edit failed: %s (%v)", w.Header().Get("Location"), err)
		}
	}
	check := func(want bool) {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "/auth/2fa", nil)
		if _, ok := h.claimsForPending(ctx, httptest.NewRecorder(), req, pend); ok != want {
			t.Fatalf("pending challenge accepted = %t, want %t", ok, want)
		}
	}
	save("r@x")
	check(true)
	save("replaced@x")
	check(false)
	save("r@x")
	check(false)
}
