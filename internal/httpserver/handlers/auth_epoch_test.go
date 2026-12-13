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
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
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

func TestEndImpersonationBindsRestorationToProofEpoch(t *testing.T) {
	for _, tc := range []struct {
		name   string
		revoke bool
		want   string
	}{
		{name: "current", want: "/admin"},
		{name: "revoked", revoke: true, want: "/auth/login"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rdb := portalTestRedis(t)
			db := openTestDBHandlers(t)
			defer db.Close()
			adminID, _, cleanupAdmin := insertEpochTestUser(t, db, "super_admin")
			defer cleanupAdmin()
			clientID, _, cleanupClient := insertEpochTestUser(t, db, "client")
			defer cleanupClient()

			ctx := context.Background()
			admin, err := loadSessionClaims(ctx, db, adminID)
			if err != nil {
				t.Fatal(err)
			}
			client, err := loadSessionClaims(ctx, db, clientID)
			if err != nil {
				t.Fatal(err)
			}
			const cookieName = "hpg_session"
			h := epochTestHandlers(db)
			h.Sessions = auth.NewSessionManager(rdb, cookieName, false, "lax", time.Minute)
			h.Sessions.SetEpochSource(db)
			ns := newSessionFor(client)
			ns.ImpersonatorUserID = adminID
			ns.ImpersonatorEpoch = admin.Epoch
			req := httptest.NewRequest(http.MethodPost, "/auth/end-impersonation", nil)
			start := httptest.NewRecorder()
			if _, err := h.Sessions.Create(ctx, start, req, ns); err != nil {
				t.Fatal(err)
			}
			req.AddCookie(cookieNamed(start, cookieName))
			defer h.Sessions.Destroy(ctx, httptest.NewRecorder(), req)
			if tc.revoke {
				// The handler opens its claims DB only after loading and validating the session.
				h.DB = func() *sql.DB {
					if _, err := h.Sessions.BumpEpoch(ctx, db, adminID); err != nil {
						t.Fatal(err)
					}
					return db
				}
			}

			res := httptest.NewRecorder()
			h.EndImpersonation(res, req)
			if res.Code != http.StatusSeeOther || res.Header().Get("Location") != tc.want {
				t.Fatalf("got %d to %q, want 303 to %q", res.Code, res.Header().Get("Location"), tc.want)
			}
			if old, err := h.Sessions.Load(ctx, req); err != nil || old != nil {
				t.Fatalf("old impersonation session survived: present=%t, err=%v", old != nil, err)
			}
			cookie := cookieNamed(res, cookieName)
			if tc.revoke {
				if cookie != nil {
					t.Fatal("revoked proof issued a replacement cookie")
				}
				return
			}
			if cookie == nil {
				t.Fatal("valid proof did not issue a replacement cookie")
			}
			next := httptest.NewRequest(http.MethodGet, "/admin", nil)
			next.AddCookie(cookie)
			defer h.Sessions.Destroy(ctx, httptest.NewRecorder(), next)
			restored, err := h.Sessions.Load(ctx, next)
			if err != nil || restored == nil {
				t.Fatalf("replacement session did not validate: %v", err)
			}
			if restored.UserID != adminID || restored.Role != "super_admin" || restored.Epoch != admin.Epoch || restored.IsImpersonating() {
				t.Fatal("replacement did not restore the original admin at the validated epoch")
			}
		})
	}
}
