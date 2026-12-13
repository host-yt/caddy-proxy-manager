package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// The Database settings pane switches the saved MySQL connection to TLS with
// a pinned CA. The CA goes through a candidate setting first: fetched from
// the server (trust on first use) or pasted, shown with its fingerprint, and
// only saved into the install state after a test connection with it works.
// The new setting takes effect when the panel restarts.

const dbTLSCandidateKey = "db.tls_candidate_pem"

type databaseView struct {
	Driver         string
	Host           string
	Port           int
	Local          bool
	TLS            bool
	PinnedFP       string
	CandidateFP    string
	CandidateSubj  string
	CandidateNotCA bool
	TLSOffEnv      bool
	RequireTLSEnvd bool
}

func (h *AdminHandlers) databaseView(ctx context.Context, db *sql.DB) databaseView {
	var v databaseView
	if h.State == nil {
		return v
	}
	s := h.State.Get()
	v.Driver = s.DBDriver
	if v.Driver == "" {
		v.Driver = "mysql"
	}
	if s.DB != nil {
		v.Host, v.Port, v.TLS = s.DB.Host, s.DB.Port, s.DB.TLS
		v.Local = installstate.IsLocalDBHost(s.DB.Host)
		if s.DB.TLSCAPEM != "" {
			v.PinnedFP, _ = installstate.CAFingerprint(s.DB.TLSCAPEM)
		}
	}
	if db != nil {
		var pemText string
		if db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key`=?", dbTLSCandidateKey).Scan(&pemText) == nil && pemText != "" {
			if certs, err := installstate.ParseCAPEM(pemText); err == nil {
				v.CandidateFP, _ = installstate.CAFingerprint(pemText)
				v.CandidateSubj = certs[0].Subject.String()
				_, isCA, _ := installstate.FirstCertPEM(pemText)
				v.CandidateNotCA = !isCA
			}
		}
	}
	v.TLSOffEnv = installstate.EnvOn("DB_TLS_OFF")
	v.RequireTLSEnvd = installstate.EnvOn("DB_REQUIRE_TLS")
	return v
}

func (h *AdminHandlers) requireSuperAdminMySQL(w http.ResponseWriter, r *http.Request) (*sql.DB, *installstate.DBState, bool) {
	sess := middleware.SessionFromContext(r.Context())
	if sess == nil || sess.Role != "super_admin" {
		http.Error(w, "super_admin role required", http.StatusForbidden)
		return nil, nil, false
	}
	db := h.DB()
	if db == nil || h.State == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return nil, nil, false
	}
	s := h.State.Get()
	if s.DB == nil || (s.DBDriver != "" && s.DBDriver != "mysql") {
		redirectWithFlash(w, r, "/admin/settings", "", "database TLS applies to MySQL/MariaDB installs only")
		return nil, nil, false
	}
	st := *s.DB
	return db, &st, true
}

// SettingsDatabaseCandidate stores a CA to review: the pasted PEM, or with an
// empty form the CA the saved database server presents.
func (h *AdminHandlers) SettingsDatabaseCandidate(w http.ResponseWriter, r *http.Request) {
	db, st, ok := h.requireSuperAdminMySQL(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	_ = r.ParseForm()
	pemText := strings.TrimSpace(r.FormValue("ca_pem"))
	source := "pasted"
	if pemText == "" {
		fetched, _, err := installstate.FetchServerCA(ctx, st.Host, st.Port)
		if err != nil {
			h.Logger.Warn("database CA fetch failed", "host", st.Host, "err", err)
			redirectWithFlash(w, r, "/admin/settings", "", "Could not fetch the certificate: "+sanitizeErr(err))
			return
		}
		pemText, source = fetched, "fetched"
	}
	pemText, _, err := installstate.FirstCertPEM(pemText)
	if err != nil {
		redirectWithFlash(w, r, "/admin/settings", "", "Not a PEM certificate: "+sanitizeErr(err))
		return
	}
	fp, _ := installstate.CAFingerprint(pemText)
	if err := h.saveSettings(ctx, db, map[string]string{dbTLSCandidateKey: pemText + "\n"}, false); err != nil {
		redirectWithFlash(w, r, "/admin/settings", "", "save failed")
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(middleware.SessionFromContext(ctx)), Action: "settings.database.ca_candidate",
		Entity: "settings", EntityID: "database", Meta: map[string]any{"source": source, "fingerprint": fp},
	})
	redirectWithFlash(w, r, "/admin/settings", "Certificate loaded ("+source+"). Compare the fingerprint, then confirm with your password.", "")
}

// SettingsDatabaseEnableTLS tests a TLS connection pinned to the candidate CA
// and, when it works, saves it as the panel's database connection.
func (h *AdminHandlers) SettingsDatabaseEnableTLS(w http.ResponseWriter, r *http.Request) {
	db, st, ok := h.requireSuperAdminMySQL(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	sess := middleware.SessionFromContext(ctx)
	_ = r.ParseForm()

	// Step-up: changing how the panel reaches its own database needs the
	// account password, not just a live session.
	var hash string
	if err := db.QueryRowContext(ctx, "SELECT password_hash FROM users WHERE id = ?", sess.UserID).Scan(&hash); err != nil ||
		auth.VerifyPassword(hash, r.FormValue("password")) != nil {
		audit.Write(ctx, db, h.Logger, r, audit.Entry{
			UserID: actorUserID(sess), Action: "settings.database.tls_denied", Entity: "settings", EntityID: "database",
		})
		redirectWithFlash(w, r, "/admin/settings", "", "Password incorrect.")
		return
	}

	var pemText string
	if err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key`=?", dbTLSCandidateKey).Scan(&pemText); err != nil || strings.TrimSpace(pemText) == "" {
		redirectWithFlash(w, r, "/admin/settings", "", "Load a certificate first.")
		return
	}
	fp, err := installstate.CAFingerprint(pemText)
	if err != nil {
		redirectWithFlash(w, r, "/admin/settings", "", "Stored certificate is invalid: "+sanitizeErr(err))
		return
	}
	// Pin only the certificate whose fingerprint the operator reviewed: the
	// candidate may have been replaced since the page was rendered.
	if !strings.EqualFold(strings.TrimSpace(r.FormValue("fingerprint")), fp) {
		redirectWithFlash(w, r, "/admin/settings", "", "The loaded certificate changed since you reviewed it; compare the fingerprint again.")
		return
	}

	password, err := h.State.Decrypt(st.PasswordCipher)
	if err != nil {
		redirectWithFlash(w, r, "/admin/settings", "", "cannot read the saved database password")
		return
	}
	next := *st
	next.TLS, next.TLSCAPEM = true, pemText
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := store.Ping(pingCtx, "mysql", installstate.BuildDSN(next, password)); err != nil {
		h.Logger.Warn("database TLS test failed", "host", st.Host, "err", err)
		redirectWithFlash(w, r, "/admin/settings", "", "TLS test connection failed, nothing changed: "+sanitizeErr(err))
		return
	}

	err = h.State.Update(func(s *installstate.State) error {
		if s.DB == nil {
			return errors.New("database state changed, try again")
		}
		s.DB.TLS, s.DB.TLSCAPEM = true, pemText
		return nil
	})
	if err != nil {
		h.Logger.Error("save install state", "err", err)
		redirectWithFlash(w, r, "/admin/settings", "", "saving the install state failed: "+sanitizeErr(err))
		return
	}
	if _, err := db.ExecContext(ctx, "DELETE FROM settings WHERE `key`=?", dbTLSCandidateKey); err != nil {
		h.Logger.Warn("clear database CA candidate", "err", err)
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "settings.database.tls_enable", Entity: "settings", EntityID: "database",
		Meta: map[string]any{"host": st.Host, "fingerprint": fp},
	})
	redirectWithFlash(w, r, "/admin/settings", "Database TLS saved and tested. Restart the panel container to switch the connection.", "")
}
