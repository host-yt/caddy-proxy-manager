package handlers

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

func selfSignedCAPEM(t *testing.T) string {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test_CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// The Database pane is for super_admins only and shows the candidate CA
// fingerprint with the password step once a certificate is loaded.
func TestSettingsRendersDatabasePane(t *testing.T) {
	tpls, err := view.LoadAdminTemplates()
	if err != nil {
		t.Fatalf("load admin templates: %v", err)
	}
	for _, role := range []string{"super_admin", "admin"} {
		d := settingsPQData{settingsData: settingsData{
			baseAdminData: baseAdminData{Role: role, CSRF: "csrf", CSPNonce: "nonce"},
			Database: databaseView{Driver: "mysql", Host: "db.example.test", Port: 3306,
				CandidateFP: "AA:BB", CandidateSubj: "CN=Test_CA"},
		}}
		var buf bytes.Buffer
		if err := tpls.Render(&buf, "settings", d); err != nil {
			t.Fatalf("render as %s: %v", role, err)
		}
		html := buf.String()
		has := strings.Contains(html, `data-settings-pane="database"`)
		if has != (role == "super_admin") {
			t.Errorf("%s: database pane shown=%v", role, has)
		}
		if role == "super_admin" {
			for _, want := range []string{"db.example.test:3306", "AA:BB", "CN=Test_CA", `action="/admin/settings/database/tls"`, "plaintext"} {
				if !strings.Contains(html, want) {
					t.Errorf("database pane missing %q", want)
				}
			}
		}
	}
}

// Loading a pasted CA stores only a candidate; enabling TLS with a wrong
// password or a fingerprint other than the reviewed one changes nothing.
func TestDatabaseTLSFlowWrongPasswordChangesNothing(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })
	for _, q := range []string{
		"CREATE TABLE settings (`key` TEXT PRIMARY KEY, value TEXT NOT NULL, is_encrypted INTEGER NOT NULL DEFAULT 0, updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
		"CREATE TABLE users (id INTEGER PRIMARY KEY, password_hash TEXT)",
		"CREATE TABLE audit_log (id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT, entity TEXT, entity_id TEXT, meta TEXT, ip TEXT, user_agent TEXT, created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	hash, _ := auth.HashPassword("right-password")
	if _, err := db.Exec("INSERT INTO users (id, password_hash) VALUES (1, ?)", hash); err != nil {
		t.Fatal(err)
	}
	st, err := installstate.New(t.TempDir(), strings.Repeat("x", 32))
	if err != nil {
		t.Fatal(err)
	}
	cipher, _ := st.Encrypt("dbpass")
	if err := st.Save(&installstate.State{DB: &installstate.DBState{Host: "db.example.test", Port: 3306, Name: "n", User: "u", PasswordCipher: cipher}}); err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, State: st, Logger: slog.Default()}

	post := func(fn http.HandlerFunc, form url.Values) {
		req := httptest.NewRequest(http.MethodPost, "/admin/settings/database/x", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req = req.WithContext(middleware.ContextWithSession(req.Context(), &auth.Session{UserID: 1, Role: "super_admin"}))
		fn(httptest.NewRecorder(), req)
	}

	post(h.SettingsDatabaseCandidate, url.Values{"ca_pem": {selfSignedCAPEM(t)}})
	v := h.databaseView(t.Context(), db)
	if v.CandidateFP == "" {
		t.Fatal("pasted CA was not stored as candidate")
	}
	if got := st.Get().DB; got.TLS || got.TLSCAPEM != "" {
		t.Fatal("loading a candidate must not change the saved connection")
	}

	for _, form := range []url.Values{
		{"password": {"wrong"}, "fingerprint": {v.CandidateFP}},
		{"password": {"right-password"}, "fingerprint": {"AA:BB"}}, // not the reviewed CA
	} {
		post(h.SettingsDatabaseEnableTLS, form)
		if got := st.Get().DB; got.TLS || got.TLSCAPEM != "" {
			t.Fatalf("form %v changed the saved connection", form)
		}
	}
}
