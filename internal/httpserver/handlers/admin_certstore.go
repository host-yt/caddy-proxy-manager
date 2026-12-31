package handlers

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// certStoreView drives the shared certificate storage card (super_admin only).
type certStoreView struct {
	Addr        string
	Username    string
	DB          string
	TLS         bool
	CAPEM       string
	HasPassword bool
	Nodes       int // nodes opted in
}

func (h *AdminHandlers) loadCertStoreView(ctx context.Context, db *sql.DB) certStoreView {
	// Raw on purpose: the password must never be decrypted into a page.
	kv := h.loadSettingsRaw(ctx, db, []string{
		routes.CertStoreAddrKey, routes.CertStoreUsernameKey, routes.CertStorePasswordKey,
		routes.CertStoreDBKey, routes.CertStoreTLSKey, routes.CertStoreCAKey,
	})
	v := certStoreView{
		Addr:        kv[routes.CertStoreAddrKey],
		Username:    kv[routes.CertStoreUsernameKey],
		DB:          defaultStr(kv[routes.CertStoreDBKey], "0"),
		TLS:         kv[routes.CertStoreTLSKey] != "0",
		CAPEM:       kv[routes.CertStoreCAKey],
		HasPassword: kv[routes.CertStorePasswordKey] != "",
	}
	// A failed count only hides the number on the card.
	_ = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM caddy_nodes WHERE shared_cert_storage = 1`).Scan(&v.Nodes)
	return v
}

// validCertStore checks the form before anything reaches Caddy JSON. Braces
// are refused because the storage module expands {placeholders} in every
// string, so "{env.X}" would read the node's environment.
func validCertStore(addr, username, password, dbIndex, caPEM, panelRedis string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || host == "" || strings.ContainsAny(host, "/@{}") || strings.ContainsFunc(host, unicode.IsSpace) {
		return errors.New("address must be host:port")
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return errors.New("address must be host:port")
	}
	if strings.EqualFold(addr, panelRedis) {
		return errors.New("this is the panel's own Redis: nodes must use a separate instance")
	}
	for _, s := range []string{username, password, caPEM} {
		if strings.ContainsAny(s, "{}") {
			return errors.New("braces { } are not allowed")
		}
	}
	if n, err := strconv.Atoi(dbIndex); err != nil || n < 0 || n > 65535 {
		return errors.New("database must be a number")
	}
	if caPEM != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(caPEM)) {
		return errors.New("CA certificate is not valid PEM")
	}
	return nil
}

// SettingsCertStore handles POST /admin/settings/cert-storage. An empty address
// switches the store off; opted-in nodes then go back to local disk.
func (h *AdminHandlers) SettingsCertStore(w http.ResponseWriter, r *http.Request) {
	const back = "/admin/settings#acme"
	sess := middleware.SessionFromContext(r.Context())
	// The store holds every private key: same bar as the other fleet-wide TLS switches.
	if sess == nil || sess.Role != "super_admin" {
		http.Error(w, "super_admin role required", http.StatusForbidden)
		return
	}
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	addr := strings.TrimSpace(r.FormValue("redis_addr"))
	username := strings.TrimSpace(r.FormValue("redis_username"))
	password := r.FormValue("redis_password")
	dbIndex := defaultStr(strings.TrimSpace(r.FormValue("redis_db")), "0")
	caPEM := strings.TrimSpace(r.FormValue("redis_ca_pem"))
	tlsOn := "0"
	if r.FormValue("redis_tls") == "1" {
		tlsOn = "1"
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	if addr != "" {
		if err := validCertStore(addr, username, password, dbIndex, caPEM, h.PanelRedisAddr); err != nil {
			redirectWithFlash(w, r, back, "", "shared storage: "+err.Error())
			return
		}
	}
	// Placeholder rows give FOR UPDATE something to lock, so two first saves
	// cannot each generate a key (same pattern as the WireGuard keypair).
	for _, k := range []string{routes.CertStoreAddrKey, routes.CertStoreEncKey} {
		if _, err := db.ExecContext(ctx,
			store.InsertOrIgnore()+" INTO settings (`key`, value, is_encrypted) VALUES (?, '', 0)", k); err != nil {
			redirectWithFlash(w, r, back, "", "save failed")
			return
		}
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		redirectWithFlash(w, r, back, "", "save failed")
		return
	}
	defer func() { _ = tx.Rollback() }()
	// A swallowed read error would look like a first save and replace the
	// encryption key, so this read must not go through loadSettingsRaw.
	curAddr, hasKey, err := currentCertStore(ctx, tx)
	if err != nil {
		h.Logger.Error("cert store read failed, nothing saved", "err", err)
		redirectWithFlash(w, r, back, "", "save failed")
		return
	}
	plain := map[string]string{routes.CertStoreAddrKey: ""}
	secret := map[string]string{}
	if addr != "" {
		plain = map[string]string{
			routes.CertStoreAddrKey:     addr,
			routes.CertStoreUsernameKey: username,
			routes.CertStoreDBKey:       dbIndex,
			routes.CertStoreTLSKey:      tlsOn,
			routes.CertStoreCAKey:       caPEM,
		}
		if password != "" {
			ct, err := h.encryptSetting(password)
			if err != nil {
				redirectWithFlash(w, r, back, "", "encrypt failed")
				return
			}
			secret[routes.CertStorePasswordKey] = ct
		} else if curAddr != addr {
			// Never send a stored password to a different server.
			plain[routes.CertStorePasswordKey] = ""
		}
		// Generated once and kept: a new key makes every stored certificate unreadable.
		if !hasKey {
			raw := make([]byte, 24) // 32 base64 characters, the module's key length
			if _, err := rand.Read(raw); err != nil {
				redirectWithFlash(w, r, back, "", "key generation failed")
				return
			}
			ct, err := h.encryptSetting(base64.StdEncoding.EncodeToString(raw))
			if err != nil {
				redirectWithFlash(w, r, back, "", "encrypt failed")
				return
			}
			secret[routes.CertStoreEncKey] = ct
		}
	}
	if err := writeSettings(ctx, tx, plain, secret); err != nil {
		redirectWithFlash(w, r, back, "", "save failed")
		return
	}
	if err := tx.Commit(); err != nil {
		redirectWithFlash(w, r, back, "", "save failed")
		return
	}
	// The store joins the deny set for tenant targets, so every node rescreens.
	if h.Routes != nil {
		h.Routes.SchedulePushAllNodes(ctx)
	}
	h.pushCertStoreNodes(ctx, db)
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(sess), Action: "settings.certstore.save", Entity: "settings",
		EntityID: "certstore", Meta: map[string]any{"address": addr, "tls": tlsOn == "1"},
	})
	redirectWithFlash(w, r, back, "Shared certificate storage saved.", "")
}

// currentCertStore locks and reads the stored address and whether a key exists.
func currentCertStore(ctx context.Context, q interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (addr string, hasKey bool, err error) {
	rows, err := q.QueryContext(ctx, "SELECT `key`, value FROM settings WHERE `key` IN (?, ?)"+store.ForUpdate(),
		routes.CertStoreAddrKey, routes.CertStoreEncKey)
	if err != nil {
		return "", false, err
	}
	defer rows.Close()
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return "", false, err
		}
		if k == routes.CertStoreAddrKey {
			addr = v
		} else {
			hasKey = v != ""
		}
	}
	return addr, hasKey, rows.Err()
}

// pushCertStoreNodes re-pushes opted-in nodes. Ids are drained before pushing:
// SchedulePush writes, and SQLite has a single connection.
func (h *AdminHandlers) pushCertStoreNodes(ctx context.Context, db *sql.DB) {
	if h.Routes == nil {
		return
	}
	rows, err := db.QueryContext(ctx, `SELECT id FROM caddy_nodes WHERE shared_cert_storage = 1`)
	if err != nil {
		h.Logger.Warn("cert store saved but nodes not re-pushed; resync them", "err", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		h.Logger.Warn("cert store saved but not every node re-pushed; resync them", "err", err)
	}
	rows.Close()
	for _, id := range ids {
		h.Routes.SchedulePush(id)
	}
}
