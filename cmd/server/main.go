// Hostyt Proxy Gateway — entrypoint.
package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // TZ=Europe/Warsaw works on images without zoneinfo

	"github.com/redis/go-redis/v9"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/accesslog"
	"github.com/host-yt/caddy-proxy-manager/internal/adminscope"
	"github.com/host-yt/caddy-proxy-manager/internal/aichat"
	"github.com/host-yt/caddy-proxy-manager/internal/aitools"
	"github.com/host-yt/caddy-proxy-manager/internal/alert"
	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/backup"
	"github.com/host-yt/caddy-proxy-manager/internal/captcha"
	"github.com/host-yt/caddy-proxy-manager/internal/chatstore"
	"github.com/host-yt/caddy-proxy-manager/internal/cloudflare"
	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/dnssteer"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/portal"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/routes"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/instasync"
	"github.com/host-yt/caddy-proxy-manager/internal/jobs"
	"github.com/host-yt/caddy-proxy-manager/internal/leader"
	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/metrics"
	"github.com/host-yt/caddy-proxy-manager/internal/nodejoin"
	"github.com/host-yt/caddy-proxy-manager/internal/notify"
	"github.com/host-yt/caddy-proxy-manager/internal/oauth2x"
	"github.com/host-yt/caddy-proxy-manager/internal/obs"
	hpgoidc "github.com/host-yt/caddy-proxy-manager/internal/oidc"
	"github.com/host-yt/caddy-proxy-manager/internal/quota"
	"github.com/host-yt/caddy-proxy-manager/internal/reseller"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/sms"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
	"github.com/host-yt/caddy-proxy-manager/internal/wafevents"
	"github.com/host-yt/caddy-proxy-manager/internal/webhook"
	"github.com/host-yt/caddy-proxy-manager/internal/wireguard"
)

const (
	stateDir   = "data"
	sessionTTL = 12 * time.Hour
)

// errWGDisabled marks "WireGuard mode is off", which is a normal state the
// periodic mesh reconcile must not log about.
var errWGDisabled = errors.New("wireguard mode disabled in Settings")

// writeMeshConfig renders wg0.conf for the sidecar. Turning mesh mode off
// does not take the sidecar's interface down, so once a config exists it
// keeps being written while disabled: otherwise deleting, disabling or
// rekeying a node would leave its old key live on the mesh. Only a mesh that
// was never set up stays untouched.
func writeMeshConfig(ctx context.Context, db *sql.DB, cp wireguard.ControlPlane, cw *wireguard.ConfigWriter) error {
	if !cp.Enabled {
		if _, err := os.Stat(filepath.Join(cw.Dir, "wg0.conf")); err != nil {
			return errWGDisabled
		}
	}
	return cw.Write(ctx, db, cp)
}

// Refresh legacy hooks at startup, then pick up changes from other replicas.
func runMeshWriter(ctx context.Context, logger *slog.Logger, write func(context.Context) error) {
	t := time.NewTicker(60 * time.Second)
	defer t.Stop()
	for ctx.Err() == nil {
		writeCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		err := write(writeCtx)
		cancel()
		if err != nil && !errors.Is(err, errWGDisabled) {
			logger.Warn("mesh wg config reconcile failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func main() {
	// "server doctor" (subcommand) and "server -doctor" (flag) both run the
	// preflight checks and exit - never falls through to normal boot.
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		os.Exit(runDoctor())
	}
	// "server healthcheck" is the container HEALTHCHECK: the image is
	// distroless, so there is no curl/wget to probe /readyz with.
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		os.Exit(runHealthcheck())
	}
	// "server recover-admin" resets a locked-out administrator and exits.
	if len(os.Args) > 1 && os.Args[1] == "recover-admin" {
		os.Exit(runRecoverAdmin(os.Args[2:], os.Stdin, os.Stdout, os.Stderr, stateDir))
	}
	doctor := flag.Bool("doctor", false, "run preflight diagnostics and exit")
	flag.Parse()
	if *doctor {
		os.Exit(runDoctor())
	}

	logger := newLogger(os.Getenv("LOG_LEVEL"))
	slog.SetDefault(logger)

	cfg, err := config.Load()
	if err != nil {
		logger.Error("config load failed", "err", err)
		os.Exit(1)
	}

	// API key fast-path HMAC needs a stable key. Derive from APP_SECRET.
	// Empty APP_SECRET falls back to slow Argon2id verify (legacy only).
	if cfg.App.Secret != "" {
		auth.SetHMACKey([]byte("hpg/apikey/v1:" + cfg.App.Secret))
	}

	if err := run(cfg, logger); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Error("server exited with error", "reason", startupMessage(err))
		os.Exit(1)
	}
}

// Driver and URL errors can contain configuration values.
type startupFailure string

func (e startupFailure) Error() string { return string(e) }

func startupMessage(err error) string {
	if failure, ok := err.(startupFailure); ok {
		return failure.Error()
	}
	switch {
	case errors.Is(err, installstate.ErrPlaintextRemoteDB):
		return installstate.ErrPlaintextRemoteDB.Error()
	case errors.Is(err, store.ErrTelemetryDrain):
		return store.ErrTelemetryDrain.Error()
	case errors.Is(err, store.ErrMigrationLocked):
		return store.ErrMigrationLocked.Error()
	default:
		return "unexpected server failure"
	}
}

func reconnectDatabase(ctx context.Context, wizard *handlers.Wizard) error {
	s := wizard.State.Get()
	if s.DB == nil {
		if s.Installed {
			return startupFailure("installed database configuration missing")
		}
		return nil
	}
	if err := wizard.Connect(ctx); err != nil {
		if errors.Is(err, installstate.ErrPlaintextRemoteDB) {
			return installstate.ErrPlaintextRemoteDB
		}
		// Once installed, the wizard is locked and cannot retry a failed connection.
		if s.Installed {
			return startupFailure("installed database reconnection failed, check saved database settings and connectivity")
		}
		wizard.Logger.Warn("Database reconnection failed. Retry the database step in the setup wizard.")
		return nil
	}
	wizard.Logger.Info("db reconnected from saved state", "host", s.DB.Host, "name", s.DB.Name)
	if err := store.RunMigrations(ctx, wizard.DB(), wizard.Migrations, wizard.MigDir); err != nil {
		if errors.Is(err, store.ErrTelemetryDrain) {
			return store.ErrTelemetryDrain
		}
		if errors.Is(err, store.ErrMigrationLocked) {
			return store.ErrMigrationLocked
		}
		return startupFailure("database migration failed, check schema and TRIGGER privileges (docs/INSTALL.md)")
	}
	wizard.Logger.Info("migrations up-to-date")
	return nil
}

func bindPanelServices(h *handlers.AdminHandlers, db *sql.DB) {
	h.WGPeers.DB = db
	h.SMS.SetDB(db)
	h.AIFactory = aichat.NewFactory(db, h.State.Decrypt)
	h.ChatStore = chatstore.New(db)
	h.AITools = aitools.New(db)
}

// Register each service for every pool the wizard opens. A resumed install
// already has a pool, but resubmitting the DB step closes and replaces it.
func newDBBinder(wizard *handlers.Wizard) func(func(*sql.DB)) {
	var binders []func(*sql.DB)
	wizard.OnDBReady = func(db *sql.DB) {
		for _, bind := range binders {
			bind(db)
		}
	}
	return func(bind func(*sql.DB)) {
		binders = append(binders, bind)
		if db := wizard.DB(); db != nil {
			bind(db)
		}
	}
}

func run(cfg *config.Config, logger *slog.Logger) error {
	rootCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// bgCtx is cancelled AFTER HTTP shutdown so fire-and-forget background
	// pushes drain cleanly instead of being killed mid-flight by SIGTERM.
	bgCtx, bgCancel := context.WithCancel(context.Background())
	defer bgCancel()

	siemFwd, err := audit.NewForwarder(cfg.Security.SIEMWebhook, logger)
	if err != nil {
		return startupFailure("invalid AUDIT_SIEM_WEBHOOK")
	}
	state, err := installstate.New(stateDir, cfg.App.Secret)
	if err != nil {
		return startupFailure("could not load installation state")
	}

	rdb := redis.NewClient(&redis.Options{
		Addr:     cfg.Redis.Addr,
		Password: cfg.Redis.Password,
		DB:       cfg.Redis.DB,
	})
	if err := pingRedis(rootCtx, rdb, 15*time.Second); err != nil {
		return startupFailure("Redis connection failed")
	}
	logger.Info("redis connected", "addr", cfg.Redis.Addr)

	sessions := auth.NewSessionManager(
		rdb,
		cfg.Security.SessionCookieName,
		cfg.Security.SessionCookieSecure,
		cfg.Security.SessionCookieSameSite,
		sessionTTL,
	)
	sessions.SetStrictSecure(cfg.Security.SessionCookieSecureStrict)

	installTpls, err := view.LoadInstallTemplates()
	if err != nil {
		return startupFailure("could not load embedded templates")
	}
	authTpls, err := view.LoadAuthTemplates()
	if err != nil {
		return startupFailure("could not load embedded templates")
	}
	adminTpls, err := view.LoadAdminTemplates()
	if err != nil {
		return startupFailure("could not load embedded templates")
	}
	appTpls, err := view.LoadAppTemplates()
	if err != nil {
		return startupFailure("could not load embedded templates")
	}
	statusTpls, err := view.LoadStatusTemplates()
	if err != nil {
		return startupFailure("could not load embedded templates")
	}

	wizard := &handlers.Wizard{
		State:      state,
		Templates:  installTpls,
		Logger:     logger,
		Migrations: proxygateway.MigrationsFS,
		MigDir:     "migrations",
		DefaultTLS: cfg.DB.TLS,
	}

	if err := reconnectDatabase(rootCtx, wizard); err != nil {
		return err
	}

	// MAC key for the per-(node, route) mTLS RBAC check token. Derived from
	// APP_SECRET, so it needs no storage and is stable across restarts; a
	// derivation failure only disables token issuance (checks then fall back to
	// the IP allow-list unless MTLS_RBAC_ALLOW_UNSIGNED is off, which denies).
	mtlsRBACKey, err := state.DeriveKey(security.MTLSRBACKeyLabel)
	if err != nil {
		logger.Warn("mtls rbac key derivation failed; role checks will be refused", "err", err)
		mtlsRBACKey = nil
	}

	routesSvc := &routes.Service{
		DB:                       wizard.DB(),
		MTLSRBACKey:              mtlsRBACKey,
		Quota:                    &quota.Service{DB: wizard.DB},
		Logger:                   logger,
		AskURL:                   buildAskURL(cfg, false),
		RemoteAskURL:             buildAskURL(cfg, true),
		ACMEEmail:                cfg.Caddy.ACMEEmail,
		ACMEStaging:              cfg.Caddy.ACMEStaging,
		PanelPublicHost:          panelPublicHost(cfg.App.URL),
		PanelInternalHost:        cfg.App.PanelInternalHost,
		PanelInternalPort:        cfg.App.PanelInternalPort,
		CacheModuleAvailable:     cfg.Caddy.CacheHandlerAvailable,
		Layer4ModuleAvailable:    cfg.Caddy.Layer4Available,
		WeightedLBAvailable:      cfg.Caddy.WeightedLBAvailable,
		RateLimitModuleAvailable: cfg.Caddy.RateLimitAvailable,
		WAFModuleAvailable:       cfg.Caddy.WAFModuleAvailable,
		GeoModuleAvailable:       cfg.Caddy.GeoIPAvailable,
		DNS01ModuleAvailable:     cfg.Caddy.DNS01Available,
		// External-HTTPS-upstream routes: at-rest secret crypto + host allowlist.
		// Per-purpose sub-key so a route-secret leak/rotation is scoped
		// (CRYPTO-02); Decrypt auto-detects legacy + v2 envelopes.
		EncryptSecret: state.Scoped("route").Encrypt,
		DecryptSecret: state.Scoped("route").Decrypt,
		// Node admin-proxy keys are written by the tunnel enable/rotate flow
		// with the unscoped state key, so they are read with it too.
		DecryptNodeSecret:         state.Decrypt,
		ExternalUpstreamAllowlist: cfg.Security.ExternalUpstreamAllowlist,
		// Incremental per-route Caddy push (PATCH/POST/DELETE by @id) for
		// single-route changes; INCREMENTAL_PATCH=0 reverts to full /load.
		IncrementalPush: os.Getenv("INCREMENTAL_PATCH") != "0",
		// Coalesce rapid config pushes per node within this window (ms).
		// HPG_PUSH_DEBOUNCE_MS=0 disables; default 500.
		PushDebounceMs: pushDebounceMs(),
		BgCtx:          bgCtx,
		// AccessLogURL: when set, every Caddy node's config gains a logging
		// block that POSTs per-request JSON to HPG's ingest endpoint.
		// Env: ACCESS_LOG_URL (e.g. "http://app:8080/internal/access-log").
		AccessLogURL: os.Getenv("ACCESS_LOG_URL"),
		// CADDY-03: optional node Caddy Admin API bind override. Default empty
		// = 0.0.0.0:2019 (bridge-scoped). Set 127.0.0.1:2019 on shared-namespace
		// deployments to lock the Admin API to loopback.
		CaddyAdminListen: os.Getenv("HPG_CADDY_ADMIN_LISTEN"),
		// Optional allow-list of node IDs the override applies to, so the
		// bind can be moved one node at a time. Empty = all nodes.
		CaddyAdminListenNodes: os.Getenv("HPG_CADDY_ADMIN_LISTEN_NODES"),
	}
	bindDBWhenReady := newDBBinder(wizard)
	bindDBWhenReady(func(db *sql.DB) { routesSvc.DB = db })
	// Authoritative auth-epoch source for the per-request session check.
	bindDBWhenReady(func(db *sql.DB) { sessions.SetEpochSource(db) })
	sessions.SetIdleSource(wizard.DB)
	// A pre-upgrade replica still serving traffic ignores restricted-admin
	// confinement and auth epochs; this side can only shout about it.
	sessions.StartLegacyWatch(context.Background(), logger)

	// Settings saved in the panel win over CADDY_ACME_*, also after a restart.
	bindDBWhenReady(func(db *sql.DB) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		rows := map[string]string{}
		if r, err := db.QueryContext(ctx,
			"SELECT `key`, value, is_encrypted FROM settings WHERE `key` IN ('acme.email','acme.staging','acme.ca_url','acme.eab_kid','acme.eab_hmac')"); err == nil {
			defer r.Close()
			for r.Next() {
				var k, v string
				var enc bool
				if err := r.Scan(&k, &v, &enc); err == nil {
					if enc {
						if dec, err := state.Decrypt(v); err == nil {
							v = dec
						} else {
							v = ""
						}
					}
					rows[k] = v
				}
			}
		}
		if v := rows["acme.email"]; v != "" {
			routesSvc.ACMEEmail = v
		}
		if v := rows["acme.staging"]; v != "" {
			routesSvc.ACMEStaging = v == "1"
		}
		if v := rows["acme.ca_url"]; v != "" {
			routesSvc.ACMECaURL = v
		}
		if v := rows["acme.eab_kid"]; v != "" {
			routesSvc.ACMEEabKID = v
		}
		if v := rows["acme.eab_hmac"]; v != "" {
			routesSvc.ACMEEabHMAC = v
		}
	})

	// Wire the wizard's self-bootstrap hook now that routesSvc exists.
	// CaddySubmit will call this once the operator's first node is inserted.
	wizard.ResyncNode = routesSvc.Resync

	mailer := &mail.Mailer{
		DB:     wizard.DB(),
		State:  state,
		Logger: logger,
	}
	// Refresh mailer DB once pool is live (covers slow boot).
	bindDBWhenReady(func(db *sql.DB) { mailer.DB = db })

	captchaV := captcha.New(cfg.Security.CaptchaProvider, cfg.Security.CaptchaSecret)
	captchaV.SetSiteKey(cfg.Security.CaptchaSiteKey)
	captchaV.DB = wizard.DB
	captchaV.State = state

	oidcSvc := &hpgoidc.Service{DB: wizard.DB(), State: state}
	// Bind DB lazily if pool not ready yet.
	bindDBWhenReady(func(db *sql.DB) { oidcSvc.DB = db })

	// Social-login (GitHub, Google) provider service. DB resolved lazily via
	// the same wizard.DB accessor the handlers use.
	oauth2xSvc := &oauth2x.Service{DB: wizard.DB, State: state}

	wgSvc := &wireguard.Service{DB: wizard.DB, State: state}
	// Per-purpose sub-key shared by every WireGuard secret at rest (CRYPTO-02):
	// mesh PSKs here, customer tunnel keys in wgpeer below.
	wgEnc := state.Scoped("wg")
	wgCW := &wireguard.ConfigWriter{Dir: "/app/wg", Enc: wgEnc}
	writeWG := func(ctx context.Context) error {
		db := wizard.DB()
		if db == nil {
			return errors.New("db not ready")
		}
		cp, err := wgSvc.Get(ctx)
		if err != nil {
			return err
		}
		return writeMeshConfig(ctx, db, cp, wgCW)
	}
	joinSvc := &nodejoin.Service{DB: wizard.DB, WG: wgSvc, Enc: wgEnc, WriteWGConfig: writeWG}

	cfSvc := cloudflare.New(wizard.DB, state)
	// Seed refresh so middleware has correct trust flag on first request.
	go func() {
		time.Sleep(2 * time.Second)
		ctx, cancel := context.WithTimeout(rootCtx, 3*time.Second)
		defer cancel()
		cfSvc.Refresh(ctx)
		captchaV.Refresh(ctx)
	}()

	// Construct Prometheus metrics early so handler structs can hold a pointer
	// at init time. Route/WG gauges that need DB-backed funcs are wired later.
	mtr := obs.New()

	authH := &handlers.AuthHandlers{
		DB: wizard.DB, Sessions: sessions, Templates: authTpls, Logger: logger,
		RDB: rdb, Mailer: mailer, Captcha: captchaV, OIDC: oidcSvc, OAuth2X: oauth2xSvc, AppURL: cfg.App.URL,
		State: state, Metrics: mtr,
		// SMS wired after smsSvc is declared below; see lazy assignment.
	}
	backupSvc := &backup.Service{
		DB:            wizard.DB,
		State:         state,
		Logger:        logger,
		StateFilePath: stateDir + "/install_state.json",
		WGConfigDir:   "/app/wg",
	}
	// Wire the webhook emitter once whSvc exists (declared a few lines below).
	// Pointer set after construction; backup.Run reads it lazily.

	whSvc := webhook.New(wizard.DB, state, logger)
	whSvc.Metrics = mtr
	backupSvc.Webhooks = whSvc
	smsSvc := sms.New(nil, logger)
	smsSvc.State = state
	authH.SMS = smsSvc
	notifier := &notify.Customer{DB: wizard.DB, Mail: mailer, SMS: smsSvc, Logger: logger}
	routesSvc.Notifier = notifier
	// Alert evaluator (leader-only ticker wired below; deduped via alert_log).
	alertEval := &alert.Evaluator{
		DB: wizard.DB, Logger: logger,
		Webhooks: whSvc, Mailer: mailer, SMS: smsSvc,
		Cfg:      alert.LoadConfig(),
		RouteSvc: routesSvc,
		Metrics:  mtr,
		Decrypt:  state.Decrypt,
	}
	routesSvc.AutoFailoverEnabled = alertEval.Cfg.AutoFailoverEnabled
	// DNS steering reconciler (leader-only ticker wired below): keeps A/AAAA
	// records for dns_steering_enabled routes in sync with node health.
	dnsSteerSvc := &dnssteer.Reconciler{
		DB:            wizard.DB,
		Logger:        logger,
		DecryptSecret: state.Decrypt,
	}
	// Register process-wide so every audit.Write forwards (149 call-sites).
	audit.SetDefaultForwarder(siemFwd)
	// Access log store + live-tail broker. Attribution is scoped to the routes
	// the authenticated node actually serves, so one node's token cannot write
	// history onto another node's (or another tenant's) route.
	alRetention := 500
	if v := os.Getenv("LOG_RETENTION_PER_ROUTE"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			alRetention = n
		}
	}
	alStore := accesslog.New(wizard.DB, alRetention)
	alBroker := accesslog.NewBroker()
	alIngest := &accesslog.IngestHandler{
		Store:  alStore,
		Broker: alBroker,
		Logger: logger,
		ResolveRoutes: func(ctx context.Context, nodeID int64) (accesslog.NodeRouteIndex, error) {
			return accesslog.LoadNodeRouteIndex(ctx, wizard.DB(), nodeID, routesSvc.PanelPublicHost)
		},
		// Validate the per-node agent token against caddy_nodes.agent_token_hash,
		// the same credential the WG/stats node endpoints use, and return the
		// node identity so ingest can scope attribution to that node's routes.
		AuthNode: func(ctx context.Context, token string) (int64, bool) {
			db := wizard.DB()
			if db == nil {
				return 0, false
			}
			var id int64
			err := db.QueryRowContext(ctx,
				`SELECT id FROM caddy_nodes WHERE agent_token_hash IS NOT NULL AND agent_token_hash = SHA2(?, 256) LIMIT 1`,
				token,
			).Scan(&id)
			if err != nil || id <= 0 {
				return 0, false
			}
			return id, true
		},
	}

	wafStore := wafevents.New(wizard.DB)
	adminH := &handlers.AdminHandlers{
		DB: wizard.DB, Sessions: sessions, Templates: adminTpls, Logger: logger,
		AppURL: authH.AppURL,
		State:  state, Mailer: mailer, OIDC: oidcSvc, Cloudflare: cfSvc, Captcha: captchaV,
		Joiner: joinSvc, WG: wgSvc, Backups: backupSvc, Webhooks: whSvc, SMS: smsSvc,
		RDB: rdb, Metrics: mtr,
		SIEMForwarder:  siemFwd,
		Enforce2FAEnv:  cfg.Security.RequireAdmin2FA,
		PanelRedisAddr: cfg.Redis.Addr,
		// mTLS RBAC checks must present the panel-issued (node, route) token.
		MTLSRBACKey:           mtlsRBACKey,
		MTLSRBACAllowUnsigned: cfg.Security.MTLSRBACAllowUnsigned,
		AdminScope:            adminscope.New(wizard.DB),
		Quota:                 &quota.Service{DB: wizard.DB},
		Resellers:             reseller.New(wizard.DB),
		AccessLogs:            alStore,
		AccessLogBroker:       alBroker,
		WAFEvents:             wafStore,
	}

	// Bash bootstrap script served at GET /install/node.sh.
	scriptBody, err := handlers.LoadScriptFromFS(proxygateway.ScriptsFS, "scripts/node-join.sh")
	if err != nil {
		return startupFailure("could not load embedded node scripts")
	}
	joinH := &handlers.NodeJoinHandler{
		DB:          wizard.DB,
		Logger:      logger,
		Joiner:      joinSvc,
		AskURL:      routesSvc.RemoteAskURL,
		ACMEEmail:   cfg.Caddy.ACMEEmail,
		ScriptBody:  scriptBody,
		ScriptName:  "node-join.sh",
		RDB:         rdb,
		PerIPPerMin: 10,
		Webhooks:    whSvc,
	}
	pskScript, err := handlers.LoadScriptFromFS(proxygateway.ScriptsFS, "scripts/node-psk.sh")
	if err != nil {
		return startupFailure("could not load embedded node scripts")
	}
	pskH := &handlers.NodePSKHandler{
		DB:            wizard.DB,
		Logger:        logger,
		Enc:           wgEnc,
		RDB:           rdb,
		PerIPPerMin:   30,
		ScriptBody:    pskScript,
		WriteWGConfig: writeWG,
		PeerPublicKey: func(ctx context.Context) (string, error) {
			cp, err := wgSvc.Get(ctx)
			return cp.PublicKey, err
		},
	}
	adminH.SetConfigRefs(&routesSvc.ACMEEmail, &routesSvc.ACMEStaging, &routesSvc.ACMECaURL, &routesSvc.ACMEEabKID, &routesSvc.ACMEEabHMAC)
	adminH.ResyncNode = routesSvc.Resync
	adminH.Routes = routesSvc
	adminH.WriteWGConfig = writeWG
	adminH.AlertCfg = alertEval.Cfg
	adminH.AlertEval = alertEval

	slaveMode := os.Getenv("HPG_SLAVE") == "1"
	slaveToken := os.Getenv("HPG_SLAVE_TOKEN")
	syncNotifier := instasync.New(wizard.DB, state, logger)
	adminH.SlaveMode = slaveMode
	adminH.SlaveToken = slaveToken
	if !slaveMode {
		adminH.SyncNotifier = syncNotifier
		// Notify slaves after every PushAll (boot push + drift reconcile).
		routesSvc.AfterPush = syncNotifier.Notify
	}
	clientH := &handlers.ClientHandlers{
		DB: wizard.DB, Sessions: sessions, Templates: appTpls, Routes: routesSvc, Logger: logger,
		State: state, SMS: smsSvc, Mailer: mailer, AccessLogs: alStore,
	}

	// Built-in forward-auth portal: local access groups + per-route grants +
	// verify/login served on the protected host through Caddy. Reuses the users
	// table for identities and the same cookie flags as the panel session.
	portalSvc := portal.New(wizard.DB)
	adminH.Portal = portalSvc
	portalH := &handlers.PortalHandlers{
		DB: wizard.DB, RDB: rdb, Logger: logger, Portal: portalSvc, Metrics: mtr,
		Secure:   cfg.Security.SessionCookieSecure,
		SameSite: handlers.ParseSameSite(cfg.Security.SessionCookieSameSite),
		TTL:      sessionTTL,
		State:    state,
		OAuth2X:  oauth2xSvc,
		AppURL:   cfg.App.URL,
		Auth:     authH,
	}

	// Passkey/WebAuthn (nil-safe). Requires a valid App.URL to derive RPID.
	var passkeyH *handlers.PasskeyHandlers
	if wa, err := auth.NewWebAuthn(cfg.App.URL, "Hostyt Proxy Gateway"); err != nil {
		logger.Warn("passkeys disabled: bad App.URL for WebAuthn RPID")
	} else {
		passkeyH = &handlers.PasskeyHandlers{
			DB: wizard.DB, RDB: rdb, Sessions: sessions, Logger: logger, WA: wa, Auth: authH,
			Metrics: mtr,
		}
		authH.Passkeys = passkeyH
	}
	askH := &handlers.AskHandler{
		DB:          wizard.DB,
		RDB:         rdb,
		Logger:      logger,
		Metrics:     mtr,
		PerIPPerMin: cfg.Security.RateLimitAskPerMin,
		PanelDomain: panelDomainFromURL(cfg.App.URL),
	}
	apiH := &handlers.APIHandlers{
		DB:         wizard.DB,
		Logger:     logger,
		Routes:     routesSvc,
		AdminScope: adminscope.New(wizard.DB),
		Quota:      &quota.Service{DB: wizard.DB},
		Resellers:  reseller.New(wizard.DB),
		Sessions:   sessions,
		AccessLogs: alStore,
		WAFEvents:  wafStore,
	}

	// Customer-WG bootstrap + node-agent endpoints.
	wgPeerSvc := &wgpeer.Service{
		Logger: logger,
		Enc:    wgEnc,
	}
	wgBootH := &handlers.WGBootstrapHandler{
		DB:          wizard.DB,
		Logger:      logger,
		Peers:       wgPeerSvc,
		RDB:         rdb,
		PerIPPerMin: 60,
		AppURL:      cfg.App.URL,
		// wstunnel health changed: resync so the WSS /wg-tunnel route is added
		// (healthy) or the stale route removed (unhealthy) - drift won't.
		OnWstunnelHealthy: func(nodeID int64) {
			go func() {
				defer func() { _ = recover() }()
				ctx, cancel := context.WithTimeout(routesSvc.BackgroundCtx(), 30*time.Second)
				defer cancel()
				if err := routesSvc.Resync(ctx, nodeID); err != nil {
					logger.Error("wstunnel health resync failed", "node_id", nodeID, "err", err)
				}
			}()
		},
	}
	adminH.WGPeers = wgPeerSvc
	bindDBWhenReady(func(db *sql.DB) { bindPanelServices(adminH, db) })
	clientH.SetWGPeers(wgPeerSvc)
	clientH.ReissueRDB = rdb

	// Panel observability: route/WG gauges wired now that DB-backed funcs exist.
	mtr.SetRouteGauges(
		func() int {
			db := wizard.DB()
			if db == nil {
				return 0
			}
			// Bound the scrape query: a slow/deadlocked DB must not pin the
			// Prometheus scrape goroutine on a pool conn indefinitely.
			ctx, cancel := context.WithTimeout(rootCtx, 2*time.Second)
			defer cancel()
			var n int
			_ = db.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM routes WHERE status IN ('active','dns_ok','pending_ssl')").Scan(&n)
			return n
		},
		func() int {
			db := wizard.DB()
			if db == nil {
				return 0
			}
			ctx, cancel := context.WithTimeout(rootCtx, 2*time.Second)
			defer cancel()
			var n int
			_ = db.QueryRowContext(ctx,
				"SELECT COUNT(*) FROM caddy_nodes WHERE "+store.NodeLive("")+" AND health_status = 'healthy'").Scan(&n)
			return n
		},
	)
	routesSvc.Metrics = mtr
	// DB pool saturation gauges (pool is 50/15); alert on wait_count climbing.
	mtr.SetDBPoolGauges(func() sql.DBStats {
		if db := wizard.DB(); db != nil {
			return db.Stats()
		}
		return sql.DBStats{}
	})

	// WG observability: active peer count + worst handshake-age. Wired
	// here so the Prometheus scrape can alert on stale tunnels.
	mtr.SetWGGauges(
		func() int {
			db := wizard.DB()
			if db == nil {
				return 0
			}
			ctx, cancel := context.WithTimeout(rootCtx, 2*time.Second)
			defer cancel()
			var n int
			_ = db.QueryRowContext(ctx,
				`SELECT COUNT(*) FROM customer_wg_peer WHERE status='active'`).Scan(&n)
			return n
		},
		func() float64 {
			db := wizard.DB()
			if db == nil {
				return 0
			}
			ctx, cancel := context.WithTimeout(rootCtx, 2*time.Second)
			defer cancel()
			var v sql.NullFloat64
			_ = db.QueryRowContext(ctx,
				`SELECT MAX(TIMESTAMPDIFF(SECOND, last_handshake_at, NOW()))
				   FROM customer_wg_peer
				  WHERE status='active' AND last_handshake_at IS NOT NULL`).Scan(&v)
			if v.Valid {
				return v.Float64
			}
			return 0
		},
	)

	// Leader election: in a multi-replica deploy only the leader runs
	// background workers (health probe, metrics poller, reconciler, drift
	// probe, backup scheduler). Single-replica deploys always lead.
	leaderElec := leader.New(rdb)
	go leaderElec.Run(rootCtx)
	routesSvc.IsLeader = leaderElec.IsLeader

	// Bind before anything can advertise this generation: a port conflict or a
	// bad bind address must kill this process, not fence the healthy older
	// fleet into a permanent drain.
	ln, lnErr := net.Listen("tcp", cfg.App.Bind)
	if lnErr != nil {
		return startupFailure("could not bind HTTP listener, check APP_BIND")
	}
	defer ln.Close()
	serveGate := obs.NewServingGate(servingSettle)

	health := &obs.Health{
		DB:              wizard.DB,
		RDB:             rdb,
		IsLeader:        leaderElec.IsLeader,
		Installed:       state.IsInstalled,
		GenerationCheck: sessions.FleetGenerationReady,
		Serving:         serveGate.Check,
		Logger:          logger,
	}

	// Announce our session generation so a FUTURE upgrade (one where both
	// binaries know about this heartbeat) can fence readiness on it - this
	// release's old binary predates the mechanism and cannot be fenced. Bound
	// to rootCtx and gated on local readiness, which now includes owning a
	// listener that answered a real request: an instance that cannot serve
	// must never hold the fleet's newest generation.
	sessions.StartGenerationHeartbeat(rootCtx, logger, health.LocalServingReady)
	// A newer generation owning the fleet means this binary's more permissive
	// session handling must stop now; drain via the normal shutdown path.
	go func() {
		select {
		case <-rootCtx.Done():
		case <-sessions.FleetFenceTripped():
			logger.Error("newer session generation is live in the fleet - draining this replica")
			stop()
		}
	}()

	// Boot push: re-pushes DB config to every enabled node so a Caddy
	// restart (lost autosave) self-heals without waiting for drift probe.
	go func() {
		select {
		case <-rootCtx.Done():
			return
		case <-time.After(10 * time.Second):
		}
		if !leaderElec.IsLeader() {
			return
		}
		guard(logger, "boot-push", routesSvc.PushAll)(rootCtx)
	}()

	// Background node health probe — leader-only.
	go runTicker(rootCtx, 30*time.Second, leaderElec, guard(logger, "health-probe", routesSvc.HealthProbe))

	// Background route reconciler — leader-only, picks up stuck routes.
	go runTicker(rootCtx, 60*time.Second, leaderElec, guard(logger, "reconcile", routesSvc.Reconcile))

	// Alias ownership re-check — leader-only. Re-proves aliases that lost their
	// backfilled proof in migration 00138 without any operator action.
	go runTicker(rootCtx, 10*time.Minute, leaderElec, guard(logger, "alias-recheck", routesSvc.RecheckPendingAliases))

	// Durable push markers (node_push_pending) left by a crash or a failed push - leader-only.
	go runTicker(rootCtx, 30*time.Second, leaderElec, guard(logger, "push-drain", routesSvc.DrainPendingPushes))

	// Certificate probe: TLS handshake per SSL route against its node, records
	// the served cert in route_certs (API certificate block, cert_failing alert).
	go runTicker(rootCtx, time.Minute, leaderElec, guard(logger, "cert-probe", routesSvc.ProbeCerts))

	// Background drift probe — leader-only, 5 min cadence.
	go runTicker(rootCtx, 5*time.Minute, leaderElec, guard(logger, "drift", routesSvc.ReconcileDrift))

	// Auto-failover: routes on down nodes (≥5 min) migrate to healthy
	// peers in the same group; leader-only, 2 min cadence.
	go runTicker(rootCtx, 2*time.Minute, leaderElec, guard(logger, "failover", routesSvc.AutoFailover))

	// Mesh wg0.conf reconcile - deliberately NOT leader-gated: the file is
	// replica-local and each replica feeds its own WireGuard sidecar, so every
	// one of them has to re-render from the shared database. Without this, a
	// mesh mutation handled by one replica (a node join, a PSK rekey confirm)
	// would never reach the others' sidecars. 60s keeps the gap under
	// WireGuard's 120s rekey window, so a handshake is not lost. Write is a
	// no-op when the rendered content is unchanged.
	go runMeshWriter(rootCtx, logger, writeWG)

	// Ephemeral routes (ttl_seconds) - leader-only sweep; build skips them anyway.
	go runTicker(rootCtx, 30*time.Second, leaderElec, guard(logger, "route-expiry", routesSvc.DeleteExpired))

	// Webhook dispatcher — leader-only, 30s cadence.
	go runTicker(rootCtx, 30*time.Second, leaderElec, guard(logger, "webhooks", whSvc.Dispatch))
	// Alert evaluator - leader-only, 60s cadence; deduped via alert_log.
	go runTicker(rootCtx, 60*time.Second, leaderElec, guard(logger, "alert-eval", alertEval.Tick))
	routesSvc.Webhooks = whSvc

	// DNS steering — health-driven A/AAAA sync for active_active route groups;
	// leader-only. DNS_STEERING_INTERVAL=0 disables (default 60s cadence).
	if os.Getenv("DNS_STEERING_INTERVAL") != "0" {
		go runTicker(rootCtx, envDurationOr("DNS_STEERING_INTERVAL", 60*time.Second), leaderElec, guard(logger, "dns-steering", dnsSteerSvc.Reconcile))
	}

	pruneRetention := guard(logger, "audit-prune", func(ctx context.Context) {
		db := wizard.DB()
		if db == nil {
			return
		}
		if n, err := audit.Prune(ctx, db); err != nil {
			logger.Warn("audit retention prune", "err", err)
		} else if n > 0 {
			logger.Info("audit retention prune", "rows", n)
		}
		if n, err := accesslog.PruneRollups(ctx, db); err != nil {
			logger.Warn("rollup retention prune", "err", err)
		} else if n > 0 {
			logger.Info("rollup retention prune", "rows", n)
		}
		if n, err := accesslog.PruneAccessLog(ctx, db); err != nil {
			logger.Warn("access-log retention prune", "rows", n, "err", err)
		} else if n > 0 {
			logger.Info("access-log retention prune", "rows", n)
		}
		// AI-04: bound AI chat transcript retention (ai.chat_retention_days).
		if n, err := chatstore.New(db).PruneChats(ctx); err != nil {
			logger.Warn("ai chat retention prune", "err", err)
		} else if n > 0 {
			logger.Info("ai chat retention prune", "rows", n)
		}
	})
	go runLeaderOnly(rootCtx, leaderElec, func(ctx context.Context) {
		runRetention(ctx, pruneRetention)
	})

	// Idempotency key purge — leader-only, daily; run once 30s after boot to
	// clear any keys that expired while the app was down.
	go func() {
		select {
		case <-rootCtx.Done():
			return
		case <-time.After(30 * time.Second):
		}
		if db := wizard.DB(); db != nil && leaderElec.IsLeader() {
			if err := middleware.IdempotencyPurgeExpired(rootCtx, db); err != nil {
				logger.Error("idem-purge", "err", err)
			} else {
				logger.Info("idem-purge done (startup)")
			}
		}
	}()
	go runTicker(rootCtx, 24*time.Hour, leaderElec, guard(logger, "idem-purge", func(ctx context.Context) {
		db := wizard.DB()
		if db == nil {
			return
		}
		if err := middleware.IdempotencyPurgeExpired(ctx, db); err != nil {
			logger.Error("idem-purge", "err", err)
			return
		}
		logger.Info("idem-purge done")
	}))

	// Background Caddy metrics poller (60s interval) — leader-only.
	go runLeaderOnly(rootCtx, leaderElec, guard(logger, "metrics-poller", func(ctx context.Context) {
		metrics.New(wizard.DB, logger).Run(ctx)
	}))

	// Background backup scheduler (interval setting in DB; 0 = disabled) —
	// leader-only.
	go runLeaderOnly(rootCtx, leaderElec, guard(logger, "backup-scheduler", func(ctx context.Context) {
		(&backup.Scheduler{Service: backupSvc}).Run(ctx)
	}))

	// Backup restore drill — leader-only, 72h cadence.
	drillJob := &jobs.BackupDrillJob{DB: wizard.DB, State: state, Logger: logger}
	adminH.DrillJob = drillJob
	go runLeaderOnly(rootCtx, leaderElec, guard(logger, "backup-drill", drillJob.Run))

	// WG peer key rotation — leader-only, 6h cadence.
	go runLeaderOnly(rootCtx, leaderElec, guard(logger, "wg-key-rotation", func(ctx context.Context) {
		(&jobs.WGKeyRotationJob{
			DB: wizard.DB, Logger: logger, Peers: wgPeerSvc,
			Routes:   routesSvc,
			Notifier: notifier,
		}).Run(ctx)
	}))

	// GeoIP DB central download — leader-only, daily (HPG_GEOIP_INTERVAL override).
	geoipJob := &jobs.GeoIPUpdateJob{
		DB: wizard.DB, State: state, Logger: logger,
		Interval: envDurationOr("HPG_GEOIP_INTERVAL", 24*time.Hour),
	}
	adminH.GeoIPJob = geoipJob
	go runLeaderOnly(rootCtx, leaderElec, guard(logger, "geoip-update", geoipJob.Run))

	// GeoIP ASN DB - same credentials, same leader-only/daily cadence.
	go runLeaderOnly(rootCtx, leaderElec, guard(logger, "geoip-asn-update", (&jobs.GeoIPASNUpdateJob{
		DB: wizard.DB, State: state, Logger: logger,
		Interval: envDurationOr("HPG_GEOIP_INTERVAL", 24*time.Hour),
	}).Run))

	statusPageH := &handlers.StatusPageHandlers{
		DB:        wizard.DB,
		Templates: statusTpls,
		Logger:    logger,
	}
	srv := httpserver.New(httpserver.Deps{
		Config:          cfg,
		Logger:          logger,
		InstallState:    state,
		Sessions:        sessions,
		Wizard:          wizard,
		Auth:            authH,
		Admin:           adminH,
		Client:          clientH,
		Portal:          portalH,
		Ask:             askH,
		API:             apiH,
		APIDocs:         &handlers.APIDocsHandler{DB: wizard.DB, State: state},
		Passkey:         passkeyH,
		SessionList:     &handlers.SessionsHandlers{Sessions: sessions, Admin: adminH, Client: clientH, Logger: logger},
		NodeJoin:        joinH,
		NodePSK:         pskH,
		WGBoot:          wgBootH,
		NodeGeoIP:       &handlers.NodeGeoIPHandler{DB: wizard.DB, Logger: logger},
		NodeWAFIngest:   &handlers.NodeWAFIngestHandler{DB: wizard.DB, WAFEvents: wafStore, Logger: logger, Metrics: mtr, PanelHost: routesSvc.PanelPublicHost},
		TrustCFIP:       cfSvc.TrustConnectingIP,
		Metrics:         mtr,
		Health:          health,
		RDB:             rdb,
		StaticFS:        proxygateway.StaticFS,
		WorldSVGSubFS:   mustSubFS(proxygateway.StaticFS, "web/static"),
		StatusPage:      statusPageH,
		AccessLogIngest: alIngest,
		FOSSBilling: &handlers.FOSSBillingHandlers{
			DB:         wizard.DB,
			Routes:     routesSvc,
			AdminScope: adminscope.New(wizard.DB),
		},
		OAuthIdentity: &handlers.OAuthIdentityHandlers{
			Auth:   authH,
			DB:     wizard.DB,
			Logger: logger,
		},
		SlaveMode: slaveMode,
	})

	httpSrv := &http.Server{
		Addr:              cfg.App.Bind,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		logger.Info("http server starting", "addr", ln.Addr().String(), "env", cfg.App.Env, "installed", state.IsInstalled())
		serveErr := httpSrv.Serve(ln)
		serveGate.MarkStopped(serveErr)
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			logger.Error("http server error")
			stop()
		}
	}()

	// Only a listener that answered a real request may open the generation
	// gate; until then this replica advertises nothing and older peers keep
	// serving. Keeps retrying so a slow start heals instead of wedging.
	go func() {
		if probeSelfServing(rootCtx, obs.LoopbackTarget(ln.Addr()), logger) {
			serveGate.MarkServing()
			logger.Info("http listener confirmed serving", "addr", ln.Addr().String())
		}
	}()

	<-rootCtx.Done()
	logger.Info("shutdown signal received")

	// Drain longer than WriteTimeout (30s) so a request admitted just before
	// SIGTERM isn't cut mid-response.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	err = httpSrv.Shutdown(shutdownCtx)
	// HTTP drained: now cancel background pushes so they don't outlive exit.
	bgCancel()
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return startupFailure("HTTP shutdown failed")
	}
	return err
}

// servingSettle is how long the listener must keep serving after its first
// answered probe before we advertise - a flapping bind must not fence peers.
const servingSettle = 5 * time.Second

// probeSelfServing loops until the local listener answers /healthz over
// loopback, proving this process owns traffic. Returns false only if the
// server is shutting down.
func probeSelfServing(ctx context.Context, target string, logger *slog.Logger) bool {
	client := &http.Client{Timeout: 3 * time.Second}
	url := "http://" + target + "/healthz"
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err == nil {
			resp, rerr := client.Do(req)
			if rerr == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode < 500 {
					return true
				}
				rerr = fmt.Errorf("status %d", resp.StatusCode)
			}
			err = rerr
		}
		// Noisy only once it stops looking like a normal slow start.
		if attempt == 5 && logger != nil {
			logger.Error("self probe of local listener still failing", "target", target, "err", err)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(time.Second):
		}
	}
}

// guard wraps a background task so a panic is logged and swallowed instead
// of crashing the whole process. Unlike HTTP handlers, background goroutines
// have no Recoverer middleware, so one nil-deref in a reconciler/poller would
// otherwise take down the entire control plane.
func guard(logger *slog.Logger, name string, fn func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		defer func() {
			if r := recover(); r != nil {
				logger.Error("background task panicked", "task", name, "panic", r, "stack", string(debug.Stack()))
			}
		}()
		fn(ctx)
	}
}

// envDurationOr parses a Go duration env var, falling back to def on empty/invalid.
func envDurationOr(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			return d
		}
	}
	return def
}

// runTicker fires fn on every interval tick, but only when leaderElec says
// this replica is the leader. Non-leader ticks are skipped silently, so a
// hot standby just waits.
func runTicker(ctx context.Context, interval time.Duration, le *leader.Election, fn func(context.Context)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if le.IsLeader() {
				fn(ctx)
			}
		}
	}
}

// Sweep on leadership acquisition so frequent restarts cannot postpone cleanup
// forever. Start the next interval only after the previous sweep completes.
func runRetention(ctx context.Context, prune func(context.Context)) {
	for ctx.Err() == nil {
		prune(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Hour):
		}
	}
}

// runLeaderOnly invokes `fn` (a blocking loop, e.g. metrics.Poller.Run) only
// while this replica is the leader. On lose-leadership the inner ctx is
// cancelled; on re-acquire fn is invoked again. Use for long-running
// goroutines, not per-tick callbacks (those go through runTicker).
func runLeaderOnly(parent context.Context, le *leader.Election, fn func(context.Context)) {
	for {
		select {
		case <-parent.Done():
			return
		default:
		}
		if !le.IsLeader() {
			time.Sleep(2 * time.Second)
			continue
		}
		runOneLeaderTerm(parent, le, fn)
	}
}

// runOneLeaderTerm starts `fn` and tears it down when either the parent ctx
// ends, fn returns on its own, or we lose leadership. cancel is always
// invoked exactly once via defer so no derived context leaks.
func runOneLeaderTerm(parent context.Context, le *leader.Election, fn func(context.Context)) {
	innerCtx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan struct{})
	go func() {
		fn(innerCtx)
		close(done)
	}()
	watch := time.NewTicker(2 * time.Second)
	defer watch.Stop()
	for {
		select {
		case <-parent.Done():
			cancel()
			<-done
			return
		case <-done:
			return
		case <-watch.C:
			if !le.IsLeader() {
				cancel()
				<-done
				return
			}
		}
	}
}

// pushDebounceMs reads HPG_PUSH_DEBOUNCE_MS; returns 500 when unset or invalid.
func pushDebounceMs() int {
	v := os.Getenv("HPG_PUSH_DEBOUNCE_MS")
	if v == "" {
		return 500
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 500
	}
	return n
}

func buildAskURL(cfg *config.Config, remote bool) string {
	const bundled = "http://app:8080"
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("APP_INTERNAL_URL")), "/")
	// The bundled Compose endpoint is local. A different endpoint on
	// "app" can be an explicit private DNS override on the mesh.
	if remote {
		u, err := url.Parse(base)
		if err != nil || strings.EqualFold(base, bundled) ||
			(u.Scheme != "http" && u.Scheme != "https") || !remoteAskHost(u.Hostname()) {
			base = strings.TrimSpace(cfg.App.URL)
		}
	} else if base == "" {
		base = bundled
	}
	return strings.TrimRight(base, "/") + "/internal/ask"
}

func remoteAskHost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if ip := net.ParseIP(host); ip != nil {
		return !ip.IsLoopback() && !ip.IsUnspecified()
	}
	return host != "" && host != "localhost" && !strings.HasSuffix(host, ".localhost")
}

// panelDomainFromURL extracts the bare hostname of the panel's own APP_URL so
// On-Demand TLS can issue the panel's cert before any route row exists. Returns
// "" for an IP-only or unparseable APP_URL (nothing to auto-allow).
func panelDomainFromURL(appURL string) string {
	u, err := url.Parse(strings.TrimSpace(appURL))
	if err != nil {
		return ""
	}
	host := u.Hostname() // strips port and brackets
	if host == "" || net.ParseIP(host) != nil || !strings.Contains(host, ".") {
		return ""
	}
	return strings.ToLower(host)
}

// panelPublicHost extracts the bare hostname from APP_URL ("https://proxy.example.com"
// → "proxy.example.com"). Returns "" if APP_URL is malformed or missing, in
// which case the self-bootstrap route is skipped and the operator must
// add the panel's host manually after install.
func panelPublicHost(appURL string) string {
	if appURL == "" {
		return ""
	}
	u, err := url.Parse(appURL)
	if err != nil || u.Host == "" {
		return ""
	}
	// Strip the optional :port suffix — Caddy matches on host only and the
	// public port is fixed at 80/443 by the listener config.
	if i := strings.IndexByte(u.Host, ':'); i >= 0 {
		return u.Host[:i]
	}
	return u.Host
}

func pingRedis(ctx context.Context, rdb *redis.Client, timeout time.Duration) error {
	pingCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		if err := rdb.Ping(pingCtx).Err(); err == nil {
			return nil
		}
		if pingCtx.Err() != nil {
			return errors.New("redis ping timeout")
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func newLogger(level string) *slog.Logger {
	var lvl slog.Level
	switch level {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
}

// mustSubFS returns a sub-FS rooted at dir, panicking on error.
// Used at startup only; a bad embedded FS is a programming error.
func mustSubFS(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic("mustSubFS: " + err.Error())
	}
	return sub
}
