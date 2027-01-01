package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"embed"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/deployment"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// Wizard owns the install flow. Single instance per app.
type Wizard struct {
	State      *installstate.Manager
	Templates  *view.InstallTemplates
	Logger     *slog.Logger
	Migrations embed.FS
	MigDir     string
	// DefaultTLS pre-ticks the DB form's TLS box (env DB_TLS). The saved
	// choice decides the connection; DB_REQUIRE_TLS=true refuses a
	// non-local host without TLS (ApplyDBTLSPolicy).
	DefaultTLS bool

	// ResyncNode (optional) is invoked after CaddySubmit successfully
	// inserts a node. The wizard itself does not own routing logic; this
	// hook lets the wired routes.Service push the panel's self-bootstrap
	// route to the brand-new node so the operator can reach the panel via
	// their public domain immediately, without manually adding a host.
	ResyncNode func(ctx context.Context, nodeID int64) error

	// OnDBReady fires the moment the pool is connected (boot or mid-wizard) so
	// services wired with a nil pool at startup get the live DB synchronously,
	// before the operator reaches later steps (e.g. the Caddy self-bootstrap push).
	OnDBReady func(*sql.DB)

	// Serialize pool replacement through OnDBReady and state persistence.
	// Keep this separate from mu so callbacks can still call DB().
	dbSetupMu sync.Mutex

	mu sync.Mutex
	db *sql.DB // opened after DB step
}

// DB returns the live pool once the wizard has connected. Nil before that.
func (w *Wizard) DB() *sql.DB {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.db
}

// Connect (re)opens the DB pool using saved credentials.
// Used at boot if state already has DB credentials.
func (w *Wizard) Connect(ctx context.Context) error {
	w.dbSetupMu.Lock()
	defer w.dbSetupMu.Unlock()
	s := w.State.Get()
	if s.DB == nil {
		return errors.New("no DB credentials saved")
	}
	driver := s.DBDriver
	if driver == "" {
		driver = "mysql"
	}
	var dsn string
	if driver == "sqlite3" {
		dsn = installstate.BuildSQLiteDSN(s.DB.SQLitePath)
	} else {
		st, err := installstate.ApplyDBTLSPolicy(*s.DB)
		if err != nil {
			return err
		}
		password, err := w.State.Decrypt(s.DB.PasswordCipher)
		if err != nil {
			return err
		}
		dsn = installstate.BuildDSN(st, password)
	}
	db, err := store.Open(ctx, driver, dsn, 15*time.Second)
	if err != nil {
		return err
	}
	w.mu.Lock()
	w.db = db
	w.mu.Unlock()
	if w.OnDBReady != nil {
		w.OnDBReady(db)
	}
	return nil
}

// --- View payloads --------------------------------------------------------

type wizardView struct {
	Steps     []string
	Completed map[string]bool
	Form      any
	Error     string
	CSPNonce  string
	Lang      string
}

func (v wizardView) IsDone(step string) bool { return v.Completed[step] }

// wizardCtxNonce extracts the CSP nonce; wizard's view() has no *http.Request
// so we stash it via a thread-local using request-scoped state. The Index
// handler passes it explicitly through r - see view(step, form, errMsg, r).
//
// view kept variadic to avoid touching every call site at once.
func (w *Wizard) view(step string, form any, errMsg string) wizardView {
	s := w.State.Get()
	done := map[string]bool{}
	for _, st := range installstate.StepOrder {
		if st == step {
			break
		}
		done[st] = true
	}
	if s.Installed {
		for _, st := range installstate.StepOrder {
			done[st] = true
		}
	}
	return wizardView{
		Steps:     installstate.StepOrder,
		Completed: done,
		Form:      form,
		Error:     errMsg,
	}
}

// renderR is like render but also injects the per-request CSP nonce into v.
func (w *Wizard) renderR(rw http.ResponseWriter, r *http.Request, step string, v wizardView) {
	v.CSPNonce = middleware.CSPNonce(r.Context())
	v.Lang = i18n.LangFromRequest(r)
	w.render(rw, step, v)
}

func (w *Wizard) render(rw http.ResponseWriter, step string, v wizardView) {
	var buf bytes.Buffer
	if err := w.Templates.Render(&buf, step, v); err != nil {
		w.Logger.Error("wizard render", "step", step, "err", err)
		http.Error(rw, "render failed", http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	rw.WriteHeader(http.StatusOK)
	_, _ = rw.Write(buf.Bytes())
}

func (w *Wizard) redirectTo(rw http.ResponseWriter, r *http.Request, step string) {
	http.Redirect(rw, r, "/install?step="+step, http.StatusSeeOther)
}

// --- GET /install ---------------------------------------------------------

func (w *Wizard) Index(rw http.ResponseWriter, r *http.Request) {
	s := w.State.Get()
	step := r.URL.Query().Get("step")
	if step == "" {
		step = s.CurrentStep
	}
	if step == "" {
		step = installstate.StepWelcome
	}
	// Wizard locks itself once installed. Done page stays reachable so the
	// "Install complete" screen renders right after the Caddy step.
	if w.State.IsInstalled() && step != installstate.StepDone {
		http.Redirect(rw, r, "/auth/login", http.StatusSeeOther)
		return
	}

	switch step {
	case installstate.StepWelcome:
		w.renderR(rw, r, step, w.view(step, struct{}{}, ""))
	case installstate.StepProfile:
		w.renderR(rw, r, step, w.view(step, profileViewData(s.Profile), ""))
	case installstate.StepDB:
		f := dbForm{Host: "mariadb", Port: 3306, Name: "hostyt_proxy", User: "hostyt", TLS: w.DefaultTLS, SQLitePath: "./data/hpg.db"}
		if s.DB != nil {
			f = dbForm{Host: s.DB.Host, Port: s.DB.Port, Name: s.DB.Name, User: s.DB.User, TLS: s.DB.TLS, SQLitePath: s.DB.SQLitePath}
			if f.SQLitePath == "" {
				f.SQLitePath = "./data/hpg.db"
			}
		}
		f = dbFormWithProfile(f, s.Profile)
		w.renderR(rw, r, step, w.view(step, f, ""))
	case installstate.StepAdmin:
		f := adminForm{}
		if s.Admin != nil {
			f.Email, f.FullName = s.Admin.Email, s.Admin.FullName
		}
		w.renderR(rw, r, step, w.view(step, f, ""))
	case installstate.StepApp:
		f := appForm{}
		if s.App != nil {
			f.URL = s.App.URL
		}
		w.renderR(rw, r, step, w.view(step, f, ""))
	case installstate.StepSMTP:
		f := smtpForm{Port: 587, Encryption: "tls"}
		if s.SMTP != nil {
			f = smtpForm{
				Host: s.SMTP.Host, Port: s.SMTP.Port, Encryption: s.SMTP.Encryption,
				Username: s.SMTP.Username, FromEmail: s.SMTP.FromEmail, FromName: s.SMTP.FromName,
			}
		}
		w.renderR(rw, r, step, w.view(step, f, ""))
	case installstate.StepCaddy:
		// Prefill from the panel's own configured admin URL: a stack deployed
		// with the socket form must not register its node on a TCP bind that
		// will not be there.
		adminURL := strings.TrimSpace(os.Getenv("CADDY_ADMIN_URL"))
		if adminURL == "" {
			adminURL = "http://caddy:2019"
		}
		f := caddyForm{Name: "node-1", APIURL: adminURL}
		if s.CaddyNode != nil {
			f = caddyForm{
				Name: s.CaddyNode.Name, APIURL: s.CaddyNode.APIURL,
				PublicHostname: s.CaddyNode.PublicHostname, PublicIP: s.CaddyNode.PublicIP,
			}
		}
		w.renderR(rw, r, step, w.view(step, f, ""))
	case installstate.StepDone:
		// Pass the configured public APP URL to the done view so the
		// operator can jump straight to the panel domain (which is
		// already wired into the new Caddy node via the self-bootstrap
		// route added by CaddySubmit).
		appURL := ""
		if s.App != nil {
			appURL = strings.TrimRight(s.App.URL, "/")
		}
		w.renderR(rw, r, step, w.view(step, struct{ AppURL string }{AppURL: appURL}, ""))
	default:
		http.NotFound(rw, r)
	}
}

// --- POST /install/start --------------------------------------------------

func (w *Wizard) Start(rw http.ResponseWriter, r *http.Request) {
	// If operator pasted the install token in the welcome form, persist it
	// as a cookie for the rest of the wizard so they don't need to re-paste
	// it on every step. The InstallGuard middleware reads X-Install-Token
	// / form / query / cookie in that order.
	_ = r.ParseForm()
	if tok := strings.TrimSpace(r.FormValue("install_token")); tok != "" {
		// Secure=true whenever we know the connection is TLS. Behind a
		// reverse proxy we look at X-Forwarded-Proto (matches the pattern
		// used by SecurityHeaders middleware). The cookie is HttpOnly +
		// SameSite=Strict so it cannot be read by JS and is not sent on
		// cross-site navigations - but missing Secure under plain HTTP
		// would still expose it to a MITM on a misconfigured deploy.
		secure := r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
		http.SetCookie(rw, &http.Cookie{
			Name:     "hpg_install_token",
			Value:    tok,
			Path:     "/install",
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
			MaxAge:   60 * 60, // 1h, plenty for one walkthrough
		})
	}
	s := w.State.Get()
	s.CurrentStep = installstate.StepProfile
	_ = w.State.Save(&s)
	w.redirectTo(rw, r, installstate.StepProfile)
}

// --- POST /install/profile ------------------------------------------------

// profileOption is the template-safe shape of a single deployment.Profile.
// Methods are not callable from templates, so we flatten here.
type profileOption struct {
	Value       string
	Label       string
	Description string
	RecommendDB string // "mysql" or "sqlite"
}

// profileForm carries the rendered options and the currently selected value.
type profileForm struct {
	Options  []profileOption
	Selected string
}

// dbFormWithProfile attaches profile-derived DB recommendation to a dbForm.
func dbFormWithProfile(f dbForm, profName string) dbForm {
	p := deployment.Parse(profName)
	db := p.DB()
	f.ProfileName = string(p)
	f.RecommendDB = db.Recommended
	f.RequireMySQL = db.RequireMySQL
	return f
}

// profileViewData builds the profile form from the current saved value.
func profileViewData(saved string) profileForm {
	profiles := deployment.All()
	opts := make([]profileOption, len(profiles))
	for i, p := range profiles {
		opts[i] = profileOption{
			Value:       string(p),
			Label:       p.Label(),
			Description: p.Description(),
			RecommendDB: p.DB().Recommended,
		}
	}
	sel := saved
	if sel == "" {
		// Preselect the simplest profile, not deployment.Default: that constant
		// is the fallback for EXISTING installs that predate profiles (provider,
		// the old implicit behaviour) and must stay put. A fresh wizard visitor
		// is better served starting minimal and opting up.
		sel = string(deployment.ProfileHomelab)
	}
	return profileForm{Options: opts, Selected: sel}
}

func (w *Wizard) ProfileSubmit(rw http.ResponseWriter, r *http.Request) {
	if w.State.IsInstalled() {
		http.NotFound(rw, r)
		return
	}
	_ = r.ParseForm()
	raw := strings.TrimSpace(r.FormValue("profile"))
	p := deployment.Profile(raw)
	if !p.Valid() {
		w.renderR(rw, r, installstate.StepProfile, w.view(installstate.StepProfile,
			profileViewData(raw), "Please select a valid deployment profile."))
		return
	}
	s := w.State.Get()
	s.Profile = string(p)
	s.CurrentStep = installstate.StepDB
	if err := w.State.Save(&s); err != nil {
		w.renderR(rw, r, installstate.StepProfile, w.view(installstate.StepProfile,
			profileViewData(raw), "Save failed."))
		return
	}
	w.redirectTo(rw, r, installstate.StepDB)
}

// --- POST /install/db -----------------------------------------------------

type dbForm struct {
	Host       string
	Port       int
	Name       string
	User       string
	Password   string
	TLS        bool
	SQLitePath string // used when db_driver=sqlite3
	// Profile context surfaced to the template for recommendation display.
	ProfileName  string
	RecommendDB  string // sqlite|either|mysql
	RequireMySQL bool
}

// installMigrateTimeout only guards against a hung database: a slow disk can
// take minutes over the whole migration set.
const installMigrateTimeout = 15 * time.Minute

// migrate runs detached from the request. MySQL commits DDL implicitly, so a
// deadline or a closed browser tab mid-migration would leave a half-applied
// file that no retry can get past.
func (w *Wizard) migrate(rw http.ResponseWriter, r *http.Request, pool *sql.DB) error {
	_ = http.NewResponseController(rw).SetWriteDeadline(time.Now().Add(installMigrateTimeout + time.Minute))
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), installMigrateTimeout)
	defer cancel()
	return store.RunMigrations(ctx, pool, w.Migrations, w.MigDir)
}

func (w *Wizard) DBSubmit(rw http.ResponseWriter, r *http.Request) {
	w.dbSetupMu.Lock()
	defer w.dbSetupMu.Unlock()
	if w.State.IsInstalled() { // wizard locked: never repoint the live DB
		http.NotFound(rw, r)
		return
	}
	_ = r.ParseForm()
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	st := w.State.Get()
	form := dbForm{
		Host:     strings.TrimSpace(r.FormValue("host")),
		Port:     port,
		Name:     strings.TrimSpace(r.FormValue("name")),
		User:     strings.TrimSpace(r.FormValue("user")),
		Password: r.FormValue("password"),
		TLS:      r.FormValue("tls") == "1",
	}
	form = dbFormWithProfile(form, st.Profile)

	driver := r.FormValue("db_driver")
	if driver == "" {
		driver = "mysql"
	}
	if driver != "mysql" && form.RequireMySQL {
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form,
			"Provider mode requires MySQL/MariaDB. SQLite is not available for this profile."))
		return
	}

	// Parse SQLite path from form.
	form.SQLitePath = strings.TrimSpace(r.FormValue("sqlite_path"))
	if form.SQLitePath == "" {
		form.SQLitePath = "./data/hpg.db"
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	if driver == "sqlite3" {
		// The DB path comes from an unauthenticated install form; confine it to
		// a relative path under the working dir so it cannot write to /etc,
		// escape via .. , or clobber an arbitrary absolute file.
		clean, perr := safeSQLitePath(form.SQLitePath)
		if perr != nil {
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Invalid SQLite path: must be a relative path under the app dir, no '..'"))
			return
		}
		form.SQLitePath = clean
		if err := installstate.CheckSQLitePath(form.SQLitePath); err != nil {
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Invalid SQLite path: must not contain %, ? or #"))
			return
		}
		sqliteDSN := installstate.BuildSQLiteDSN(form.SQLitePath)
		if err := store.Ping(ctx, "sqlite3", sqliteDSN); err != nil {
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "SQLite open failed: "+sanitizeErr(err)))
			return
		}
		pool, err := store.Open(ctx, "sqlite3", sqliteDSN, 10*time.Second)
		if err != nil {
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "SQLite pool open failed: "+sanitizeErr(err)))
			return
		}
		if err := w.migrate(rw, r, pool); err != nil {
			_ = pool.Close()
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Migrations failed: "+sanitizeErr(err)))
			return
		}
		w.mu.Lock()
		if w.db != nil {
			_ = w.db.Close()
		}
		w.db = pool
		w.mu.Unlock()
		if w.OnDBReady != nil {
			w.OnDBReady(pool)
		}
		s := w.State.Get()
		s.DB = &installstate.DBState{SQLitePath: form.SQLitePath}
		s.DBDriver = "sqlite3"
		s.CurrentStep = installstate.StepAdmin
		if err := w.State.Save(&s); err != nil {
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Save failed."))
			return
		}
		w.redirectTo(rw, r, installstate.StepAdmin)
		return
	}

	// MySQL path.
	if form.Host == "" || form.Port == 0 || form.Name == "" || form.User == "" || form.Password == "" {
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "All fields are required."))
		return
	}

	dbState := installstate.DBState{
		Host: form.Host, Port: form.Port, Name: form.Name,
		User: form.User, TLS: form.TLS,
	}
	dbState, err := installstate.ApplyDBTLSPolicy(dbState)
	if err != nil {
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form,
			"This database host is not local and DB_REQUIRE_TLS=true is set: tick TLS."))
		return
	}
	dsn := installstate.BuildDSN(dbState, form.Password)

	if err := store.Ping(ctx, "mysql", dsn); err != nil {
		w.Logger.Warn("install: db ping failed", "host", form.Host, "err", err)
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Connection failed: "+sanitizeErr(err)))
		return
	}

	pwCipher, err := w.State.Encrypt(form.Password)
	if err != nil {
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Internal error encrypting password."))
		return
	}
	dbState.PasswordCipher = pwCipher

	// Open pool + run migrations.
	pool, err := store.Open(ctx, "mysql", dsn, 10*time.Second)
	if err != nil {
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Pool open failed: "+sanitizeErr(err)))
		return
	}
	if err := w.migrate(rw, r, pool); err != nil {
		_ = pool.Close()
		w.Logger.Error("install: migrations failed", "err", err)
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Migrations failed: "+sanitizeErr(err)))
		return
	}

	w.mu.Lock()
	if w.db != nil {
		_ = w.db.Close()
	}
	w.db = pool
	w.mu.Unlock()
	// Push the live pool into services wired with nil at startup, now - before
	// the operator advances to the Caddy step that needs routesSvc.DB.
	if w.OnDBReady != nil {
		w.OnDBReady(pool)
	}

	s := w.State.Get()
	s.DB = &dbState
	s.DBDriver = driver
	// The migrations may have outlived the setup deadline above.
	ctx, cancel = context.WithTimeout(context.WithoutCancel(r.Context()), 10*time.Second)
	defer cancel()

	// DR/migration: if the target DB already holds a finished installation
	// (>=1 admin), hydrate state from it instead of forcing wizard re-entry.
	// Encrypted columns stay readable only when APP_SECRET matches the one
	// the prior install used; we don't decrypt here, just mirror plaintext.
	if hydrated, herr := w.hydrateFromExistingDB(ctx, pool, &s); herr != nil {
		w.Logger.Warn("install: existing-install detect failed", "err", herr)
	} else if hydrated {
		s.Installed = true
		s.CurrentStep = installstate.StepDone
		if err := w.State.Save(&s); err != nil {
			w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Save failed."))
			return
		}
		w.clearInstallTokenCookie(rw, r)
		w.Logger.Info("install: existing installation detected, wizard skipped",
			"admin_email", maskEmail(s.Admin.Email))
		http.Redirect(rw, r, "/auth/login?recovered=1", http.StatusSeeOther)
		return
	}

	s.CurrentStep = installstate.StepAdmin
	if err := w.State.Save(&s); err != nil {
		w.renderR(rw, r, installstate.StepDB, w.view(installstate.StepDB, form, "Save failed."))
		return
	}
	w.redirectTo(rw, r, installstate.StepAdmin)
}

// hydrateFromExistingDB checks if the connected DB already has at least one
// admin and, if so, mirrors enough of the persisted config back into the
// install state so the wizard can lock itself and the panel boots ready.
// Returns true when an existing install was detected and state was populated.
func (w *Wizard) hydrateFromExistingDB(ctx context.Context, db *sql.DB, s *installstate.State) (bool, error) {
	var admin installstate.AdminState
	err := db.QueryRowContext(ctx,
		"SELECT id, email, COALESCE(full_name,'') FROM users "+
			"WHERE role IN ('admin','super_admin') AND is_active = 1 "+
			"ORDER BY id LIMIT 1",
	).Scan(&admin.UserID, &admin.Email, &admin.FullName)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	s.Admin = &admin

	// Pull plaintext settings (app URL, SMTP host/port/from). Encrypted
	// values (passwords) stay in DB; runtime decrypts via APP_SECRET on demand.
	rows, err := db.QueryContext(ctx,
		"SELECT `key`, value FROM settings WHERE `key` IN ("+
			"'app.url','smtp.host','smtp.port','smtp.encryption',"+
			"'smtp.username','smtp.from_email','smtp.from_name')")
	if err == nil {
		defer rows.Close()
		smtp := installstate.SMTPState{}
		var haveSMTP bool
		for rows.Next() {
			var k, v string
			if rows.Scan(&k, &v) != nil {
				continue
			}
			switch k {
			case "app.url":
				if v != "" {
					s.App = &installstate.AppState{URL: v}
				}
			case "smtp.host":
				smtp.Host = v
				haveSMTP = true
			case "smtp.port":
				p, _ := strconv.Atoi(v)
				smtp.Port = p
			case "smtp.encryption":
				smtp.Encryption = v
			case "smtp.username":
				smtp.Username = v
			case "smtp.from_email":
				smtp.FromEmail = v
			case "smtp.from_name":
				smtp.FromName = v
			}
		}
		if haveSMTP {
			s.SMTP = &smtp
		}
	}

	// First caddy node, if any, fills the install state's node slot so the
	// "done" screen + later resync logic have something to reference.
	var node installstate.NodeState
	nerr := db.QueryRowContext(ctx,
		"SELECT name, api_url, COALESCE(public_hostname,''), COALESCE(public_ip,'') "+
			"FROM caddy_nodes ORDER BY id LIMIT 1",
	).Scan(&node.Name, &node.APIURL, &node.PublicHostname, &node.PublicIP)
	if nerr == nil {
		s.CaddyNode = &node
	}
	return true, nil
}

// --- POST /install/admin --------------------------------------------------

type adminForm struct {
	FullName string
	Email    string
}

func (w *Wizard) AdminSubmit(rw http.ResponseWriter, r *http.Request) {
	if w.State.IsInstalled() { // wizard locked: never mint a second super_admin
		http.NotFound(rw, r)
		return
	}
	db := w.DB()
	if db == nil {
		w.redirectTo(rw, r, installstate.StepDB)
		return
	}
	_ = r.ParseForm()
	form := adminForm{
		FullName: strings.TrimSpace(r.FormValue("full_name")),
		Email:    strings.ToLower(strings.TrimSpace(r.FormValue("email"))),
	}
	password := r.FormValue("password")
	confirm := r.FormValue("password_confirm")
	if form.FullName == "" || form.Email == "" || password == "" {
		w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "All fields are required."))
		return
	}
	lang := i18n.LangFromRequest(r)
	if len(password) < auth.MinPasswordLength {
		w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, i18n.T(lang, "password.short")))
		return
	}
	if password != confirm {
		w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "Passwords don't match."))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	admin, err := installAdmin(ctx, db, form, password)
	if err != nil {
		if errors.Is(err, auth.ErrPasswordCommon) {
			w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, i18n.T(lang, "password.common")))
			return
		}
		if errors.Is(err, errAdminInactive) {
			w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "The existing super admin account is inactive. Reactivate that account before continuing installation."))
			return
		}
		if errors.Is(err, errAdminExists) {
			w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "A super admin already exists. Retry with the original email and password."))
			return
		}
		if strings.Contains(err.Error(), "Duplicate entry") || strings.Contains(err.Error(), "UNIQUE constraint failed: users.email") {
			w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "Email already exists."))
			return
		}
		w.Logger.Error("install: insert admin", "err", err)
		w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "DB insert failed: "+sanitizeErr(err)))
		return
	}
	if err := w.State.Update(func(s *installstate.State) error {
		if !s.Installed {
			s.Admin = admin
			s.CurrentStep = installstate.StepApp
		}
		return nil
	}); err != nil {
		w.renderR(rw, r, installstate.StepAdmin, w.view(installstate.StepAdmin, form, "Save failed. Retry with the same email and password."))
		return
	}
	w.redirectTo(rw, r, installstate.StepApp)
}

var (
	errAdminExists   = errors.New("super admin already exists")
	errAdminInactive = errors.New("super admin is inactive")
)

func installAdmin(ctx context.Context, db *sql.DB, form adminForm, password string) (*installstate.AdminState, error) {
	// Serialize the empty-role check with the first insert, even across panels.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelSerializable})
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	var admin installstate.AdminState
	var hash string
	var active bool
	err = tx.QueryRowContext(ctx,
		"SELECT id, email, COALESCE(full_name,''), password_hash, is_active FROM users WHERE role = 'super_admin' ORDER BY is_active DESC, id LIMIT 1",
	).Scan(&admin.UserID, &admin.Email, &admin.FullName, &hash, &active)
	if err == nil {
		if !active {
			return nil, errAdminInactive
		}
		// The insert may have committed before the state file could be saved.
		if admin.Email != form.Email || auth.VerifyPassword(hash, password) != nil {
			return nil, errAdminExists
		}
		return &admin, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	// Only for a new admin: resuming must accept the password already stored.
	if err := auth.CheckNewPassword(password); err != nil {
		return nil, err
	}
	hash, err = auth.HashPassword(password)
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx,
		"INSERT INTO users (email, password_hash, password_set, role, full_name, is_active) VALUES (?, ?, 1, 'super_admin', ?, 1)",
		form.Email, hash, form.FullName,
	)
	if err != nil {
		return nil, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return nil, err
	}
	return &installstate.AdminState{UserID: id, Email: form.Email, FullName: form.FullName}, tx.Commit()
}

// --- POST /install/app ----------------------------------------------------

type appForm struct {
	URL string
}

func (w *Wizard) AppSubmit(rw http.ResponseWriter, r *http.Request) {
	if w.State.IsInstalled() { // wizard locked: defense-in-depth with install_guard
		http.NotFound(rw, r)
		return
	}
	_ = r.ParseForm()
	form := appForm{URL: strings.TrimSpace(r.FormValue("url"))}
	if form.URL == "" {
		w.renderR(rw, r, installstate.StepApp, w.view(installstate.StepApp, form, "URL required."))
		return
	}
	u, err := url.Parse(form.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		w.renderR(rw, r, installstate.StepApp, w.view(installstate.StepApp, form, "Invalid URL - must include http:// or https:// and a host."))
		return
	}
	s := w.State.Get()
	s.App = &installstate.AppState{URL: form.URL}
	s.CurrentStep = installstate.StepSMTP
	_ = w.State.Save(&s)
	w.redirectTo(rw, r, installstate.StepSMTP)
}

// --- POST /install/smtp ---------------------------------------------------

type smtpForm struct {
	Host       string
	Port       int
	Encryption string
	Username   string
	FromEmail  string
	FromName   string
}

func (w *Wizard) SMTPSubmit(rw http.ResponseWriter, r *http.Request) {
	if w.State.IsInstalled() { // wizard locked: defense-in-depth with install_guard
		http.NotFound(rw, r)
		return
	}
	_ = r.ParseForm()
	if r.FormValue("skip") == "1" {
		s := w.State.Get()
		s.CurrentStep = installstate.StepCaddy
		_ = w.State.Save(&s)
		w.redirectTo(rw, r, installstate.StepCaddy)
		return
	}
	port, _ := strconv.Atoi(strings.TrimSpace(r.FormValue("port")))
	form := smtpForm{
		Host:       strings.TrimSpace(r.FormValue("host")),
		Port:       port,
		Encryption: r.FormValue("encryption"),
		Username:   strings.TrimSpace(r.FormValue("username")),
		FromEmail:  strings.TrimSpace(r.FormValue("from_email")),
		FromName:   strings.TrimSpace(r.FormValue("from_name")),
	}
	password := r.FormValue("password")

	if form.Host == "" || form.Port == 0 || form.FromEmail == "" {
		w.renderR(rw, r, installstate.StepSMTP, w.view(installstate.StepSMTP, form, "Host, port, and from email are required (or click Skip)."))
		return
	}

	smtp := installstate.SMTPState{
		Host: form.Host, Port: form.Port, Encryption: form.Encryption,
		Username: form.Username, FromEmail: form.FromEmail, FromName: form.FromName,
	}
	if password != "" {
		c, err := w.State.Encrypt(password)
		if err != nil {
			w.renderR(rw, r, installstate.StepSMTP, w.view(installstate.StepSMTP, form, "Internal error."))
			return
		}
		smtp.PasswordCipher = c
	}

	s := w.State.Get()
	s.SMTP = &smtp
	s.CurrentStep = installstate.StepCaddy
	_ = w.State.Save(&s)
	w.redirectTo(rw, r, installstate.StepCaddy)
}

// clearInstallTokenCookie expires the wizard's install-token cookie once
// the wizard locks itself. Without this, a stolen cookie value remains
// valid for state-changing posts to /install/* should the operator ever
// re-open the wizard before the cookie's 1-hour TTL.
func (w *Wizard) clearInstallTokenCookie(rw http.ResponseWriter, r *http.Request) {
	http.SetCookie(rw, &http.Cookie{
		Name:     "hpg_install_token",
		Value:    "",
		Path:     "/install",
		HttpOnly: true,
		Secure:   r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https"),
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

// --- POST /install/caddy --------------------------------------------------

type caddyForm struct {
	Name           string
	APIURL         string
	PublicHostname string
	PublicIP       string
}

func (w *Wizard) CaddySubmit(rw http.ResponseWriter, r *http.Request) {
	if w.State.IsInstalled() { // wizard locked: never register a rogue node
		http.NotFound(rw, r)
		return
	}
	if w.DB() == nil {
		w.redirectTo(rw, r, installstate.StepDB)
		return
	}
	_ = r.ParseForm()
	form := caddyForm{
		Name:           strings.TrimSpace(r.FormValue("name")),
		APIURL:         strings.TrimSpace(r.FormValue("api_url")),
		PublicHostname: strings.TrimSpace(r.FormValue("public_hostname")),
		PublicIP:       strings.TrimSpace(r.FormValue("public_ip")),
	}
	if form.Name == "" || form.APIURL == "" || form.PublicHostname == "" {
		w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "Name, API URL, and public hostname are required."))
		return
	}
	// The name is rendered into wg0.conf comments; keep it a plain token.
	if !security.ValidNodeName(form.Name) {
		w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "Name must be 1-63 chars of letters, digits, dot, dash or underscore and start alphanumeric."))
		return
	}
	if err := security.RejectSingleLabelNodeAdminURL(form.APIURL); err != nil {
		w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, err.Error()))
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	// Ensure a default node_group exists, then insert the node.
	var groupID int64
	err := w.DB().QueryRowContext(ctx, "SELECT id FROM node_groups WHERE name = 'default' LIMIT 1").Scan(&groupID)
	if errors.Is(err, sql.ErrNoRows) {
		res, ierr := w.DB().ExecContext(ctx, "INSERT INTO node_groups (name, mode) VALUES ('default', 'single')")
		if ierr != nil {
			w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "Insert group failed: "+sanitizeErr(ierr)))
			return
		}
		groupID, _ = res.LastInsertId()
	} else if err != nil {
		w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "DB query failed: "+sanitizeErr(err)))
		return
	}

	// A retry after a failed final state save finds its own node already
	// inserted; reuse it so the step stays recoverable instead of "name exists".
	var newNodeID int64
	err = w.DB().QueryRowContext(ctx,
		"SELECT id FROM caddy_nodes WHERE name = ? AND api_url = ?", form.Name, form.APIURL).Scan(&newNodeID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "DB query failed: "+sanitizeErr(err)))
		return
	}
	if newNodeID == 0 {
		// approved_at bound as param: operator entered node manually in wizard, so trust it
		// (vs auto-join flow which leaves approved_at NULL until explicit Approve).
		res, err := w.DB().ExecContext(ctx,
			`INSERT INTO caddy_nodes (name, api_url, public_hostname, public_ip, node_group_id, max_routes, is_enabled, health_status, approved_at)
			 VALUES (?, ?, ?, ?, ?, 1000, 1, 'unknown', ?)`,
			form.Name, form.APIURL, form.PublicHostname, form.PublicIP, groupID, time.Now().UTC(),
		)
		if err != nil {
			if strings.Contains(err.Error(), "Duplicate entry") {
				w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "Node name already exists."))
				return
			}
			w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "Insert node failed: "+sanitizeErr(err))) // nosemgrep: go.lang.security.injection.tainted-sql-string.tainted-sql-string -- flash text, not SQL
			return
		}
		newNodeID, _ = res.LastInsertId()
	}

	// Self-bootstrap: push the panel route to the brand-new node so the
	// operator can hit https://<panel-domain> immediately. Best-effort -
	// a transient Caddy issue here must not block wizard completion; the
	// drift reconciler will catch up within a few minutes.
	if w.ResyncNode != nil && newNodeID > 0 {
		pushCtx, pushCancel := context.WithTimeout(r.Context(), 10*time.Second)
		// Recover too: a panic in the push (e.g. routes.Service not fully wired
		// mid-install) must not abort install completion - the drift reconciler
		// retries once the app is fully up.
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					w.Logger.Warn("wizard: initial caddy push panicked (will retry via drift reconciler)",
						"node_id", newNodeID, "panic", rec)
				}
			}()
			if perr := w.ResyncNode(pushCtx, newNodeID); perr != nil {
				w.Logger.Warn("wizard: initial caddy push failed (will retry via drift reconciler)",
					"node_id", newNodeID, "err", perr)
			}
		}()
		pushCancel()
	}

	s := w.State.Get()
	s.CaddyNode = &installstate.NodeState{
		Name: form.Name, APIURL: form.APIURL,
		PublicHostname: form.PublicHostname, PublicIP: form.PublicIP,
	}
	// Stamp completion metadata so later migrations can detect upgrade paths.
	if s.DBDriver == "" {
		s.DBDriver = "mysql"
	}
	s.SetupVersion = deployment.SetupVersion
	s.SetupCompletedAt = time.Now().UTC().Format(time.RFC3339)
	s.Installed = true
	s.CurrentStep = installstate.StepDone
	// Unpersisted, the wizard stays unlocked: never report completion then.
	if err := w.State.Save(&s); err != nil {
		w.Logger.Error("install: final state save failed", "err", err)
		w.renderR(rw, r, installstate.StepCaddy, w.view(installstate.StepCaddy, form, "Save failed; fix the state file location and submit again."))
		return
	}

	w.clearInstallTokenCookie(rw, r)
	w.Logger.Info("install: complete", "admin_email", maskEmail(s.Admin.Email))
	w.redirectTo(rw, r, installstate.StepDone)
}

// --- helpers --------------------------------------------------------------

// sanitizeErr strips potentially sensitive bits before showing to user.
// safeSQLitePath confines an operator-supplied SQLite path to a relative
// location under the working dir. Rejects absolute paths and any .. traversal
// so the unauthenticated install form cannot target /etc, an arbitrary file,
// or escape the app dir.
func safeSQLitePath(input string) (string, error) {
	input = strings.TrimSpace(input)
	if input == "" {
		input = "./data/hpg.db"
	}
	clean := filepath.Clean(input)
	if filepath.IsAbs(clean) || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", errors.New("sqlite path must be relative and within the app dir")
	}
	return clean, nil
}

func sanitizeErr(err error) string {
	msg := err.Error()
	// Strip password from any DSN-style strings.
	if i := strings.Index(msg, "@tcp"); i > 0 {
		// keep only "@tcp(...)..." part
		if j := strings.LastIndex(msg[:i], ":"); j > 0 {
			msg = "<user>:<redacted>" + msg[i:]
		}
	}
	if len(msg) > 240 {
		msg = msg[:240] + "..."
	}
	return msg
}

func maskEmail(email string) string {
	at := strings.IndexByte(email, '@')
	if at <= 1 {
		return "***"
	}
	return string(email[0]) + "***" + email[at:]
}
