package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/config"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/handlers"
	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
)

const (
	exitFailed = 1
	exitUsage  = 2

	maxStdinPassword = 1024
)

// recoverCLI prints messages to stderr: stdout carries only the generated
// password or the account list.
type recoverCLI struct {
	lang   string
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
}

func (c *recoverCLI) text(key string, args ...any) string {
	s := i18n.T(c.lang, "recover."+key)
	if len(args) > 0 {
		s = fmt.Sprintf(s, args...)
	}
	return s
}

func (c *recoverCLI) say(key string, args ...any) { fmt.Fprintln(c.stderr, c.text(key, args...)) }

func (c *recoverCLI) fail(code int, key string, args ...any) int {
	c.say(key, args...)
	return code
}

// runRecoverAdmin gives a locked-out administrator access again. It needs only
// the saved installation state and the database, not Redis or a valid APP_URL.
func runRecoverAdmin(args []string, stdin io.Reader, stdout, stderr io.Writer, dir string) int {
	c := &recoverCLI{lang: i18n.LangEN, stdin: stdin, stdout: stdout, stderr: stderr}
	flags := flag.NewFlagSet("recover-admin", flag.ContinueOnError)
	// The package's own errors quote the bad value, which could be a password.
	flags.SetOutput(io.Discard)
	flags.Usage = func() { c.say("usage") }
	flags.StringVar(&c.lang, "lang", c.lang, "")
	list := flags.Bool("list", false, "")
	email := flags.String("email", "", "")
	fromStdin := flags.Bool("password-stdin", false, "")
	activate := flags.Bool("activate", false, "")
	yes := flags.Bool("yes", false, "")
	if err := flags.Parse(args); errors.Is(err, flag.ErrHelp) {
		return 0
	} else if err != nil {
		if c.lang != i18n.LangPL {
			c.lang = i18n.LangEN
		}
		return c.fail(exitUsage, "flags")
	}
	if c.lang != i18n.LangEN && c.lang != i18n.LangPL {
		return c.fail(exitUsage, "lang")
	}
	if flags.NArg() > 0 {
		// Not echoed: it could be a password.
		return c.fail(exitUsage, "args")
	}
	addr := strings.ToLower(strings.TrimSpace(*email))
	if *list == (addr != "") {
		return c.fail(exitUsage, "mode")
	}
	if *fromStdin && !*yes {
		return c.fail(exitUsage, "stdin_yes")
	}

	cfg := config.LoadUnvalidated()
	db, code := c.open(cfg, dir)
	if code != 0 {
		return code
	}
	defer db.Close()
	if os.Getenv("HPG_SLAVE") == "1" {
		c.say("slave")
	}
	if *list {
		return c.list(db)
	}

	password := rand.Text() // 130 bits
	if *fromStdin {
		if password, code = c.readPassword(); code != 0 {
			return code
		}
	} else if !*yes && !c.confirm(addr) {
		return c.fail(exitFailed, "cancelled")
	}

	// Registered only now: at the prompt Ctrl-C must still end the process.
	// From here a signal rolls back, or lets a committed password be printed.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res, err := handlers.RecoverAdmin(ctx, db, handlers.AdminRecovery{Email: addr, Password: password, Activate: *activate})
	switch {
	case errors.Is(err, handlers.ErrRecoveryAccount):
		return c.fail(exitFailed, "unknown")
	case errors.Is(err, handlers.ErrRecoveryInactive):
		return c.fail(exitFailed, "inactive")
	case err != nil:
		return c.fail(exitFailed, "failed", err)
	}

	// Print before anything slow: the password exists nowhere else.
	if !*fromStdin {
		if _, err := fmt.Fprintln(stdout, password); err != nil {
			return c.fail(exitFailed, "print_failed")
		}
	}
	c.say("done", res.Account.Email, res.RevokedKeys)
	if res.Activated {
		c.say("activated")
	}
	if !*fromStdin {
		c.say("password")
		c.say("exec")
	}
	c.say("change")
	c.say("wait")
	c.forward(cfg, res.Audit)
	return 0
}

// open connects to the database saved by the setup wizard. It never migrates.
func (c *recoverCLI) open(cfg *config.Config, dir string) (*sql.DB, int) {
	if cfg.App.Secret == "" {
		return nil, c.fail(exitFailed, "secret")
	}
	// installstate.New would create the directory and report a fresh install.
	if _, err := os.Stat(filepath.Join(dir, "install_state.json")); errors.Is(err, fs.ErrNotExist) {
		return nil, c.fail(exitFailed, "not_installed", dir)
	}
	state, err := installstate.New(dir, cfg.App.Secret)
	if err != nil {
		return nil, c.fail(exitFailed, "state", dir)
	}
	s := state.Get()
	if !s.Installed || s.DB == nil {
		return nil, c.fail(exitFailed, "not_installed", dir)
	}
	if s.DBDriver == "sqlite3" {
		path := s.DB.SQLitePath
		if path == "" {
			path = "./data/hpg.db"
		}
		// The driver would create a missing file. Older installs can have a
		// path the driver decodes first, so those cannot be checked by name.
		if installstate.CheckSQLitePath(path) == nil {
			if _, err := os.Stat(path); err != nil {
				return nil, c.fail(exitFailed, "sqlite_missing", path)
			}
		}
	}
	wizard := &handlers.Wizard{State: state, Logger: slog.New(slog.DiscardHandler)}
	if err := wizard.Connect(context.Background()); err != nil {
		if errors.Is(err, installstate.ErrPlaintextRemoteDB) {
			return nil, c.fail(exitFailed, "plaintext")
		}
		// Driver errors can contain connection settings.
		return nil, c.fail(exitFailed, "connect")
	}
	return wizard.DB(), 0
}

func (c *recoverCLI) list(db *sql.DB) int {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	accounts, err := handlers.ListAdminAccounts(ctx, db)
	if err != nil {
		return c.fail(exitFailed, "list_failed", err)
	}
	w := tabwriter.NewWriter(c.stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tEMAIL\tROLE\tACTIVE")
	for _, a := range accounts {
		fmt.Fprintf(w, "%d\t%s\t%s\t%t\n", a.ID, a.Email, a.Role, a.Active)
	}
	if err := w.Flush(); err != nil {
		return c.fail(exitFailed, "list_failed", err)
	}
	return 0
}

func (c *recoverCLI) readPassword() (string, int) {
	b, err := io.ReadAll(io.LimitReader(c.stdin, maxStdinPassword+3))
	if err != nil {
		return "", c.fail(exitFailed, "stdin_read")
	}
	p, found := strings.CutSuffix(string(b), "\n")
	if found {
		p = strings.TrimSuffix(p, "\r")
	}
	// A login form cannot submit a line break.
	if len(p) > maxStdinPassword || strings.ContainsAny(p, "\r\n") {
		return "", c.fail(exitFailed, "stdin_line")
	}
	switch err := auth.CheckNewPassword(p); {
	case errors.Is(err, auth.ErrPasswordCommon):
		fmt.Fprintln(c.stderr, i18n.T(c.lang, "password.common"))
		return "", exitFailed
	case err != nil:
		return "", c.fail(exitFailed, "short", auth.MinPasswordLength)
	}
	return p, 0
}

func (c *recoverCLI) confirm(addr string) bool {
	fmt.Fprint(c.stderr, c.text("confirm", addr))
	line, err := bufio.NewReader(io.LimitReader(c.stdin, 1024)).ReadString('\n')
	if err != nil {
		fmt.Fprintln(c.stderr)
	}
	return strings.ToLower(strings.TrimSpace(line)) == addr
}

// forward is best effort: the audit row is already committed.
func (c *recoverCLI) forward(cfg *config.Config, e audit.Entry) {
	fwd, err := audit.NewForwarder(cfg.Security.SIEMWebhook, nil)
	if err == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = fwd.Deliver(ctx, e)
	}
	if err != nil {
		c.say("siem")
	}
}
