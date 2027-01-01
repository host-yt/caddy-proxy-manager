package handlers

import (
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

// Files whose every message a client or reseller can see.
var translatedFiles = []string{
	"client*.go", "auth*.go", "login_methods.go", "oauth_providers.go", "oauth_identity.go",
	"passkey.go", "portal*.go", "email_otp.go",
	"../../domain/routes/health.go", "../../jobs/wg_key_rotation.go", "admin_hosts*.go", "admin_streams.go", "admin_tunnels.go",
	"admin_account.go", "admin_2fa.go", "admin_clients.go", "admin_backend_servers.go",
	"admin_saved_filters.go", "admin.go",
}

// A reworded message would silently fall back to English, so every literal
// shown to clients and resellers must keep a Polish entry.
func TestPanelMessagesHavePolish(t *testing.T) {
	seen := map[string]bool{}
	for _, pattern := range translatedFiles {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range files {
			if strings.HasSuffix(name, "_test.go") {
				continue
			}
			for _, m := range panelMessages(t, name) {
				if !seen[m] && i18n.Message(i18n.LangPL, m) == m {
					t.Errorf("%s: no Polish text for %q", name, m)
				}
				seen[m] = true
			}
		}
	}
}

// Too generic to match by pattern: the catalog lists their concrete values.
var composed = []string{"Host %s", "WAF: %s", "Maintenance mode %s", "backend %s", "%s: %s", "%s host(s) %sd", "%s is unavailable.", "%s: %s done, %s failed",
	// Built from parts at run time; the catalog holds the whole sentence.
	"%s%s\n\nThis link expires in 30 minutes.", "To %s, enter this code within five minutes. %s", "email=%s&exp=%s"}

// admin.go is mostly platform-admin surface; these prefixes are the functions a
// reseller can reach.
var resellerFuncs = []string{"Clients", "Services", "Plans", "serviceLifecycle", "redirectStaffClient", "checkResellerPlan", "TwoFA"}

// Platform settings pages inside otherwise covered files.
var platformFuncs = []string{"SettingsOAuthProvider"}

func panelMessages(t *testing.T, name string) []string {
	f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	add := func(e ast.Expr) {
		s := sampleText(e)
		// Messages built for a redirect URL are already query-encoded.
		if !strings.Contains(s, " ") {
			if plain, err := url.QueryUnescape(strings.ReplaceAll(s, "%s", "")); err == nil && strings.Contains(plain, " ") {
				s = plain
			}
		}
		if strings.TrimSpace(strings.ReplaceAll(s, "%s", "")) != "" && !slices.Contains(composed, s) {
			out = append(out, s)
		}
	}
	for _, decl := range f.Decls {
		fd, ok := decl.(*ast.FuncDecl)
		if !ok || skipFunc(name, fd.Name.Name) {
			continue
		}
		ast.Inspect(fd, func(n ast.Node) bool {
			switch v := n.(type) {
			case *ast.CallExpr:
				switch callName(v) {
				case "redirectWithFlash", "clientRedirectFlash":
					add(v.Args[3])
					add(v.Args[4])
				case "renderHostsNewErr", "renderHostEditValidationError", "renderTOTPRetry":
					add(v.Args[len(v.Args)-1])
				case "Message":
					add(v.Args[1])
				case "loginMethodNotice":
					for _, a := range v.Args[6:] {
						add(a)
					}
				case "Notify":
					if len(v.Args) == 4 {
						add(v.Args[2])
						add(v.Args[3])
					}
				}
			case *ast.AssignStmt:
				for i, l := range v.Lhs {
					if i < len(v.Rhs) && isMessageName(l) {
						add(v.Rhs[i])
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := v.Key.(*ast.Ident); ok && (k.Name == "Error" || k.Name == "Flash") {
					add(v.Value)
				}
			case *ast.ReturnStmt:
				if slices.Contains([]string{"mapRouteErr", "reservedListenPortMsg", "streamPortClash"}, fd.Name.Name) && len(v.Results) == 1 {
					add(v.Results[0])
				}
			case *ast.BasicLit:
				s, _ := strconv.Unquote(v.Value)
				for _, marker := range []string{"?flash=", "?err="} {
					if _, q, ok := strings.Cut(s, marker); ok && q != "" && !strings.HasSuffix(q, "3A+") {
						if msg, err := url.QueryUnescape(q); err == nil {
							out = append(out, msg)
						}
					}
				}
			}
			return true
		})
	}
	return out
}

func skipFunc(file, fn string) bool {
	if slices.Contains(platformFuncs, fn) {
		return true
	}
	return file == "admin.go" && !slices.ContainsFunc(resellerFuncs, func(p string) bool { return strings.HasPrefix(fn, p) })
}

func callName(c *ast.CallExpr) string {
	switch f := c.Fun.(type) {
	case *ast.Ident:
		return f.Name
	case *ast.SelectorExpr:
		return f.Sel.Name
	}
	return ""
}

func isMessageName(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name == "msg" || v.Name == "flash" || v.Name == "errMsg" || v.Name == "message"
	case *ast.SelectorExpr:
		return v.Sel.Name == "Error" || v.Sel.Name == "Flash"
	}
	return false
}

// sampleText renders a message expression with "%s" for its dynamic parts.
func sampleText(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		if v.Kind != token.STRING {
			return "%s"
		}
		s, _ := strconv.Unquote(v.Value)
		return strings.ReplaceAll(s, "%d", "%s")
	case *ast.BinaryExpr:
		return sampleText(v.X) + sampleText(v.Y)
	case *ast.CallExpr:
		if callName(v) == "Sprintf" {
			return sampleText(v.Args[0])
		}
	}
	return "%s"
}
