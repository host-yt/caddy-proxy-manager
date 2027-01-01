package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// Key 7 is the id visibilityRequest puts in the URL.
func allowlistHandlers(t *testing.T, seed ...string) (*AdminHandlers, *ClientHandlers) {
	t.Helper()
	h := visibilityHandlers(t, append([]string{
		`INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, allowed_cidrs) VALUES
			(7, 3, 'mine', 'abcdefgh', 'x', '192.0.2.1/32')`,
	}, seed...)...)
	tpls, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	return h, &ClientHandlers{DB: h.DB, Templates: tpls, Logger: h.Logger}
}

func storedAllowlist(t *testing.T, h *AdminHandlers) (s string) {
	t.Helper()
	if err := h.DB().QueryRow("SELECT allowed_cidrs FROM api_keys WHERE id = 7").Scan(&s); err != nil {
		t.Fatal(err)
	}
	return s
}

func flashOfLocation(t *testing.T, loc string) (flash, errMsg string) {
	t.Helper()
	u, err := url.Parse(loc)
	if err != nil {
		t.Fatal(err)
	}
	return u.Query().Get("flash"), u.Query().Get("err")
}

func TestAPIKeyAllowlistOwnerOnly(t *testing.T) {
	h, client := allowlistHandlers(t)
	for path, handler := range map[string]http.HandlerFunc{"/admin/api-keys": h.APIKeysAllowlist, "/app/api-keys": client.APIKeysAllowlist} {
		// Not even a super admin (2) edits another user's key.
		for _, uid := range []int64{2, 4, 5} {
			rec := visibilityRequest(handler, uid, "POST", path+"/7/allowlist", "allowed_cidrs=198.51.100.0/24")
			if _, msg := flashOfLocation(t, rec.Header().Get("Location")); msg != "API key not found." {
				t.Errorf("%s user %d: err %q", path, uid, msg)
			}
			if got := storedAllowlist(t, h); got != "192.0.2.1/32" {
				t.Fatalf("%s user %d changed a foreign key to %q", path, uid, got)
			}
		}
	}
	if n := countRows(t, h.DB(), "SELECT COUNT(*) FROM audit_log"); n != 0 {
		t.Fatalf("%d audit rows for refused updates", n)
	}
}

func TestAPIKeyAllowlistUpdate(t *testing.T) {
	h, client := allowlistHandlers(t)
	post := func(handler http.HandlerFunc, path, body string) (string, string) {
		rec := visibilityRequest(handler, 3, "POST", path, body)
		if !strings.HasPrefix(rec.Header().Get("Location"), path) {
			t.Fatalf("%q: status %d, location %q", body, rec.Code, rec.Header().Get("Location"))
		}
		return flashOfLocation(t, rec.Header().Get("Location"))
	}
	for _, tc := range []struct{ body, stored, err string }{
		{"allowed_cidrs=203.0.113.9/24%0D%0A2001:db8::1", "203.0.113.0/24,2001:db8::1/128", ""},
		{"allowed_cidrs=203.0.113.0/24,2001:db8::1", "203.0.113.0/24,2001:db8::1/128", ""}, // unchanged is not "not found"
		{"allowed_cidrs=198.51.100.1%0Aevil.example", "203.0.113.0/24,2001:db8::1/128", "evil.example"},
		{"other=1", "203.0.113.0/24,2001:db8::1/128", "was not sent"},
		{"allowed_cidrs=", "", ""},
	} {
		_, msg := post(h.APIKeysAllowlist, "/admin/api-keys", tc.body)
		if (tc.err == "") != (msg == "") || !strings.Contains(msg, tc.err) {
			t.Errorf("%q: err %q, want %q", tc.body, msg, tc.err)
		}
		if got := storedAllowlist(t, h); got != tc.stored {
			t.Fatalf("%q: stored %q, want %q", tc.body, got, tc.stored)
		}
	}
	var meta string
	if err := h.DB().QueryRow("SELECT meta FROM audit_log WHERE action='api_key.allowlist.update' ORDER BY id LIMIT 1").Scan(&meta); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(meta, `"old":["`) || !strings.Contains(meta, `"new":["`) {
		t.Fatalf("audit meta %s", meta)
	}

	const page = "/app/api-keys"
	// The owner can repair a corrupt list.
	packageExec(t, h.DB(), "UPDATE api_keys SET allowed_cidrs = 'broken' WHERE id = 7")
	if _, msg := post(client.APIKeysAllowlist, page, "allowed_cidrs=192.0.2.1"); msg != "" || storedAllowlist(t, h) != "192.0.2.1/32" {
		t.Fatalf("repair failed: %q", msg)
	}
	packageExec(t, h.DB(), "UPDATE api_keys SET revoked_at = CURRENT_TIMESTAMP WHERE id = 7")
	if _, msg := post(client.APIKeysAllowlist, page, "allowed_cidrs="); !strings.Contains(msg, "revoked") || storedAllowlist(t, h) != "192.0.2.1/32" {
		t.Fatalf("revoked key changed: %q", msg)
	}
}

func TestAPIKeyCreateWithAllowlist(t *testing.T) {
	auth.SetHMACKey([]byte("test-key-do-not-use"))
	t.Cleanup(func() { auth.SetHMACKey(nil) })
	h, client := allowlistHandlers(t)
	create := func(handler http.HandlerFunc, path, list string) (string, string) {
		rec := keyCreateRequest(handler, path, "name=new&scope_routes=1&scope_client_read=1&allowed_cidrs="+url.QueryEscape(list))
		_, msg := flashOfLocation(t, rec.Header().Get("Location"))
		return rec.Body.String(), msg
	}
	packageExec(t, h.DB(), "UPDATE users SET session_binding = 'b' WHERE id = 3")
	for path, handler := range map[string]http.HandlerFunc{"/admin/api-keys": h.APIKeysCreate, "/app/api-keys": client.APIKeysCreate} {
		body, _ := create(handler, path, "203.0.113.9/24")
		// The new key, its range, the browser address and the older key are all listed.
		wantHTML(t, body, []string{"203.0.113.0/24", "192.0.2.1/32", "192.0.2.1</code>", "Allowed addresses"}, nil)
		if !tokenRe.MatchString(body) {
			t.Fatalf("%s: no key shown", path)
		}
		if n := countRows(t, h.DB(), "SELECT COUNT(*) FROM api_keys WHERE name='new' AND allowed_cidrs='203.0.113.0/24'"); n != 1 {
			t.Fatalf("%s: %d keys with the range", path, n)
		}
		packageExec(t, h.DB(), "DELETE FROM api_keys WHERE name='new'")
		body, msg := create(handler, path, "nope")
		if !strings.Contains(msg, "nope") || tokenRe.MatchString(body) || countRows(t, h.DB(), "SELECT COUNT(*) FROM api_keys WHERE name='new'") != 0 {
			t.Fatalf("%s: bad list accepted, err %q", path, msg)
		}
	}
}

// A list sent outside the urlencoded body must bind like the other fields, not
// be dropped and leave an unrestricted key.
func TestAPIKeyCreateAllowlistSources(t *testing.T) {
	h, client := allowlistHandlers(t, `UPDATE users SET session_binding = 'b' WHERE id = 3`)
	const fields = "?name=new&scope_routes=1"
	multipart := "--B\r\nContent-Disposition: form-data; name=\"allowed_cidrs\"\r\n\r\n%s\r\n--B--\r\n"
	for path, handler := range map[string]http.HandlerFunc{"/admin/api-keys": h.APIKeysCreate, "/app/api-keys": client.APIKeysCreate} {
		for _, list := range []string{"203.0.113.0/24", "nope"} {
			for name, req := range map[string]*http.Request{
				"query":     httptest.NewRequest(http.MethodPost, path+fields+"&allowed_cidrs="+url.QueryEscape(list), nil),
				"multipart": httptest.NewRequest(http.MethodPost, path+fields, strings.NewReader(strings.Replace(multipart, "%s", list, 1))),
			} {
				if name == "multipart" {
					req.Header.Set("Content-Type", "multipart/form-data; boundary=B")
				}
				_ = req.ParseForm() // as VerifyCSRF does first
				handler(httptest.NewRecorder(), req.WithContext(middleware.ContextWithSession(req.Context(),
					&auth.Session{UserID: 3, Role: "admin", Binding: "b"})))
				total := countRows(t, h.DB(), "SELECT COUNT(*) FROM api_keys WHERE name='new'")
				limited := countRows(t, h.DB(), "SELECT COUNT(*) FROM api_keys WHERE name='new' AND allowed_cidrs='203.0.113.0/24'")
				want := 1
				if list == "nope" {
					want = 0
				}
				if total != want || limited != want {
					t.Errorf("%s %s %q: %d keys, %d limited, want %d", path, name, list, total, limited, want)
				}
				packageExec(t, h.DB(), "DELETE FROM api_keys WHERE name='new'")
			}
		}
	}
}

func TestAPIKeyCreateRollsBackOnAllowlistError(t *testing.T) {
	h, client := allowlistHandlers(t,
		`UPDATE users SET session_binding = 'b' WHERE id = 3`,
		`CREATE TRIGGER no_allow BEFORE UPDATE OF allowed_cidrs ON api_keys
			BEGIN SELECT RAISE(ABORT, 'allowlist write failed'); END`)
	for path, handler := range map[string]http.HandlerFunc{"/admin/api-keys": h.APIKeysCreate, "/app/api-keys": client.APIKeysCreate} {
		rec := keyCreateRequest(handler, path, "name=new&scope_routes=1&allowed_cidrs=203.0.113.0/24")
		if _, msg := flashOfLocation(t, rec.Header().Get("Location")); msg != "create failed" {
			t.Fatalf("%s: err %q", path, msg)
		}
		if tokenRe.MatchString(rec.Body.String() + rec.Header().Get("Location")) {
			t.Fatalf("%s: secret shown for a key without its allowlist", path)
		}
		if n := countRows(t, h.DB(), "SELECT COUNT(*) FROM api_keys WHERE name='new'"); n != 0 {
			t.Fatalf("%s: key without its allowlist was kept", path)
		}
	}
}

func TestAPIKeyListsShowAllowlist(t *testing.T) {
	h, client := allowlistHandlers(t,
		`INSERT INTO api_keys (id, user_id, name, key_prefix, key_hash, allowed_cidrs) VALUES
			(8, 3, 'open', 'ijklmnop', 'x', ''), (9, 3, 'corrupt', 'qrstuvwx', 'x', 'garbage')`)
	want := []string{"192.0.2.1/32", "Any address", ">garbage<", "/api-keys/7/allowlist", "192.0.2.1</code>"}
	wantHTML(t, visibilityRequest(h.APIKeysList, 3, "GET", "/admin/api-keys", "").Body.String(), want, nil)
	wantHTML(t, visibilityRequest(client.APIKeysPage, 3, "GET", "/app/api-keys", "").Body.String(), want, nil)
	// All-users view: ranges are visible, editing stays with the owner.
	for _, sort := range []string{"id", "name", "created_at", "last_used_at"} {
		wantHTML(t, visibilityRequest(h.APIKeysList, 2, "GET", "/admin/api-keys?all=1&sort="+sort, "").Body.String(),
			[]string{"192.0.2.1/32", "Any address", ">garbage<", "admin@example.test"}, []string{"/api-keys/7/allowlist"})
	}
}

var tokenRe = regexp.MustCompile(`hpg_[A-Za-z0-9_-]{8}_[A-Za-z0-9_-]{20,}`)

// keyCreateRequest carries a bound session, which CreateAPIKey checks.
func keyCreateRequest(handler http.HandlerFunc, path, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	handler(rec, req.WithContext(middleware.ContextWithSession(req.Context(),
		&auth.Session{UserID: 3, Role: "admin", Binding: "b"})))
	return rec
}
