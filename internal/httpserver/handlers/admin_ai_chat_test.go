package handlers

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/aichat"
	"github.com/host-yt/caddy-proxy-manager/internal/aitools"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/chatstore"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/view"
)

// Tool access by role. super_admin/admin get the full-or-scoped tool set;
// client gets a strictly scoped tool set (own tenant only, enforced in aitools).
// Support must NOT reach any tools even though it can open the chat via the
// read-only allow-list (2026-06-27 adversarial review finding).
func TestRoleCanUseAITools(t *testing.T) {
	cases := map[string]bool{
		"super_admin": true,
		"admin":       true,
		"client":      true,
		"support":     false,
		"":            false,
	}
	for role, want := range cases {
		if got := roleCanUseAITools(role); got != want {
			t.Errorf("roleCanUseAITools(%q) = %v, want %v", role, got, want)
		}
	}
}

type chatTransport struct {
	calls atomic.Int32
	send  func(*http.Request) error
}

func (tr *chatTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.calls.Add(1)
	if tr.send != nil {
		if err := tr.send(req); err != nil {
			return nil, err
		}
	}
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("data: [DONE]\n\n"))}, nil
}

func budgetHandlers(t *testing.T) (*AdminHandlers, *chatTransport) {
	t.Helper()
	db := mtlsTLSEditDB(t)
	tr := &chatTransport{}
	prev := http.DefaultTransport
	http.DefaultTransport = tr
	t.Cleanup(func() { http.DefaultTransport = prev })
	return &AdminHandlers{
		DB:        func() *sql.DB { return db },
		Logger:    slog.Default(),
		AIFactory: aichat.NewFactory(db, func(string) (string, error) { return "test", nil }),
		ChatStore: chatstore.New(db),
	}, tr
}

func clientChatRequest(uid, id int64, body string) *http.Request {
	req := httptest.NewRequest("POST", "/app/ai/chat/sessions", strings.NewReader(body))
	ctx := middleware.ContextWithSession(req.Context(), &auth.Session{UserID: uid, Role: "client"})
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", strconv.FormatInt(id, 10))
	return req.WithContext(context.WithValue(ctx, chi.RouteCtxKey, rctx))
}

func clientChatPost(handler http.HandlerFunc, uid, id int64, body string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	handler(rec, clientChatRequest(uid, id, body))
	return rec
}

func TestClientChatTenantAccess(t *testing.T) {
	h, tr := budgetHandlers(t)
	ctx := context.Background()
	id, err := h.ChatStore.CreateSession(ctx, 1, "existing", "")
	if err != nil {
		t.Fatal(err)
	}
	tpls, err := view.LoadAppTemplates()
	if err != nil {
		t.Fatal(err)
	}
	app := ClientHandlers{DB: h.DB}
	checkBubble := func(uid int64, want bool) {
		t.Helper()
		base := app.base(clientChatRequest(uid, 0, ""), "Two-factor authentication")
		var html strings.Builder
		if err := tpls.Render(&html, "twofa", clientTwofaData{baseAppData: base}); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(html.String(), `id="hpg-ai-btn"`); got != want {
			t.Errorf("user %d chat visible = %v, want %v", uid, got, want)
		}
	}
	checkBubble(1, true)
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (9, 'other@example.test', 'x', 'client')`,
		`INSERT INTO clients (id, user_id, display_name) VALUES (2, 9, 'other')`,
		`UPDATE clients SET ai_chat_enabled=0 WHERE id=1`,
	} {
		if _, err := h.DB().Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	checkBubble(1, false)
	checkBubble(9, true)
	for _, uid := range []int64{1, 99} { // disabled and missing client
		if rec := clientChatPost(h.AIChatCreateSession, uid, 0, "{}"); rec.Code != http.StatusForbidden {
			t.Errorf("user %d create status %d", uid, rec.Code)
		}
		rec := clientChatPost(h.AIChatSendMessage, uid, id, `{"content":"hello","client_id":2}`)
		if rec.Code != http.StatusForbidden || tr.calls.Load() != 0 {
			t.Fatalf("user %d send status %d, provider calls %d", uid, rec.Code, tr.calls.Load())
		}
	}
	if rec := clientChatPost(h.AIChatGetSession, 1, id, ""); rec.Code != http.StatusOK {
		t.Fatalf("read disabled history: %d", rec.Code)
	}
	if rec := clientChatPost(h.AIChatDeleteSession, 1, id, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("delete disabled history: %d", rec.Code)
	}
	if rec := clientChatPost(h.AIChatCreateSession, 9, 0, "{}"); rec.Code != http.StatusOK {
		t.Fatalf("other client create: %d", rec.Code)
	}
}

func TestClientChatLimits(t *testing.T) {
	h, tr := budgetHandlers(t)
	db := h.DB()
	ctx := context.Background()
	if n, err := clientChatLimit(ctx, db); err != nil || n != 0 {
		t.Fatalf("default limit %d, err %v", n, err)
	}
	if err := h.saveSettings(ctx, db, map[string]string{"ai.default_provider": "openai", "ai.openai_key_enc": "test"}, false); err != nil {
		t.Fatal(err)
	}
	id, err := h.ChatStore.CreateSession(ctx, 1, "existing", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		value string
		limit int
	}{
		{"0", 0}, {"", 0}, {"bad", -1}, {"-1", -1}, {"1", 1},
	} {
		if _, err := db.Exec(store.UpsertSettingSQL(), clientChatLimitKey, tc.value, 0); err != nil {
			t.Fatal(err)
		}
		if n, err := clientChatLimit(ctx, db); (tc.limit < 0 && err == nil) || (tc.limit >= 0 && (err != nil || n != tc.limit)) {
			t.Errorf("setting %q: limit %d, err %v", tc.value, n, err)
		}
		// Even an unlimited client needs Redis to enforce one active reply.
		rec := clientChatPost(h.AIChatSendMessage, 1, id, `{"content":"hello"}`)
		if rec.Code != http.StatusServiceUnavailable || tr.calls.Load() != 0 {
			t.Fatalf("setting %q: status %d, calls %d", tc.value, rec.Code, tr.calls.Load())
		}
	}
	large := `{"content":"` + strings.Repeat("x", 16*1024+1) + `"}`
	if rec := clientChatPost(h.AIChatSendMessage, 1, id, large); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("large message: status %d", rec.Code)
	}
	if _, err := db.Exec(`WITH RECURSIVE seq(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM seq WHERE n<199)
		INSERT INTO ai_chat_messages (session_id, role, content) SELECT ?, 'user', 'old' FROM seq`, id); err != nil {
		t.Fatal(err)
	}
	if full, err := h.ChatStore.ClientSessionFull(ctx, 1, id); err != nil || !full {
		t.Fatalf("existing thread full: %v, err %v", full, err)
	}
	for i := 1; i < 100; i++ {
		if _, err := h.ChatStore.CreateSession(ctx, 1, "existing", ""); err != nil {
			t.Fatal(err)
		}
	}
	if rec := clientChatPost(h.AIChatCreateSession, 1, 0, "{}"); rec.Code != http.StatusTooManyRequests {
		t.Errorf("session cap: status %d", rec.Code)
	}
	if err := h.ChatStore.DeleteSession(ctx, 1, id); err != nil {
		t.Fatal(err)
	}
	if rec := clientChatPost(h.AIChatCreateSession, 1, 0, "{}"); rec.Code != http.StatusOK {
		t.Errorf("after deletion: status %d", rec.Code)
	}
}

func seedChatClient(t *testing.T, db *sql.DB, uid int64) {
	t.Helper()
	if _, err := db.Exec("INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, 'x', 'client')", uid, strconv.FormatInt(uid, 10)+"@example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO clients (user_id) VALUES (?)", uid); err != nil {
		t.Fatal(err)
	}
}

func TestClientChatDailyBudget(t *testing.T) {
	rdb := portalTestRedis(t)
	h, tr := budgetHandlers(t)
	h.RDB = rdb
	ctx := context.Background()
	uid := time.Now().UnixNano()
	seedChatClient(t, h.DB(), uid)
	seedChatClient(t, h.DB(), uid+1)
	newSession := func(u int64) int64 {
		t.Helper()
		id, err := h.ChatStore.CreateSession(ctx, u, "chat", "")
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	send := func(u, id int64, want int) {
		t.Helper()
		rec := clientChatPost(h.AIChatSendMessage, u, id, `{"content":"hello"}`)
		if rec.Code != want || (want == http.StatusOK && !strings.Contains(rec.Body.String(), "event: done")) {
			t.Fatalf("status %d, want %d: %s", rec.Code, want, rec.Body.String())
		}
	}
	if err := h.saveSettings(ctx, h.DB(), map[string]string{clientChatLimitKey: "2", "ai.default_provider": ""}, false); err != nil {
		t.Fatal(err)
	}
	id := newSession(uid)
	send(uid, id, http.StatusConflict)
	if err := h.saveSettings(ctx, h.DB(), map[string]string{"ai.default_provider": "openai", "ai.openai_key_enc": "test"}, false); err != nil {
		t.Fatal(err)
	}
	release := h.reserveClientChat(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil), uid)
	if release == nil {
		t.Fatal("setup error consumed the allowance")
	}
	send(uid, id, http.StatusTooManyRequests)
	release(false)
	if err := h.saveSettings(ctx, h.DB(), map[string]string{clientChatLimitKey: "1"}, false); err != nil {
		t.Fatal(err)
	}
	send(uid, id, http.StatusOK)
	if err := h.ChatStore.DeleteSession(ctx, uid, id); err != nil {
		t.Fatal(err)
	}
	next := newSession(uid)
	send(uid, next, http.StatusTooManyRequests)
	send(uid+1, newSession(uid+1), http.StatusOK)
	if err := h.saveSettings(ctx, h.DB(), map[string]string{clientChatLimitKey: "0"}, false); err != nil {
		t.Fatal(err)
	}
	send(uid, next, http.StatusOK)
	send(uid, next, http.StatusOK)
	if tr.calls.Load() != 4 {
		t.Errorf("got %d provider calls", tr.calls.Load())
	}
}

type panicChatWriter struct{ *httptest.ResponseRecorder }

func (panicChatWriter) Write([]byte) (int, error) { panic("chat write panic") }

func TestClientChatUnlimitedStreamRelease(t *testing.T) {
	rdb := portalTestRedis(t)
	h, tr := budgetHandlers(t)
	h.RDB = rdb
	ctx := context.Background()
	uid := time.Now().UnixNano()
	seedChatClient(t, h.DB(), uid)
	if err := h.saveSettings(ctx, h.DB(), map[string]string{"ai.default_provider": "openai", "ai.openai_key_enc": "test"}, false); err != nil {
		t.Fatal(err)
	}
	id, err := h.ChatStore.CreateSession(ctx, uid, "first", "")
	if err != nil {
		t.Fatal(err)
	}
	other, err := h.ChatStore.CreateSession(ctx, uid, "second", "")
	if err != nil {
		t.Fatal(err)
	}
	const body = `{"content":"hello"}`
	// Try another conversation while the first provider call is in progress.
	var busy *httptest.ResponseRecorder
	tr.send = func(*http.Request) error {
		if tr.calls.Load() == 1 {
			busy = clientChatPost(h.AIChatSendMessage, uid, other, body)
		}
		return errors.New("provider unavailable")
	}
	rec := clientChatPost(h.AIChatSendMessage, uid, id, body)
	if busy == nil || busy.Code != http.StatusTooManyRequests || tr.calls.Load() != 1 || !strings.Contains(rec.Body.String(), "event: error") {
		t.Fatalf("concurrent send = %v, first response = %s, calls = %d", busy, rec.Body.String(), tr.calls.Load())
	}

	req := clientChatRequest(uid, id, body)
	disconnected, cancel := context.WithCancel(req.Context())
	defer cancel()
	tr.send = func(r *http.Request) error {
		cancel()
		return r.Context().Err()
	}
	h.AIChatSendMessage(httptest.NewRecorder(), req.WithContext(disconnected))
	if disconnected.Err() == nil || tr.calls.Load() != 2 {
		t.Fatal("provider error left stream locked")
	}

	tr.send = nil
	func() {
		defer func() {
			if got := recover(); got != "chat write panic" {
				t.Fatalf("unexpected panic: %v", got)
			}
		}()
		h.AIChatSendMessage(panicChatWriter{httptest.NewRecorder()}, clientChatRequest(uid, id, body))
	}()
	rec = clientChatPost(h.AIChatSendMessage, uid, other, body)
	if tr.calls.Load() != 4 || !strings.Contains(rec.Body.String(), "event: done") {
		t.Fatalf("after disconnect and panic: %d calls, response %s", tr.calls.Load(), rec.Body.String())
	}
}

func TestClientChatRevokedBetweenProviderCalls(t *testing.T) {
	h, _ := budgetHandlers(t)
	ctx := context.Background()
	fake := &logToolClient{name: "get_route_logs"}
	p := clientChatProvider{Client: fake, check: func(ctx context.Context) error { return h.checkClientChat(ctx, 1) }}
	if _, err := p.ChatWithTools(ctx, nil, aichat.Options{}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := h.DB().Exec("UPDATE clients SET ai_chat_enabled=0 WHERE user_id=1"); err != nil {
		t.Fatal(err)
	}
	if _, err := p.ChatWithTools(ctx, nil, aichat.Options{}, nil); !errors.Is(err, errClientChatDisabled) || len(fake.offered) != 1 {
		t.Fatalf("tool follow-up after revocation: calls %d, err %v", len(fake.offered), err)
	}
	if _, err := p.StreamChat(ctx, nil, aichat.Options{}); !errors.Is(err, errClientChatDisabled) {
		t.Fatalf("stream fallback after revocation: %v", err)
	}
}

type logToolClient struct {
	aichat.Client
	name     string
	offered  []int
	disabled []bool
}

func (c *logToolClient) ChatWithTools(_ context.Context, _ []aichat.Message, opts aichat.Options, tools []aichat.ToolSpec) (*aichat.Turn, error) {
	c.offered = append(c.offered, len(tools))
	c.disabled = append(c.disabled, opts.DisableToolCalls)
	if len(c.offered) == 1 {
		return &aichat.Turn{ToolCalls: []aichat.ToolCall{{ID: "1", Name: c.name}}}, nil
	}
	// Even a provider ignoring tool_choice must not trigger another lookup.
	return &aichat.Turn{Text: "done", ToolCalls: []aichat.ToolCall{{ID: "2", Name: "list_nodes"}}}, nil
}

func TestLogToolsFinishWithoutFurtherTools(t *testing.T) {
	h := &AdminHandlers{AITools: aitools.New(nil)}
	for _, name := range []string{"get_route_logs", "get_waf_events"} {
		c := &logToolClient{name: name}
		answer, used, err := h.runToolLoop(context.Background(), c, nil, aitools.Scope{AllClients: true})
		if err != nil || answer != "done" || len(used) != 1 || used[0] != name || len(c.offered) != 2 ||
			c.offered[0] == 0 || c.offered[1] != c.offered[0] || c.disabled[0] || !c.disabled[1] {
			t.Errorf("%s: tools offered %v, disabled %v, used %v, err %v", name, c.offered, c.disabled, used, err)
		}
	}
}
