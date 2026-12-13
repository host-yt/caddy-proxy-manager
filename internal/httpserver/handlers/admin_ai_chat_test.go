package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/aichat"
	"github.com/host-yt/caddy-proxy-manager/internal/aitools"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
	_ "modernc.org/sqlite"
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

type aiToolTestClient struct {
	aichat.Client
	next func() (*aichat.Turn, error)
}

func (c aiToolTestClient) ChatWithTools(context.Context, []aichat.Message, aichat.Options, []aichat.ToolSpec) (*aichat.Turn, error) {
	return c.next()
}

func TestAIToolLoopAuditsBeforeProviderFollowup(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if _, err := db.ExecContext(t.Context(), `
		CREATE TABLE audit_log (user_id INTEGER, actor_type TEXT, action TEXT, entity TEXT,
			entity_id TEXT, ip TEXT, user_agent TEXT, meta TEXT);
		CREATE TABLE clients (id INTEGER, user_id INTEGER, display_name TEXT, status TEXT);
		CREATE TABLE users (id INTEGER, email TEXT);
		CREATE TABLE services (id INTEGER, client_id INTEGER);
		CREATE TABLE routes (id INTEGER, service_id INTEGER);
		INSERT INTO users VALUES (7, 'private@example.test');
		INSERT INTO clients VALUES (23, 7, 'Test client', 'active');
	`); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequestWithContext(
		middleware.ContextWithSession(t.Context(), &auth.Session{UserID: 7, Role: "client"}),
		"POST", "/", nil,
	)
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(), AITools: aitools.New(db)}
	providerErr := errors.New("provider followup failed")
	rounds := 0
	client := aiToolTestClient{next: func() (*aichat.Turn, error) {
		rounds++
		if rounds == 1 {
			return &aichat.Turn{ToolCalls: []aichat.ToolCall{
				{ID: "1", Name: "list_clients"},
				{ID: "2", Name: "list_nodes"},
				{ID: "3", Name: "get_service_detail"},
			}}, nil
		}
		rows, err := db.QueryContext(t.Context(), `
			SELECT meta FROM audit_log
			WHERE action = 'ai.tool_query' AND entity = 'ai_chat' AND entity_id = '42'
				AND user_id = 7 AND actor_type = 'user' ORDER BY rowid
		`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for _, want := range []string{
			`{"outcome":"success","scope":[23],"tools":["list_clients"]}`,
			`{"outcome":"rejected","scope":[23],"tools":["list_nodes"]}`,
			`{"outcome":"error","scope":[23],"tools":["get_service_detail"]}`,
		} {
			var meta string
			if !rows.Next() {
				t.Fatalf("missing audit row %s (rows error: %v)", want, rows.Err())
			}
			if err := rows.Scan(&meta); err != nil {
				t.Fatal(err)
			}
			if meta != want {
				t.Errorf("audit metadata = %s, want %s", meta, want)
			}
		}
		if rows.Next() || rows.Err() != nil {
			t.Fatalf("unexpected audit rows (rows error: %v)", rows.Err())
		}
		return nil, providerErr
	}}

	if _, err := h.runToolLoop(req.Context(), req, 42, client, nil, aitools.Scope{ClientIDs: []int64{23}}); !errors.Is(err, providerErr) {
		t.Fatalf("tool loop error = %v, want %v", err, providerErr)
	}
}
