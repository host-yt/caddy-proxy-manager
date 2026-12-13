package handlers

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

// openNodeApprovalDB seeds: 1 approved+disabled, 2 unapproved+disabled
// (a joined node awaiting approval), 3 approved+enabled.
func openNodeApprovalDB(t *testing.T) *sql.DB {
	t.Helper()
	db := openResellerAPIDB(t)
	for _, q := range []string{
		`CREATE TABLE caddy_nodes (id INTEGER PRIMARY KEY, name TEXT UNIQUE, is_enabled INTEGER, approved_at DATETIME)`,
		`INSERT INTO caddy_nodes VALUES (1, 'a', 0, '2024-01-01'), (2, 'b', 0, NULL), (3, 'c', 1, '2024-01-01')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func withNodeID(r *http.Request, id string) *http.Request {
	rctx := chi.NewRouteContext()
	rctx.URLParams.Add("id", id)
	return r.WithContext(context.WithValue(r.Context(), chi.RouteCtxKey, rctx))
}

func approvalNodeRow(t *testing.T, db *sql.DB, id int) (name string, enabled bool) {
	t.Helper()
	if err := db.QueryRow(`SELECT name, is_enabled FROM caddy_nodes WHERE id = ?`, id).Scan(&name, &enabled); err != nil {
		t.Fatal(err)
	}
	return name, enabled
}

func TestNodeUpdateEnableRequiresApproval(t *testing.T) {
	for _, c := range []struct {
		name, id, body string
		code           int
		wantName       string
		wantEnabled    bool
	}{
		{"unapproved enable refused", "2", `{"is_enabled":true}`, http.StatusConflict, "b", false},
		{"rename plus enable refused whole", "2", `{"name":"b2","is_enabled":true}`, http.StatusConflict, "b", false},
		{"unapproved rename allowed", "2", `{"name":"b2"}`, http.StatusOK, "b2", false},
		{"unapproved disable allowed", "2", `{"is_enabled":false}`, http.StatusOK, "b", false},
		{"approved enable allowed", "1", `{"is_enabled":true}`, http.StatusOK, "a", true},
		{"already enabled is not a conflict", "3", `{"is_enabled":true}`, http.StatusOK, "c", true},
		{"missing node", "99", `{"is_enabled":true}`, http.StatusNotFound, "", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			db := openNodeApprovalDB(t)
			h := newResellerAPIHandlers(db)
			req := httptest.NewRequest(http.MethodPatch, "/api/v1/nodes/"+c.id, strings.NewReader(c.body))
			req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 5, Role: "super_admin"}))
			rr := httptest.NewRecorder()
			h.NodeUpdate(rr, withNodeID(req, c.id))
			if rr.Code != c.code {
				t.Fatalf("status %d, want %d: %s", rr.Code, c.code, rr.Body.String())
			}
			if c.wantName == "" {
				return
			}
			id, _ := strconv.Atoi(c.id)
			name, enabled := approvalNodeRow(t, db, id)
			if name != c.wantName || enabled != c.wantEnabled {
				t.Fatalf("row = (%q, %v), want (%q, %v)", name, enabled, c.wantName, c.wantEnabled)
			}
		})
	}
}

func TestNodesToggleEnableRequiresApproval(t *testing.T) {
	db := openNodeApprovalDB(t)
	// A legacy row: enabled without approval. It may still be disabled.
	if _, err := db.Exec(`INSERT INTO caddy_nodes VALUES (4, 'd', 1, NULL)`); err != nil {
		t.Fatal(err)
	}
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default()}
	toggle := func(id string) string {
		rr := httptest.NewRecorder()
		h.NodesToggle(rr, withNodeID(httptest.NewRequest(http.MethodPost, "/admin/nodes/"+id+"/toggle", nil), id))
		return rr.Header().Get("Location")
	}

	if loc := toggle("2"); !strings.Contains(loc, "err=") {
		t.Fatalf("enabling an unapproved node: want an error flash, got %q", loc)
	}
	if _, en := approvalNodeRow(t, db, 2); en {
		t.Fatal("unapproved node was enabled")
	}
	if loc := toggle("1"); strings.Contains(loc, "err=") {
		t.Fatalf("enabling an approved node failed: %q", loc)
	}
	if _, en := approvalNodeRow(t, db, 1); !en {
		t.Fatal("approved node not enabled")
	}
	if loc := toggle("4"); strings.Contains(loc, "err=") {
		t.Fatalf("disabling an unapproved node failed: %q", loc)
	}
	if _, en := approvalNodeRow(t, db, 4); en {
		t.Fatal("unapproved node not disabled")
	}
}

func TestNodesResyncRequiresApproval(t *testing.T) {
	db := openNodeApprovalDB(t)
	var pushed []int64
	h := &AdminHandlers{DB: func() *sql.DB { return db }, Logger: slog.Default(),
		ResyncNode: func(_ context.Context, id int64) error { pushed = append(pushed, id); return nil }}
	resync := func(id string) string {
		rr := httptest.NewRecorder()
		h.NodesResync(rr, withNodeID(httptest.NewRequest(http.MethodPost, "/admin/nodes/"+id+"/resync", nil), id))
		loc, _ := url.QueryUnescape(rr.Header().Get("Location"))
		return loc
	}

	if loc := resync("2"); !strings.Contains(loc, "err=") || !strings.Contains(loc, "approve") {
		t.Fatalf("resync of unapproved node: want an approve-first flash, got %q", loc)
	}
	if loc := resync("99"); !strings.Contains(loc, "err=") {
		t.Fatalf("resync of missing node: want an error flash, got %q", loc)
	}
	// Approved but disabled keeps working.
	if loc := resync("1"); strings.Contains(loc, "err=") {
		t.Fatalf("resync of approved node failed: %q", loc)
	}
	if len(pushed) != 1 || pushed[0] != 1 {
		t.Fatalf("pushed to %v, want only node 1", pushed)
	}

	pushed = nil
	form := url.Values{"action": {"resync"}, "ids": {"1", "2", "3"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/nodes/bulk", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.NodesBulk(rr, req)
	if len(pushed) != 2 || pushed[0] != 1 || pushed[1] != 3 {
		t.Fatalf("bulk pushed to %v, want [1 3]", pushed)
	}
	if loc, _ := url.QueryUnescape(rr.Header().Get("Location")); !strings.Contains(loc, "1 skipped") {
		t.Fatalf("bulk flash should report the skipped node, got %q", loc)
	}
}

func TestAPINodeResyncRequiresApproval(t *testing.T) {
	for _, c := range []struct {
		id   string
		code int
	}{{"2", http.StatusConflict}, {"99", http.StatusNotFound}} {
		db := openNodeApprovalDB(t)
		h := newResellerAPIHandlers(db) // Routes nil: reaching the push would panic
		req := httptest.NewRequest(http.MethodPost, "/api/v1/nodes/"+c.id+"/resync", nil)
		req = req.WithContext(middleware.ContextWithAPICaller(req.Context(), &middleware.APICaller{UserID: 5, Role: "super_admin"}))
		rr := httptest.NewRecorder()
		h.NodeResync(rr, withNodeID(req, c.id))
		if rr.Code != c.code {
			t.Fatalf("node %s: status %d, want %d: %s", c.id, rr.Code, c.code, rr.Body.String())
		}
	}
}

func TestNodesBulkDisableReportsMeshWriteFailure(t *testing.T) {
	db := openNodeApprovalDB(t)
	called := 0
	h := &AdminHandlers{
		DB: func() *sql.DB { return db }, Logger: slog.Default(),
		WriteWGConfig: func(context.Context) error {
			called++
			if _, enabled := approvalNodeRow(t, db, 3); enabled {
				t.Fatal("config publication ran before the database revocation")
			}
			return errors.New("disk unavailable")
		},
	}
	form := url.Values{"action": {"disable"}, "ids": {"3"}}
	req := httptest.NewRequest(http.MethodPost, "/admin/nodes/bulk", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rr := httptest.NewRecorder()
	h.NodesBulk(rr, req)

	loc, err := url.Parse(rr.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if called != 1 || !strings.Contains(loc.Query().Get("flash"), "1 node(s) disabled") ||
		!strings.Contains(loc.Query().Get("err"), "WireGuard config could not be written") {
		t.Fatalf("expected one publication and separate database/mesh results, got %d calls and %q", called, loc)
	}
}
