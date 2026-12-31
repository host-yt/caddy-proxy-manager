package obs

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// noDB stands in for the real DB() accessor; Health.Ready calls it
// unconditionally, so tests that don't care about the DB check still need it.
func noDB() *sql.DB { return nil }

// TestReadyFailsOnIncompatibleGeneration guards the rolling-upgrade fence:
// Ready() must refuse traffic while a newer session generation owns the
// fleet, since this replica may not enforce the same Restricted/Epoch rules.
func TestReadyFailsOnIncompatibleGeneration(t *testing.T) {
	h := &Health{
		DB:              noDB,
		GenerationCheck: func(context.Context) error { return errors.New("newer generation live") },
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rr := httptest.NewRecorder()
	h.Ready(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rr.Code)
	}
	var resp HealthResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if resp.Checks["cluster-generation"] != "fail" {
		t.Fatalf("checks[cluster-generation] = %q, want fail", resp.Checks["cluster-generation"])
	}
}

// TestReadyFailsOnGenerationCheckError mirrors the legacy-watch rule: an
// unreadable fleet state must not be treated as "no incompatible peer".
func TestReadyFailsOnGenerationCheckError(t *testing.T) {
	h := &Health{
		DB:              noDB,
		GenerationCheck: func(context.Context) error { return errors.New("scan failed") },
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rr := httptest.NewRecorder()
	h.Ready(rr, req)

	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rr.Code)
	}
}

// TestLocalServingReadyGatesTheBeacon: the generation beacon must advertise
// only when this process can serve on its own merits, and must ignore the
// fence itself (otherwise a fenced replica could never withdraw cleanly).
func TestLocalServingReadyGatesTheBeacon(t *testing.T) {
	installed := true
	h := &Health{
		DB:              noDB,
		Installed:       func() bool { return installed },
		GenerationCheck: func(context.Context) error { return errors.New("newer generation live") },
	}
	if err := h.LocalServingReady(context.Background()); err == nil {
		t.Fatal("installed panel without a DB pool must not advertise a generation")
	}

	installed = false
	if err := h.LocalServingReady(context.Background()); err != nil {
		t.Fatalf("pre-install panel serves the wizard and must advertise, got %v", err)
	}
}

// TestReadyOKWithoutIncompatiblePeer confirms a clean fleet (or no check
// wired at all) still passes readiness.
func TestReadyOKWithoutIncompatiblePeer(t *testing.T) {
	h := &Health{
		DB:              noDB,
		GenerationCheck: func(context.Context) error { return nil },
	}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rr := httptest.NewRecorder()
	h.Ready(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rr.Code)
	}
}

func TestReadyTimesOutOnPausedDatabase(t *testing.T) {
	release := make(chan struct{})
	started := make(chan bool, 1)
	db := sql.OpenDB(pausedDB{release: release, started: started})
	defer db.Close()
	defer close(release)

	h := &Health{DB: func() *sql.DB { return db }}
	req := httptest.NewRequest(http.MethodGet, "/readyz", nil)
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		h.Ready(rec, req)
		close(done)
	}()

	select {
	case bounded := <-started:
		if !bounded {
			t.Fatal("DB ping has no context deadline")
		}
	case <-time.After(time.Second):
		t.Fatal("DB ping did not start")
	}
	select {
	case <-done:
		if rec.Code != http.StatusServiceUnavailable || h.ReadySeen.Load() {
			t.Fatalf("paused DB returned %d (ready seen: %v)", rec.Code, h.ReadySeen.Load())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("readiness waited for the DB to resume")
	}
}

type pausedDB struct {
	release <-chan struct{}
	started chan<- bool
}

func (d pausedDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d pausedDB) Driver() driver.Driver                       { return d }
func (d pausedDB) Open(string) (driver.Conn, error)             { return d, nil }
func (d pausedDB) Close() error                                 { return nil }
func (d pausedDB) Prepare(string) (driver.Stmt, error)           { return nil, driver.ErrSkip }
func (d pausedDB) Begin() (driver.Tx, error)                     { return nil, driver.ErrSkip }
func (d pausedDB) Ping(ctx context.Context) error {
	_, bounded := ctx.Deadline()
	d.started <- bounded
	<-d.release
	return ctx.Err()
}
