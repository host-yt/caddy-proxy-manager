package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestWriteTxFollowsTheTransaction(t *testing.T) {
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "audit.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, commit := range []bool{false, true} {
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if err := WriteTx(t.Context(), tx, Entry{Action: "a", Entity: "user", EntityID: "7", Meta: map[string]any{"k": "v"}}); err != nil {
			t.Fatal(err)
		}
		if commit {
			err = tx.Commit()
		} else {
			err = tx.Rollback()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	var n int
	var actor, meta string
	if err := db.QueryRow("SELECT COUNT(*), MAX(actor_type), MAX(meta) FROM audit_log").Scan(&n, &actor, &meta); err != nil {
		t.Fatal(err)
	}
	if n != 1 || actor != ActorSystem || meta != `{"k":"v"}` {
		t.Fatalf("n=%d actor=%s meta=%s", n, actor, meta)
	}
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback() //nolint:errcheck
	if err := WriteTx(t.Context(), tx, Entry{Action: "a", Entity: "user", Meta: map[string]any{"bad": make(chan int)}}); err == nil {
		t.Fatal("unencodable meta was dropped silently")
	}
}

func TestDeliverWaitsForTheAnswer(t *testing.T) {
	status := http.StatusOK
	var got siemPayload
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(status)
	}))
	defer srv.Close()
	// NewForwarder refuses loopback targets, so build the test sink directly.
	f := &Forwarder{url: srv.URL, client: srv.Client()}
	if err := f.Deliver(context.Background(), Entry{ActorType: ActorSystem, Action: "admin.recovery.cli", EntityID: "7"}); err != nil {
		t.Fatal(err)
	}
	if got.Action != "admin.recovery.cli" || got.ActorType != ActorSystem || got.EntityID != "7" {
		t.Fatalf("payload %+v", got)
	}
	status = http.StatusBadGateway
	if err := f.Deliver(context.Background(), Entry{}); err == nil {
		t.Fatal("error status ignored")
	}
	if err := (*Forwarder)(nil).Deliver(context.Background(), Entry{}); err != nil {
		t.Fatalf("disabled forwarder: %v", err)
	}
}
