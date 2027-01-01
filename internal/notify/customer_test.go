package notify

import (
	"bytes"
	"context"
	"database/sql"
	"log/slog"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/mail"
	"github.com/host-yt/caddy-proxy-manager/internal/store/sqlitetest"
)

func TestNotifyUsesRecipientLanguage(t *testing.T) {
	db, err := sql.Open("sqlite", sqlitetest.MigratedCopy(t, "notify.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	res, err := db.Exec(`INSERT INTO users (email, password_hash, role, full_name, is_active, lang)
		VALUES ('pl@example.com', 'x', 'client', 'A', 1, 'pl')`)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ := res.LastInsertId()
	res, err = db.Exec("INSERT INTO clients (user_id) VALUES (?)", uid)
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := res.LastInsertId()
	// A mailer without SMTP config logs the subject instead of sending.
	var log bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&log, nil))
	c := &Customer{DB: func() *sql.DB { return db }, Mail: &mail.Mailer{Logger: logger}, Logger: logger}
	c.Notify(context.Background(), cid, "[Hostyt] a.example.com moved to a backup node", "x")
	if !strings.Contains(log.String(), "a.example.com przeniesiono na węzeł zapasowy") {
		t.Errorf("missing Polish subject: %s", log.String())
	}
}
