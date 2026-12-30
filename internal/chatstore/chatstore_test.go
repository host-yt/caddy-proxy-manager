package chatstore_test

import (
	"context"
	"database/sql"
	"errors"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/host-yt/caddy-proxy-manager/internal/chatstore"
)

// Verify struct fields are accessible and zero-valued correctly (no live DB needed).
func TestStructFields(t *testing.T) {
	var sess chatstore.Session
	if sess.ID != 0 || sess.UserID != 0 {
		t.Fatal("unexpected non-zero Session defaults")
	}
	if sess.Title != "" || sess.Provider != "" {
		t.Fatal("unexpected non-empty Session string defaults")
	}
	var z time.Time
	if sess.CreatedAt != z || sess.UpdatedAt != z {
		t.Fatal("unexpected non-zero Session time defaults")
	}

	var msg chatstore.Message
	if msg.ID != 0 || msg.SessionID != 0 {
		t.Fatal("unexpected non-zero Message defaults")
	}
	if msg.Role != "" || msg.Content != "" {
		t.Fatal("unexpected non-empty Message string defaults")
	}
}

// ErrNotFound must be a non-nil sentinel so callers can errors.Is check it.
func TestErrNotFoundSentinel(t *testing.T) {
	if chatstore.ErrNotFound == nil {
		t.Fatal("ErrNotFound must not be nil")
	}
	if chatstore.ErrNotFound.Error() == "" {
		t.Fatal("ErrNotFound must have a non-empty message")
	}
}

// A deleted session id reused by another user must not take the previous
// owner's late writes, and a bounded read returns only the newest messages.
func TestAppendOwnerBoundAndTailLimit(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, s := range []string{
		`CREATE TABLE ai_chat_sessions (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT, provider TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP, updated_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
		`CREATE TABLE ai_chat_messages (id INTEGER PRIMARY KEY, session_id INTEGER, role TEXT, content TEXT,
			created_at DATETIME DEFAULT CURRENT_TIMESTAMP)`,
	} {
		if _, err := db.Exec(s); err != nil {
			t.Fatal(err)
		}
	}
	st := chatstore.New(db)
	ctx := context.Background()
	first, _ := st.CreateSession(ctx, 1, "", "")
	if err := st.DeleteSession(ctx, 1, first); err != nil {
		t.Fatal(err)
	}
	reused, _ := st.CreateSession(ctx, 2, "", "")
	if reused != first {
		t.Skipf("driver did not reuse the session id (%d vs %d)", reused, first)
	}
	if _, err := st.AppendMessage(ctx, 1, reused, "assistant", "late reply"); !errors.Is(err, chatstore.ErrNotFound) {
		t.Fatalf("previous owner's write: want ErrNotFound, got %v", err)
	}
	for _, c := range []string{"a", "b", "c"} {
		if _, err := st.AppendMessage(ctx, 2, reused, "user", c); err != nil {
			t.Fatal(err)
		}
	}
	_, msgs, err := st.GetSession(ctx, 2, reused, 2)
	if err != nil || len(msgs) != 2 || msgs[0].Content != "b" || msgs[1].Content != "c" {
		t.Fatalf("tail read: got %+v, %v; want [b c]", msgs, err)
	}
	if _, all, err := st.GetSession(ctx, 2, reused, 0); err != nil || len(all) != 3 {
		t.Fatalf("full read: got %d msgs, %v; want 3", len(all), err)
	}
	if _, older, err := st.GetSessionBefore(ctx, 2, reused, 5, msgs[0].ID); err != nil || len(older) != 1 || older[0].Content != "a" {
		t.Fatalf("page before %d: got %+v, %v; want [a]", msgs[0].ID, older, err)
	}
}

func TestAppendMessageRefreshesRetentionAtomically(t *testing.T) {
	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	for _, q := range []string{
		`CREATE TABLE settings (key TEXT, value TEXT)`,
		`INSERT INTO settings VALUES ('ai.chat_retention_days', '7')`,
		`CREATE TABLE ai_chat_sessions (id INTEGER PRIMARY KEY, user_id INTEGER, updated_at DATETIME)`,
		`INSERT INTO ai_chat_sessions VALUES (1, 10, '2000-01-01'), (2, 10, '2000-01-01'), (3, 20, '2000-01-01')`,
		`CREATE TABLE ai_chat_messages (id INTEGER PRIMARY KEY, session_id INTEGER, role TEXT, content TEXT CHECK(content <> ''))`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	ctx := context.Background()
	st := chatstore.New(db)
	if _, err := st.AppendMessage(ctx, 10, 1, "assistant", "reply"); err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendMessage(ctx, 10, 2, "user", ""); err == nil {
		t.Fatal("expected the insert to fail")
	}
	if _, err := st.AppendMessage(ctx, 10, 3, "user", "foreign"); !errors.Is(err, chatstore.ErrNotFound) {
		t.Fatalf("foreign append: %v", err)
	}
	if n, err := st.PruneChats(ctx); err != nil || n != 2 {
		t.Fatalf("pruned %d sessions, want both inactive sessions: %v", n, err)
	}
	var id int64
	if err := db.QueryRow("SELECT id FROM ai_chat_sessions").Scan(&id); err != nil || id != 1 {
		t.Fatalf("expected only the active thread to remain, got %d: %v", id, err)
	}
}

// New must return a non-nil Store even when given a nil DB; the nil DB will
// only panic when a method is actually called - construction itself is safe.
func TestNewNotNil(t *testing.T) {
	s := chatstore.New(nil)
	if s == nil {
		t.Fatal("New(nil) returned nil Store")
	}
}
