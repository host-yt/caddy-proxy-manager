package chatstore_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	_ "github.com/go-sql-driver/mysql"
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

// New must return a non-nil Store even when given a nil DB; the nil DB will
// only panic when a method is actually called - construction itself is safe.
func TestNewNotNil(t *testing.T) {
	s := chatstore.New(nil)
	if s == nil {
		t.Fatal("New(nil) returned nil Store")
	}
}

func TestBoundedHistory(t *testing.T) {
	t.Run("SQLite", func(t *testing.T) { testBoundedHistory(t, "sqlite", ":memory:") })
	t.Run("MariaDB", func(t *testing.T) {
		dsn := os.Getenv("TEST_DB_DSN")
		if dsn == "" {
			t.Skip("TEST_DB_DSN not set")
		}
		testBoundedHistory(t, "mysql", dsn)
	})
}

func testBoundedHistory(t *testing.T, driver, dsn string) {
	t.Helper()
	db, err := sql.Open(driver, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	// Both engines scope temporary tables to a single connection.
	db.SetMaxOpenConns(1)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TEMPORARY TABLE ai_chat_sessions (
		id INTEGER PRIMARY KEY, user_id INTEGER, title VARCHAR(200),
		provider VARCHAR(32), created_at DATETIME, updated_at DATETIME)`)
	exec(`CREATE TEMPORARY TABLE ai_chat_messages (
		id INTEGER PRIMARY KEY, session_id INTEGER, role VARCHAR(16),
		content MEDIUMTEXT, created_at DATETIME)`)
	exec("CREATE INDEX idx_aichat_msg_session ON ai_chat_messages(session_id)")
	exec("INSERT INTO ai_chat_sessions VALUES (1, 7, 'New chat', '', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)")
	for id := 1; id <= 45; id++ {
		exec("INSERT INTO ai_chat_messages VALUES (?, 1, 'user', 'title source', CURRENT_TIMESTAMP)", id)
	}

	s := chatstore.New(db)
	if _, err := s.GetSession(ctx, 8, 1); !errors.Is(err, chatstore.ErrNotFound) {
		t.Fatalf("foreign session: %v", err)
	}
	if msgs, err := s.RecentMessages(ctx, 8, 1); err != nil || len(msgs) != 0 {
		t.Fatalf("foreign replay: %d messages, err %v", len(msgs), err)
	}
	checkIDs := func(msgs []chatstore.Message, err error, first, last int64) {
		t.Helper()
		if err != nil || int64(len(msgs)) != last-first+1 {
			t.Fatalf("expected ids %d through %d, got %d messages, err %v", first, last, len(msgs), err)
		}
		for i, msg := range msgs {
			if msg.ID != first+int64(i) {
				t.Fatalf("message %d: got id %d", i, msg.ID)
			}
		}
	}
	msgs, err := s.RecentMessages(ctx, 7, 1)
	checkIDs(msgs, err, 6, 45)
	msgs, next, err := s.TranscriptPage(ctx, 7, 1, 0)
	checkIDs(msgs, err, 6, 45)
	if next != 6 {
		t.Fatalf("first page cursor: got %d, want 6", next)
	}
	msgs, next, err = s.TranscriptPage(ctx, 7, 1, next)
	checkIDs(msgs, err, 1, 5)
	if next != 0 {
		t.Fatalf("last page cursor: got %d, want 0", next)
	}
	exec("UPDATE ai_chat_messages SET content = 'first message' WHERE id = 1")
	if title, err := s.AutoTitleSource(ctx, 7, 1, 5); err != nil || title != "first message" {
		t.Fatalf("auto title lost the first message: %q, err %v", title, err)
	}

	// Use multibyte content to distinguish a byte budget from a character budget.
	large := strings.Repeat("é", 120*1024)
	for id := 46; id <= 54; id++ {
		exec("INSERT INTO ai_chat_messages VALUES (?, 1, 'user', ?, CURRENT_TIMESTAMP)", id, large)
	}
	msgs, err = s.RecentMessages(ctx, 7, 1)
	checkIDs(msgs, err, 47, 54)
	msgs, next, err = s.TranscriptPage(ctx, 7, 1, 0)
	checkIDs(msgs, err, 47, 54)
	if next != 47 {
		t.Fatalf("byte-limited page cursor: got %d, want 47", next)
	}
	msgs, _, err = s.TranscriptPage(ctx, 7, 1, next)
	checkIDs(msgs, err, 7, 46)

	// A single large stored row may be viewed on its own, but cannot enter replay.
	exec("INSERT INTO ai_chat_messages VALUES (55, 1, 'assistant', ?, CURRENT_TIMESTAMP)", strings.Repeat("x", 3*1024*1024))
	msgs, err = s.RecentMessages(ctx, 7, 1)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("oversized replay: %d messages, err %v", len(msgs), err)
	}
	msgs, next, err = s.TranscriptPage(ctx, 7, 1, 0)
	checkIDs(msgs, err, 55, 55)
	if next != 55 || len(msgs[0].Content) != 3*1024*1024 {
		t.Fatalf("oversized transcript row was truncated or lost its cursor")
	}
}
