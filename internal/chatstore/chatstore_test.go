package chatstore_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"

	proxygateway "github.com/host-yt/caddy-proxy-manager"
	"github.com/host-yt/caddy-proxy-manager/internal/chatstore"
	"github.com/host-yt/caddy-proxy-manager/internal/installstate"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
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

func TestSQLiteChatSessionOwnershipSurvivesIDReuse(t *testing.T) {
	prev := store.Driver()
	store.SetDriver("sqlite3")
	t.Cleanup(func() { store.SetDriver(prev) })

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	dsn := installstate.BuildSQLiteDSN(filepath.Join(t.TempDir(), "chat.db"))
	db, err := store.Open(ctx, "sqlite3", dsn, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	if err := store.MigrateUpTo(ctx, db, proxygateway.MigrationsFS, "migrations", 174); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO users (id, email, password_hash, role) VALUES (1, 'first@example.test', 'hash', 'client'), (2, 'second@example.test', 'hash', 'client')`,
		`INSERT INTO ai_chat_sessions (id, user_id, title) VALUES (1, 1, 'Existing chat')`,
		`INSERT INTO ai_chat_messages (session_id, role, content) VALUES (1, 'user', 'Existing message')`,
	} {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.RunMigrations(ctx, db, proxygateway.MigrationsFS, "migrations"); err != nil {
		t.Fatal(err)
	}

	chats := chatstore.New(db)
	sess, msgs, err := chats.GetSession(ctx, 1, 1)
	if err != nil || sess.Title != "Existing chat" || len(msgs) != 1 || msgs[0].Content != "Existing message" {
		t.Fatalf("existing chat after upgrade: session=%+v messages=%+v err=%v", sess, msgs, err)
	}
	wrongOwner := sess
	wrongOwner.UserID = 2
	if id, err := chats.AppendMessage(ctx, wrongOwner, "assistant", "wrong owner"); id != 0 || !errors.Is(err, chatstore.ErrNotFound) {
		t.Fatalf("wrong owner append: id=%d err=%v", id, err)
	}
	if _, err := chats.AppendMessage(ctx, sess, "assistant", "Valid reply"); err != nil {
		t.Fatal(err)
	}

	for _, owner := range []int64{1, 2} {
		if err := chats.DeleteSession(ctx, sess.UserID, sess.ID); err != nil {
			t.Fatal(err)
		}
		id, err := chats.CreateSession(ctx, owner, "New chat", "")
		if err != nil || id != sess.ID {
			t.Fatalf("replacement should exercise numeric ID reuse: id=%d err=%v", id, err)
		}
		if id, err := chats.AppendMessage(ctx, sess, "assistant", "stale reply"); id != 0 || !errors.Is(err, chatstore.ErrNotFound) {
			t.Fatalf("stale append: id=%d err=%v", id, err)
		}
		if err := chats.UpdateTitle(ctx, sess, "stale title"); !errors.Is(err, chatstore.ErrNotFound) {
			t.Fatalf("stale title: %v", err)
		}
		next, msgs, err := chats.GetSession(ctx, owner, id)
		if err != nil || next.Title != "New chat" || len(msgs) != 0 {
			t.Fatalf("replacement chat: session=%+v messages=%+v err=%v", next, msgs, err)
		}
		sess = next
	}

	replyID, err := chats.AppendMessage(ctx, sess, "assistant", "Current reply")
	if err != nil || replyID == 0 {
		t.Fatalf("current append: id=%d err=%v", replyID, err)
	}
	if _, msgs, err := chats.GetSession(ctx, 1, sess.ID); !errors.Is(err, chatstore.ErrNotFound) || len(msgs) != 0 {
		t.Fatalf("foreign transcript: messages=%+v err=%v", msgs, err)
	}
	_, msgs, err = chats.GetSession(ctx, 2, sess.ID)
	if err != nil || len(msgs) != 1 || msgs[0].ID != replyID || msgs[0].Content != "Current reply" || msgs[0].CreatedAt.IsZero() {
		t.Fatalf("current transcript: messages=%+v err=%v", msgs, err)
	}
}
