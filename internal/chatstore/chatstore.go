// Package chatstore provides DB access for AI chat sessions and messages.
// All methods are ownership-scoped by user_id to prevent cross-user data leaks.
package chatstore

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrNotFound is returned when a session does not exist or belongs to another user.
var ErrNotFound = errors.New("chatstore: session not found")

// Session represents a single AI chat thread.
type Session struct {
	ID        int64
	UserID    int64
	Title     string
	Provider  string
	CreatedAt time.Time
	UpdatedAt time.Time
	// Distinguishes a conversation from a later row with the same numeric ID.
	instanceID string
}

// Message is one turn within a session.
type Message struct {
	ID        int64
	SessionID int64
	Role      string // user | assistant | system | tool
	Content   string
	CreatedAt time.Time
}

// Store wraps a *sql.DB with chat-specific queries.
type Store struct {
	db *sql.DB
}

// New returns a Store backed by db.
func New(db *sql.DB) *Store {
	return &Store{db: db}
}

// CreateSession inserts a new session row and returns its auto-increment id.
func (s *Store) CreateSession(ctx context.Context, userID int64, title, provider string) (int64, error) {
	const q = `INSERT INTO ai_chat_sessions (user_id, title, provider, instance_id) VALUES (?, ?, ?, ?)`
	var instance [16]byte
	rand.Read(instance[:])
	res, err := s.db.ExecContext(ctx, q, userID, title, provider, hex.EncodeToString(instance[:]))
	if err != nil {
		return 0, fmt.Errorf("chatstore: create session: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("chatstore: create session last-id: %w", err)
	}
	return id, nil
}

// AppendMessage appends to the same owned conversation returned by GetSession.
func (s *Store) AppendMessage(ctx context.Context, sess Session, role, content string) (int64, error) {
	const q = `
		INSERT INTO ai_chat_messages (session_id, role, content)
		SELECT id, ?, ? FROM ai_chat_sessions
		WHERE id = ? AND user_id = ? AND instance_id = ?`
	res, err := s.db.ExecContext(ctx, q, role, content, sess.ID, sess.UserID, sess.instanceID)
	if err != nil {
		return 0, fmt.Errorf("chatstore: append message: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("chatstore: append message affected: %w", err)
	}
	if n == 0 {
		return 0, ErrNotFound
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("chatstore: append message last-id: %w", err)
	}
	return id, nil
}

// ListSessions returns sessions owned by userID, newest first, with pagination.
func (s *Store) ListSessions(ctx context.Context, userID int64, limit, offset int) ([]Session, error) {
	const q = `
		SELECT id, user_id, title, provider, created_at, updated_at
		FROM ai_chat_sessions
		WHERE user_id = ?
		ORDER BY updated_at DESC
		LIMIT ? OFFSET ?`
	rows, err := s.db.QueryContext(ctx, q, userID, limit, offset)
	if err != nil {
		return nil, fmt.Errorf("chatstore: list sessions: %w", err)
	}
	defer rows.Close()

	var sessions []Session
	for rows.Next() {
		var sess Session
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.Title, &sess.Provider,
			&sess.CreatedAt, &sess.UpdatedAt); err != nil {
			return nil, fmt.Errorf("chatstore: list sessions scan: %w", err)
		}
		sessions = append(sessions, sess)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("chatstore: list sessions rows: %w", err)
	}
	return sessions, nil
}

// GetSession returns the session header and all its messages.
// Returns ErrNotFound if the session does not exist or belongs to a different user.
func (s *Store) GetSession(ctx context.Context, userID, sessionID int64) (Session, []Message, error) {
	const q = `
		SELECT s.id, s.user_id, s.title, s.provider, s.created_at, s.updated_at, s.instance_id,
		       m.id, m.role, m.content, m.created_at
		FROM ai_chat_sessions s
		LEFT JOIN ai_chat_messages m ON m.session_id = s.id
		WHERE s.id = ? AND s.user_id = ?
		ORDER BY m.id ASC`
	rows, err := s.db.QueryContext(ctx, q, sessionID, userID)
	if err != nil {
		return Session{}, nil, fmt.Errorf("chatstore: get session: %w", err)
	}
	defer rows.Close()

	var sess Session
	var msgs []Message
	found := false
	for rows.Next() {
		var id sql.NullInt64
		var role, content sql.NullString
		var createdAt sql.NullTime
		if err := rows.Scan(&sess.ID, &sess.UserID, &sess.Title, &sess.Provider,
			&sess.CreatedAt, &sess.UpdatedAt, &sess.instanceID, &id, &role, &content, &createdAt); err != nil {
			return Session{}, nil, fmt.Errorf("chatstore: get session scan: %w", err)
		}
		found = true
		if id.Valid {
			msgs = append(msgs, Message{ID: id.Int64, SessionID: sess.ID,
				Role: role.String, Content: content.String, CreatedAt: createdAt.Time})
		}
	}
	if err := rows.Err(); err != nil {
		return Session{}, nil, fmt.Errorf("chatstore: get session rows: %w", err)
	}
	if !found {
		return Session{}, nil, ErrNotFound
	}
	return sess, msgs, nil
}

// UpdateTitle sets the title of the same owned conversation returned by GetSession.
func (s *Store) UpdateTitle(ctx context.Context, sess Session, title string) error {
	const q = `UPDATE ai_chat_sessions SET title = ? WHERE id = ? AND user_id = ? AND instance_id = ?`
	res, err := s.db.ExecContext(ctx, q, title, sess.ID, sess.UserID, sess.instanceID)
	if err != nil {
		return fmt.Errorf("chatstore: update title: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("chatstore: update title affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DeleteSession removes a session and all its messages (FK cascade).
// Returns ErrNotFound if the session does not exist or belongs to a different user.
func (s *Store) DeleteSession(ctx context.Context, userID, sessionID int64) error {
	const q = `DELETE FROM ai_chat_sessions WHERE id = ? AND user_id = ?`
	res, err := s.db.ExecContext(ctx, q, sessionID, userID)
	if err != nil {
		return fmt.Errorf("chatstore: delete session: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("chatstore: delete session affected: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PruneChats deletes ai_chat_sessions (messages cascade via FK) whose last
// activity is older than the ai.chat_retention_days setting. 0 or unset disables
// pruning. AI-04: bounds how long AI chat transcripts are retained. Cutoff is
// computed in Go so the DELETE is portable across MySQL and SQLite.
func (s *Store) PruneChats(ctx context.Context) (int64, error) {
	if s == nil || s.db == nil {
		return 0, nil
	}
	var v string
	if err := s.db.QueryRowContext(ctx,
		"SELECT value FROM settings WHERE `key` = 'ai.chat_retention_days'").Scan(&v); err != nil {
		return 0, nil
	}
	days, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || days <= 0 {
		return 0, nil
	}
	cutoff := time.Now().UTC().AddDate(0, 0, -days)
	res, err := s.db.ExecContext(ctx, "DELETE FROM ai_chat_sessions WHERE updated_at < ?", cutoff)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
