// Package chatstore provides DB access for AI chat sessions and messages.
// All methods are ownership-scoped by user_id to prevent cross-user data leaks.
package chatstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// ErrNotFound is returned when a session does not exist or belongs to another user.
var ErrNotFound = errors.New("chatstore: session not found")

var ErrSessionLimit = errors.New("chatstore: session limit reached")

// Session represents a single AI chat thread.
type Session struct {
	ID        int64
	UserID    int64
	Title     string
	Provider  string
	CreatedAt time.Time
	UpdatedAt time.Time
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

const insertSession = `INSERT INTO ai_chat_sessions (user_id, title, provider) VALUES (?, ?, ?)`

// CreateSession inserts a new session row and returns its auto-increment id.
func (s *Store) CreateSession(ctx context.Context, userID int64, title, provider string) (int64, error) {
	res, err := s.db.ExecContext(ctx, insertSession, userID, title, provider)
	if err != nil {
		return 0, fmt.Errorf("chatstore: create session: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("chatstore: create session last-id: %w", err)
	}
	return id, nil
}

// Serialize creates on the owner row so the count and insert share one limit.
func (s *Store) CreateClientSession(ctx context.Context, userID int64, title, provider string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var owner int64
	if err := tx.QueryRowContext(ctx, "SELECT id FROM users WHERE id = ?"+store.ForUpdate(), userID).Scan(&owner); err != nil {
		return 0, err
	}
	var count int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ai_chat_sessions WHERE user_id = ?", owner).Scan(&count); err != nil {
		return 0, err
	}
	if count >= 100 {
		return 0, ErrSessionLimit
	}
	res, err := tx.ExecContext(ctx, insertSession, owner, title, provider)
	if err != nil {
		return 0, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, err
	}
	return id, tx.Commit()
}

// ClientSessionFull runs under the user's stream lease and reserves room for a reply.
func (s *Store) ClientSessionFull(ctx context.Context, userID, sessionID int64) (bool, error) {
	var count int
	err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM ai_chat_messages m
		JOIN ai_chat_sessions s ON s.id = m.session_id WHERE s.user_id = ? AND s.id = ?`, userID, sessionID).Scan(&count)
	return count >= 199, err
}

// AppendMessage inserts a message into a session owned by userID and returns
// its id. Ownership is re-checked inside the INSERT: a session id can be freed
// and reused by another user while a reply is still being generated, so an
// earlier check alone is not enough. Returns ErrNotFound on a foreign/missing id.
func (s *Store) AppendMessage(ctx context.Context, userID, sessionID int64, role, content string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("chatstore: begin append: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// Lock the session against pruning before inserting. Two messages can
	// share a timestamp, so only the INSERT's row count proves ownership.
	if _, err := tx.ExecContext(ctx, `UPDATE ai_chat_sessions SET updated_at = CURRENT_TIMESTAMP
		WHERE id = ? AND user_id = ?`, sessionID, userID); err != nil {
		return 0, fmt.Errorf("chatstore: update session activity: %w", err)
	}
	const q = `INSERT INTO ai_chat_messages (session_id, role, content)
		SELECT id, ?, ? FROM ai_chat_sessions WHERE id = ? AND user_id = ?`
	res, err := tx.ExecContext(ctx, q, role, content, sessionID, userID)
	if err != nil {
		return 0, fmt.Errorf("chatstore: append message: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return 0, fmt.Errorf("chatstore: append message affected: %w", err)
	} else if n == 0 {
		return 0, ErrNotFound
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("chatstore: append message last-id: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("chatstore: commit append: %w", err)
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

// GetSession returns the session header and its messages, oldest first. A
// limit > 0 returns only the newest limit messages, so a caller that replays
// a bounded window never loads the whole transcript; 0 returns all of them.
// Returns ErrNotFound if the session does not exist or belongs to a different user.
func (s *Store) GetSession(ctx context.Context, userID, sessionID int64, limit int) (Session, []Message, error) {
	return s.GetSessionBefore(ctx, userID, sessionID, limit, 0)
}

// GetSessionBefore is GetSession restricted to messages with id < beforeID
// (0 = no bound), so a viewer can page backwards through a long transcript.
func (s *Store) GetSessionBefore(ctx context.Context, userID, sessionID int64, limit int, beforeID int64) (Session, []Message, error) {
	const sq = `
		SELECT id, user_id, title, provider, created_at, updated_at
		FROM ai_chat_sessions
		WHERE id = ? AND user_id = ?`
	var sess Session
	err := s.db.QueryRowContext(ctx, sq, sessionID, userID).Scan(
		&sess.ID, &sess.UserID, &sess.Title, &sess.Provider,
		&sess.CreatedAt, &sess.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, nil, ErrNotFound
	}
	if err != nil {
		return Session{}, nil, fmt.Errorf("chatstore: get session: %w", err)
	}

	// Owner-bound again: the id may have been deleted and reused by another
	// user since the header read. Newest first so LIMIT keeps the tail; the
	// slice is reversed below. LIMIT -1 is no limit in SQLite but invalid in
	// MySQL, so an unbounded read uses a limit no transcript reaches.
	const mq = `
		SELECT m.id, m.session_id, m.role, m.content, m.created_at
		FROM ai_chat_messages m JOIN ai_chat_sessions s ON s.id = m.session_id
		WHERE m.session_id = ? AND s.user_id = ? AND (? = 0 OR m.id < ?)
		ORDER BY m.id DESC
		LIMIT ?`
	if limit <= 0 {
		limit = math.MaxInt32
	}
	rows, err := s.db.QueryContext(ctx, mq, sessionID, userID, beforeID, beforeID, limit)
	if err != nil {
		return Session{}, nil, fmt.Errorf("chatstore: get session messages: %w", err)
	}
	defer rows.Close()

	var msgs []Message
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Role, &m.Content, &m.CreatedAt); err != nil {
			return Session{}, nil, fmt.Errorf("chatstore: get session messages scan: %w", err)
		}
		msgs = append(msgs, m)
	}
	if err := rows.Err(); err != nil {
		return Session{}, nil, fmt.Errorf("chatstore: get session messages rows: %w", err)
	}
	slices.Reverse(msgs)
	return sess, msgs, nil
}

// UpdateTitle sets a session title, ownership-scoped. Used for the auto-title
// once a conversation has enough turns. Returns ErrNotFound on foreign/missing id.
func (s *Store) UpdateTitle(ctx context.Context, userID, sessionID int64, title string) error {
	const q = `UPDATE ai_chat_sessions SET title = ? WHERE id = ? AND user_id = ?`
	res, err := s.db.ExecContext(ctx, q, title, sessionID, userID)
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
