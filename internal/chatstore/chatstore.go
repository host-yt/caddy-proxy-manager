// Package chatstore provides DB access for AI chat sessions and messages.
// All methods are ownership-scoped by user_id to prevent cross-user data leaks.
package chatstore

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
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
	const q = `INSERT INTO ai_chat_sessions (user_id, title, provider) VALUES (?, ?, ?)`
	res, err := s.db.ExecContext(ctx, q, userID, title, provider)
	if err != nil {
		return 0, fmt.Errorf("chatstore: create session: %w", err)
	}
	id, err := res.LastInsertId()
	if err != nil {
		return 0, fmt.Errorf("chatstore: create session last-id: %w", err)
	}
	return id, nil
}

// AppendMessage inserts a message into an existing session and returns its id.
// No ownership check here - callers must have verified session ownership first.
func (s *Store) AppendMessage(ctx context.Context, sessionID int64, role, content string) (int64, error) {
	const q = `INSERT INTO ai_chat_messages (session_id, role, content) VALUES (?, ?, ?)`
	res, err := s.db.ExecContext(ctx, q, sessionID, role, content)
	if err != nil {
		return 0, fmt.Errorf("chatstore: append message: %w", err)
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

// GetSession returns the session header without reading any message bodies.
// Returns ErrNotFound if the session does not exist or belongs to a different user.
func (s *Store) GetSession(ctx context.Context, userID, sessionID int64) (Session, error) {
	const q = `
		SELECT id, user_id, title, provider, created_at, updated_at
		FROM ai_chat_sessions
		WHERE id = ? AND user_id = ?`
	var sess Session
	err := s.db.QueryRowContext(ctx, q, sessionID, userID).Scan(
		&sess.ID, &sess.UserID, &sess.Title, &sess.Provider,
		&sess.CreatedAt, &sess.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	if err != nil {
		return Session{}, fmt.Errorf("chatstore: get session: %w", err)
	}
	return sess, nil
}

const (
	messagePageSize   = 40
	messageByteBudget = 2 * 1024 * 1024
)

// RecentMessages returns up to 40 prior messages for model replay.
func (s *Store) RecentMessages(ctx context.Context, userID, sessionID int64) ([]Message, error) {
	msgs, _, err := s.messagePage(ctx, userID, sessionID, 0, false)
	return msgs, err
}

// TranscriptPage returns a chronological page and a cursor for older messages.
// A zero beforeID starts at the latest message; a zero return cursor marks the end.
func (s *Store) TranscriptPage(ctx context.Context, userID, sessionID, beforeID int64) ([]Message, int64, error) {
	return s.messagePage(ctx, userID, sessionID, beforeID, true)
}

func (s *Store) messagePage(ctx context.Context, userID, sessionID, beforeID int64, transcript bool) ([]Message, int64, error) {
	// Select a small indexed window first, including one row of lookahead.
	// MariaDB can otherwise scan the global primary key to satisfy ORDER BY.
	// The index hint is a comment on SQLite. Compute the byte budget in SQL
	// before fetching any content into Go.
	// Transcripts may return one oversized stored message on its own so that
	// paging can still reach older messages. Replay has a strict byte ceiling.
	where := "m.session_id = ?"
	args := []any{sessionID}
	if beforeID != 0 {
		where += " AND m.id < ?"
		args = append(args, beforeID)
	}
	q := `
		WITH recent AS (
			SELECT m.id, OCTET_LENGTH(m.content) AS size_bytes
			FROM ai_chat_messages m /*! FORCE INDEX (idx_aichat_msg_session) */
			WHERE ` + where + ` AND EXISTS (
				SELECT 1 FROM ai_chat_sessions WHERE id = m.session_id AND user_id = ?
			)
			ORDER BY m.id DESC LIMIT ?
		), budget AS (
			SELECT id, ROW_NUMBER() OVER (ORDER BY id DESC) AS row_num,
				SUM(size_bytes) OVER (ORDER BY id DESC ROWS UNBOUNDED PRECEDING) AS total_bytes,
				COUNT(*) OVER () AS candidates
			FROM recent
		)
		SELECT m.id, m.session_id, m.role, m.content, m.created_at, b.candidates
		FROM budget b JOIN ai_chat_messages m ON m.id = b.id
		WHERE b.row_num <= ? AND (b.total_bytes <= ? OR (b.row_num = 1 AND ?))
		ORDER BY m.id DESC`
	args = append(args, userID, messagePageSize+1, messagePageSize, messageByteBudget, transcript)
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, 0, fmt.Errorf("chatstore: get message page: %w", err)
	}
	defer rows.Close()

	var msgs []Message
	var candidates int
	for rows.Next() {
		var m Message
		if err := rows.Scan(&m.ID, &m.SessionID, &m.Role, &m.Content, &m.CreatedAt, &candidates); err != nil {
			return nil, 0, fmt.Errorf("chatstore: scan message page: %w", err)
		}
		msgs = append(msgs, m)
	}
	if err := rows.Err(); err != nil {
		return nil, 0, fmt.Errorf("chatstore: read message page: %w", err)
	}
	slices.Reverse(msgs)
	var next int64
	if candidates > len(msgs) {
		next = msgs[0].ID
	}
	return msgs, next, nil
}

// AutoTitleSource returns the first user message once the session has at least
// minMessages messages. It does not load the transcript to count messages.
func (s *Store) AutoTitleSource(ctx context.Context, userID, sessionID int64, minMessages int) (string, error) {
	const q = `
		SELECT content FROM ai_chat_messages /*! FORCE INDEX (idx_aichat_msg_session) */
		WHERE session_id = ? AND role = 'user'
			AND EXISTS (SELECT 1 FROM ai_chat_sessions WHERE id = ? AND user_id = ?)
			AND EXISTS (SELECT 1 FROM ai_chat_messages WHERE session_id = ? ORDER BY id LIMIT 1 OFFSET ?)
		ORDER BY id LIMIT 1`
	var content string
	err := s.db.QueryRowContext(ctx, q, sessionID, sessionID, userID, sessionID, minMessages-1).Scan(&content)
	return content, err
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
