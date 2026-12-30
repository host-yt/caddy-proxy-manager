package routes

import (
	"context"
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// Durable push markers (node_push_pending). Pushes are full-config and
// idempotent, so "node X needs a push" is the whole outbox: one row per node.

const (
	pendingBackoffBase = 30 * time.Second
	pendingBackoffCap  = 15 * time.Minute
	// pendingGrace exceeds the 30s push timeout, so a fresh marker is only due if its push never finished.
	pendingGrace = 45 * time.Second
)

type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func outboxNow() time.Time { return time.Now().UTC().Truncate(time.Second) }

// markPushPending upserts the marker for each node. Pass the write's tx so the
// marker commits (or rolls back) with the change itself.
func (s *Service) markPushPending(ctx context.Context, ex execer, nodeIDs ...int64) error {
	// Due only after the fast path had its chance: the drain is for crashes and
	// failures, and racing another replica's debounced push could land an older /load last.
	q := `INSERT INTO node_push_pending (node_id, seq, requested_at, next_attempt_at) VALUES (?, 1, ?, ?) `
	if store.Driver() == "sqlite3" {
		q += `ON CONFLICT(node_id) DO UPDATE SET seq=seq+1, requested_at=excluded.requested_at, next_attempt_at=excluded.next_attempt_at`
	} else {
		q += `ON DUPLICATE KEY UPDATE seq=seq+1, requested_at=VALUES(requested_at), next_attempt_at=VALUES(next_attempt_at)`
	}
	now := outboxNow()
	due := now.Add(time.Duration(s.PushDebounceMs)*time.Millisecond + pendingGrace)
	// Ascending order: concurrent transactions lock marker rows in the same order (no 1213).
	ids := append([]int64(nil), nodeIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for i, id := range ids {
		if id == 0 || (i > 0 && id == ids[i-1]) {
			continue
		}
		if _, err := ex.ExecContext(ctx, q, id, now, due); err != nil {
			return err
		}
	}
	return nil
}

// HoldTunnelIPs ties address reuse to the first full push that includes the
// peer deletion. The marker, holds and deletion must commit together.
func (s *Service) HoldTunnelIPs(ctx context.Context, tx *sql.Tx, nodeID int64, ips []string) error {
	if err := s.markPushPending(ctx, tx, nodeID); err != nil {
		return err
	}
	// Collect released addresses here so ordinary config pushes need no extra writes.
	if _, err := tx.ExecContext(ctx, `DELETE FROM customer_wg_ip_hold
		WHERE node_id=? AND release_seq <= (SELECT pushed_seq FROM node_push_pending WHERE node_id=?)`,
		nodeID, nodeID); err != nil {
		return err
	}
	for _, ip := range ips {
		if _, err := tx.ExecContext(ctx, `INSERT INTO customer_wg_ip_hold (node_id, assigned_ip, release_seq)
			SELECT node_id, ?, seq FROM node_push_pending WHERE node_id=?`, ip, nodeID); err != nil {
			return err
		}
	}
	return nil
}

// pendingSeq reads the marker's seq before a snapshot is built; 0 = none.
func (s *Service) pendingSeq(ctx context.Context, nodeID int64) int64 {
	var seq int64
	if err := s.DB.QueryRowContext(ctx,
		`SELECT seq FROM node_push_pending WHERE node_id = ?`, nodeID).Scan(&seq); err != nil && !errors.Is(err, sql.ErrNoRows) && s.Logger != nil {
		s.Logger.Warn("push marker read failed", "node_id", nodeID, "err", err)
	}
	return seq
}

// retainPinRetry acknowledges the loaded snapshot (releasing its tunnel IPs)
// and atomically requests a separate DNS retry. Return only a sequence we
// own so the generation loop still detects concurrent requests.
func (s *Service) retainPinRetry(ctx context.Context, nodeID, seq int64, cause error) int64 {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	now := outboxNow()
	due := now.Add(pendingBackoffBase)
	var result sql.Result
	var err error
	if seq == 0 {
		result, err = s.DB.ExecContext(ctx, store.InsertOrIgnore()+
			` INTO node_push_pending (node_id, seq, requested_at, next_attempt_at) VALUES (?, 1, ?, ?)`, nodeID, now, due)
	} else {
		result, err = s.DB.ExecContext(ctx,
			`UPDATE node_push_pending SET pushed_seq = ?, seq = seq + 1, waf_probe = NULL,
			        requested_at = ?, next_attempt_at = ?
			  WHERE node_id = ? AND seq = ?`, seq, now, due, nodeID, seq)
	}
	if err == nil {
		var changed int64
		changed, err = result.RowsAffected()
		if err == nil && changed == 1 {
			s.settlePending(ctx, nodeID, seq+1, cause)
			return seq + 1
		}
		if err == nil && seq != 0 {
			// A newer request already guarantees a rebuild. Leave its
			// deadline, backoff and WAF continuation untouched.
			_, err = s.DB.ExecContext(ctx,
				`UPDATE node_push_pending SET pushed_seq = ?
				  WHERE node_id = ? AND seq > ? AND pushed_seq < ?`, seq, nodeID, seq, seq)
		}
	}
	if err != nil && s.Logger != nil {
		s.Logger.Warn("DNS retry marker not written", "node_id", nodeID, "err", err)
	}
	return seq
}

// settlePending records that the snapshot built at seq is live (pushed_seq only
// moves forward), or backs the next drain attempt off when the push failed.
func (s *Service) settlePending(ctx context.Context, nodeID, seq int64, pushErr error) {
	// Sequences start at 1. A push cancelled before reading its marker has
	// nothing to settle and must not reopen the DB under a detached context.
	if s.DB == nil || seq == 0 {
		return
	}
	// A push timeout still needs to record backoff for its own snapshot.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	defer cancel()
	var err error
	if pushErr == nil {
		_, err = s.DB.ExecContext(ctx,
			`UPDATE node_push_pending SET pushed_seq = ?, attempts = 0, last_error = NULL,
			        waf_probe = CASE WHEN seq = ? THEN NULL ELSE waf_probe END
			  WHERE node_id = ? AND pushed_seq < ?`, seq, seq, nodeID, seq)
	} else {
		var attempts int
		if s.DB.QueryRowContext(ctx,
			`SELECT attempts FROM node_push_pending WHERE node_id = ? AND seq = ? AND seq > pushed_seq`, nodeID, seq).Scan(&attempts) != nil {
			return // nothing pending: the caller (drift, boot push) retries on its own
		}
		attempts++
		backoff := pendingBackoffCap
		if attempts < 10 && pendingBackoffBase<<(attempts-1) < pendingBackoffCap {
			backoff = pendingBackoffBase << (attempts - 1)
		}
		msg := pushErr.Error()
		if len(msg) > maxApplyErrLen {
			msg = strings.ToValidUTF8(msg[:maxApplyErrLen], "")
		}
		_, err = s.DB.ExecContext(ctx,
			`UPDATE node_push_pending SET attempts = ?, last_error = ?, next_attempt_at = ?
			  WHERE node_id = ? AND seq = ? AND seq > pushed_seq AND attempts = ?`,
			attempts, msg, outboxNow().Add(backoff), nodeID, seq, attempts-1)
	}
	if err != nil && s.Logger != nil {
		s.Logger.Warn("push marker not settled", "node_id", nodeID, "err", err)
	}
}

// DrainPendingPushes pushes every enabled node whose marker is due. Leader
// only: a follower draining would double every push.
func (s *Service) DrainPendingPushes(ctx context.Context) {
	if s.DB == nil || (s.IsLeader != nil && !s.IsLeader()) {
		return
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT p.node_id FROM node_push_pending p JOIN caddy_nodes n ON n.id = p.node_id
		  WHERE `+store.NodeLive("n")+` AND n.is_draining = 0 AND p.seq > p.pushed_seq AND p.next_attempt_at <= ?`, outboxNow())
	if err != nil {
		s.Logger.Warn("push drain: list markers", "err", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return
	}
	s.pushNodesConcurrent(ctx, ids, "pending push drain")
	if s.AfterPush != nil {
		s.AfterPush(ctx)
	}
}

// DropPushMarker removes a deleted node's marker. Explicit so a reused node id
// never inherits it even where the CASCADE is not enforced.
func DropPushMarker(ctx context.Context, ex execer, nodeID int64) {
	_, _ = ex.ExecContext(ctx, `DELETE FROM node_push_pending WHERE node_id = ?`, nodeID)
}
