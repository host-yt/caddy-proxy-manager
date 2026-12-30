// Per-route quarantine for custom WAF directives a node's /load refused.
package routes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// wafFingerprint identifies one route's effective directive text, so an edited
// set gets another chance without an operator clearing the flag by hand.
func wafFingerprint(directives string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(directives)))
	return hex.EncodeToString(sum[:])
}

// wafCandidates lists the indices of routes carrying custom WAF directives -
// the only routes whose config can be held back without dropping the site.
func wafCandidates(built []caddyapi.Route) []int {
	var out []int
	for i := range built {
		if built[i].WAFEnabled && strings.TrimSpace(built[i].WAFDirectives) != "" {
			out = append(out, i)
		}
	}
	return out
}

// applyWAFQuarantine strips directives a node already refused, as long as they
// are still the exact text that was refused. Mutates built in place.
func (s *Service) applyWAFQuarantine(ctx context.Context, built []caddyapi.Route, ids []int64) {
	cand := wafCandidates(built)
	if s.DB == nil || len(cand) == 0 || len(ids) != len(built) {
		return
	}
	ph := make([]string, 0, len(cand))
	args := make([]any, 0, len(cand))
	for _, i := range cand {
		ph = append(ph, "?")
		args = append(args, ids[i])
	}
	// Retry old group decisions immediately and individual refusals after an hour.
	scope := `waf_quarantined_at IS NOT NULL AND id IN (` + strings.Join(ph, ",") + `)`
	expired := `(waf_quarantined_at <= ` + store.DateSub(1, "HOUR") + `
		OR COALESCE(waf_quarantine_reason,'') LIKE 'node refused the config and too many routes carry custom WAF directives%')`
	query := strings.Join([]string{
		`SELECT id, COALESCE(waf_quarantine_fingerprint,''), COALESCE(waf_quarantine_reason,''),`,
		expired, "FROM routes WHERE", scope,
	}, " ")
	rows, err := s.DB.QueryContext(ctx, query, args...)
	if err != nil {
		if s.Logger != nil {
			s.Logger.Warn("WAF quarantine state unreadable; directives emitted as stored", "err", err)
		}
		return
	}
	defer rows.Close()
	parked := map[int64][2]string{}
	var retry bool
	for rows.Next() {
		var id int64
		var fp, reason string
		var stale bool
		if err := rows.Scan(&id, &fp, &reason, &stale); err != nil {
			if s.Logger != nil {
				s.Logger.Warn("WAF quarantine scan failed", "err", err)
			}
			continue
		}
		if stale {
			retry = true
		} else {
			parked[id] = [2]string{fp, reason}
		}
	}
	if err := rows.Err(); err != nil && s.Logger != nil {
		s.Logger.Warn("WAF quarantine read failed", "err", err)
	}
	if retry {
		// Recheck expiry in the write so a concurrent refusal wins.
		update := strings.Join([]string{
			`UPDATE routes SET waf_quarantined_at = NULL, waf_quarantine_reason = NULL,
			        waf_quarantine_fingerprint = NULL WHERE`,
			scope, "AND", expired,
		}, " ")
		if _, err := s.DB.ExecContext(ctx, update, args...); err != nil && s.Logger != nil {
			s.Logger.Warn("WAF quarantine expiry failed", "err", err)
		}
	}
	if len(parked) == 0 {
		return
	}
	notes := map[int64]compileNote{}
	for _, i := range cand {
		p, ok := parked[ids[i]]
		if !ok || p[0] != wafFingerprint(built[i].WAFDirectives) {
			continue
		}
		built[i].WAFDirectives = ""
		notes[ids[i]] = compileNote{compileQuarantined, "custom WAF directives held back: " + p[1]}
	}
	if len(notes) > 0 {
		s.recordCompileNotes(ctx, nil, notes)
	}
}

// At four seconds per /load the original, baseline, three probes and a
// possible rollback take 24s of a 30s push. Also yield early on slow nodes.
const wafProbeLimit = 3

var errWAFProbePending = errors.New("WAF isolation pending another push")

// Prefix lengths in the ordered list of candidates. Zero Rejected means
// that removing a refused route invalidated the previous upper bound.
type wafProbeCursor struct {
	Digest   string
	Accepted int
	Rejected int
}

func (np *nodePush) wafDigest(cand []int) string {
	h := sha256.New()
	for _, i := range cand {
		_, _ = fmt.Fprintf(h, "%d:%s\n", np.routeIDs[i], wafFingerprint(np.built[i].WAFDirectives))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// A changed candidate set starts a fresh search. Unrelated edits can keep
// the bounds because the accepted prefix is reloaded with the new routes.
func (s *Service) wafCursor(ctx context.Context, nodeID int64, np *nodePush, cand []int) (wafProbeCursor, error) {
	start := wafProbeCursor{Rejected: len(cand)}
	if s.DB == nil {
		return start, nil
	}
	var seq int64
	var raw sql.NullString
	err := s.DB.QueryRowContext(ctx,
		`SELECT seq, waf_probe FROM node_push_pending WHERE node_id = ?`, nodeID).Scan(&seq, &raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return start, err
	}
	if seq != np.pendingSeq {
		return start, errors.New("push superseded before WAF probes")
	}
	var c wafProbeCursor
	if !raw.Valid || json.Unmarshal([]byte(raw.String), &c) != nil || c.Digest != np.wafDigest(cand) ||
		c.Accepted < 0 || c.Accepted >= len(cand) || c.Rejected <= c.Accepted || c.Rejected > len(cand) {
		return start, nil
	}
	return c, nil
}

// A failed probe can leave a live change even after the caller times out.
// An edit can advance seq while waiting for the publish lock. Only a newer
// publication (e.g. by an older replica without the lock) supersedes rollback.
func (s *Service) restoreWAFSnapshot(ctx context.Context, nodeID, seq int64, client *caddyapi.Client, previous []byte) error {
	if s.DB != nil {
		var pushedSeq int64
		err := s.DB.QueryRowContext(ctx,
			`SELECT pushed_seq FROM node_push_pending WHERE node_id = ?`, nodeID).Scan(&pushedSeq)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("check WAF rollback generation: %w", err)
		}
		if pushedSeq > seq {
			return errors.New("skipped WAF rollback after a newer successful push")
		}
	}
	if err := client.Load(ctx, json.RawMessage(previous)); err != nil {
		return fmt.Errorf("restore config after WAF probes: %w", err)
	}
	return nil
}

// isolateWAFFailure bisects the interval between a working prefix and a
// rejected prefix. Only an explicit single-route refusal can quarantine.
func (s *Service) isolateWAFFailure(ctx context.Context, nodeID int64, client *caddyapi.Client, np *nodePush, loadErr error) (*nodePush, error) {
	cand := wafCandidates(np.built)
	if !errors.Is(loadErr, caddyapi.ErrConfigRejected) || !np.settings.WAFModuleAvailable || len(cand) == 0 || len(np.routeIDs) != len(np.built) {
		return nil, loadErr
	}
	cursor, err := s.wafCursor(ctx, nodeID, np, cand)
	if err != nil {
		return nil, err
	}
	previous, err := client.GetRaw(ctx, "/config/")
	if err != nil {
		return nil, fmt.Errorf("snapshot before WAF probes: %w", err)
	}
	previous = bytes.TrimSpace(previous)
	if len(previous) == 0 || previous[0] != '{' || !json.Valid(previous) {
		return nil, errors.New("snapshot before WAF probes: invalid Caddy config")
	}
	rollback := func(cause error) error {
		cleanup := context.WithoutCancel(ctx)
		restore, cancel := context.WithTimeout(cleanup, 12*time.Second)
		err := s.restoreWAFSnapshot(restore, nodeID, np.pendingSeq, client, previous)
		cancel()
		if err != nil {
			cause = errors.Join(cause, err)
		}
		if s.DB == nil {
			return cause
		}
		// Re-arm even a marker already settled by another replica, or a
		// boot/drift push with no marker. Keep progress through concurrent
		// edits, but discard it if a newer generation already went live.
		retry, stop := context.WithTimeout(cleanup, 5*time.Second)
		defer stop()
		if err := s.markPushPending(retry, s.DB, nodeID); err != nil {
			return errors.Join(cause, fmt.Errorf("schedule WAF reconciliation: %w", err))
		}
		cursor.Digest = np.wafDigest(cand)
		if cursor.Rejected == 0 {
			cursor.Rejected = len(cand)
		}
		raw, _ := json.Marshal(cursor)
		if _, err := s.DB.ExecContext(retry,
			`UPDATE node_push_pending SET waf_probe = ? WHERE node_id = ? AND pushed_seq <= ? AND seq > pushed_seq`,
			string(raw), nodeID, np.pendingSeq); err != nil {
			return errors.Join(cause, fmt.Errorf("save WAF probe progress: %w", err))
		}
		return cause
	}
	base := slices.Clone(np.built)
	for _, i := range cand[cursor.Accepted:] {
		base[i].WAFDirectives = ""
	}
	// Revalidate saved progress before using it to isolate another refusal.
	probes := 0
	err = client.Load(ctx, np.render(base))
	if errors.Is(err, caddyapi.ErrConfigRejected) && cursor.Accepted > 0 {
		probes++
		for _, i := range cand[:cursor.Accepted] {
			base[i].WAFDirectives = ""
		}
		cursor = wafProbeCursor{Rejected: cursor.Accepted}
		err = client.Load(ctx, np.render(base))
	}
	if err != nil {
		if errors.Is(err, caddyapi.ErrConfigRejected) {
			return nil, err
		}
		return nil, rollback(err)
	}
	for ; cursor.Accepted < len(cand); probes++ {
		deadline, timed := ctx.Deadline()
		if probes >= wafProbeLimit || (probes > 0 && timed && time.Until(deadline) < 10*time.Second) {
			return nil, rollback(errWAFProbePending)
		}
		end := len(cand)
		if cursor.Rejected > cursor.Accepted {
			end = cursor.Accepted + max(1, (cursor.Rejected-cursor.Accepted)/2)
		}
		group := cand[cursor.Accepted:end]
		for _, i := range group {
			base[i].WAFDirectives = np.built[i].WAFDirectives
		}
		err := client.Load(ctx, np.render(base))
		if err == nil {
			cursor.Accepted = end
			if end == cursor.Rejected {
				cursor.Rejected = 0
			}
			continue
		}
		if !errors.Is(err, caddyapi.ErrConfigRejected) {
			return nil, rollback(err)
		}
		for _, i := range group {
			base[i].WAFDirectives = ""
		}
		if len(group) > 1 {
			cursor.Rejected = end
			continue
		}
		i := group[0]
		s.quarantineRouteWAF(ctx, np.routeIDs[i], np.built[i].WAFDirectives, err)
		cand = slices.Delete(cand, cursor.Accepted, end)
		cursor.Rejected = 0
	}
	return np.with(base), nil
}

// with returns the push snapshot for an already-loaded route set.
func (np *nodePush) with(built []caddyapi.Route) *nodePush {
	return &nodePush{cfg: np.render(built), built: built, routeIDs: np.routeIDs,
		apiURL: np.apiURL, settings: np.settings}
}

// quarantineRouteWAF parks one route's directives and records why, the same way
// an unsafe stream destination is parked.
func (s *Service) quarantineRouteWAF(ctx context.Context, routeID int64, directives string, cause error) {
	reason := cause.Error()
	if len(reason) > 255 {
		reason = reason[:255]
	}
	if s.DB != nil {
		if _, err := s.DB.ExecContext(ctx,
			`UPDATE routes SET waf_quarantined_at = `+store.Now()+`,
			        waf_quarantine_reason = ?, waf_quarantine_fingerprint = ? WHERE id = ?`,
			reason, wafFingerprint(directives), routeID); err != nil && s.Logger != nil {
			s.Logger.Error("WAF quarantine flag failed", "route_id", routeID, "err", err)
		}
		s.recordCompileNotes(ctx, nil, map[int64]compileNote{
			routeID: {compileQuarantined, "custom WAF directives held back: " + reason},
		})
	}
	if s.Logger != nil {
		s.Logger.Warn("route WAF directives quarantined: the node refused the config",
			"route_id", routeID, "reason", reason)
	}
	audit.Write(ctx, s.DB, s.Logger, nil, audit.Entry{
		ActorType: audit.ActorSystem,
		Action:    "route.waf_directives.quarantined",
		Entity:    "route",
		EntityID:  strconv.FormatInt(routeID, 10),
		Meta:      map[string]any{"reason": reason},
	})
}
