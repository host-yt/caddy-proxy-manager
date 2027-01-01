package alert

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/store"
)

// eventAlertFired is the webhook event type for fired alerts. Mirrors the
// "<noun>.<verb>" convention in internal/webhook; endpoint filters like
// "alert.*" or "*" match it.
const eventAlertFired = "alert.fired"

// dispatch records the alert in alert_log and fans out to webhook/mail/sms/
// Telegram unless the rule+label dedupe key is still within its cooldown window.
func (e *Evaluator) dispatch(ctx context.Context, db *sql.DB, cfg Config, a Alert) {
	key := dedupeKey(a)
	pending := key + pendingSuffix

	// Cooldown: suppress if the same dedupe key fired within the window.
	// COUNT, not MAX(fired_at): SQLite returns aggregates as text, which Go 1.27
	// no longer scans into time.Time, and a failed read must not bypass the cooldown.
	q := `SELECT COUNT(*) FROM alert_log WHERE dedupe_key = ? AND fired_at > (` + store.DateSubParam("SECOND") + `)`
	args := []any{key, cfg.CooldownSeconds}
	if a.once {
		q = `SELECT COUNT(*) FROM alert_log WHERE dedupe_key = ?
			OR (dedupe_key = ? AND fired_at > (` + store.DateSubParam("SECOND") + `))`
		args = []any{key, pending, cfg.CooldownSeconds}
	}
	var recent int
	if err := db.QueryRowContext(ctx, q, args...).Scan(&recent); err != nil {
		e.warn("alert cooldown check failed; not sending", "rule", a.RuleID, "err", err)
		return
	}
	if recent > 0 {
		return
	}

	// Log first so the row always lands even if a fanout channel fails.
	var err error
	if a.once {
		err = e.recordPending(ctx, db, a, pending)
	} else {
		err = e.record(ctx, db, a, key)
	}
	if err != nil {
		e.warn("alert log insert failed", "rule", a.RuleID, "err", err)
		return // do not fan out if we could not record - avoids un-deduped repeat
	}
	// Mark only once recorded, so a failed insert leaves the rule free to retry.
	if a.RuleID == "wg_key_not_fetched" {
		if _, err := db.ExecContext(ctx,
			//nolint:gosec // Now returns fixed SQL
			`UPDATE customer_wg_peer SET rotation_alert_sent_at=`+store.Now()+` WHERE id=?`, a.Labels["peer_id"]); err != nil {
			e.warn("wg rotation alert mark failed", "peer", a.Labels["peer_id"], "err", err)
		}
	}

	results := e.fanout(ctx, db, cfg, a)
	if a.once && !undelivered(results) {
		e.settle(ctx, db, a, pending, key)
	}
	for _, r := range results {
		if r.Status == StatusFailed || r.Reason != "" {
			e.warn("alert not delivered", "rule", a.RuleID, "channel", r.Channel, "status", r.Status, "reason", r.Reason)
		}
	}

	// Trigger automatic failover for node_offline alerts.
	if a.RuleID == "node_offline" {
		if nodeIDStr := a.Labels["node_id"]; nodeIDStr != "" {
			if id, err := strconv.ParseInt(nodeIDStr, 10, 64); err == nil {
				go e.tryAutoFailover(context.Background(), db, id)
			}
		}
	}
}

// pendingSuffix marks the alert_log row of a once-only alert that has not left
// the panel yet. The rule may send it again after the cooldown.
const pendingSuffix = "|pending"

// recordPending logs a once-only alert before sending. A retry reuses the row,
// so one alert stays one line in the log.
func (e *Evaluator) recordPending(ctx context.Context, db *sql.DB, a Alert, pending string) error {
	res, err := db.ExecContext(ctx, `UPDATE alert_log SET fired_at = `+store.Now()+` WHERE dedupe_key = ?`, pending) //nolint:gosec // Now returns fixed SQL
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	return e.record(ctx, db, a, pending)
}

// settle stops retries of a delivered alert. It must also run when ctx ended
// during the fanout, or a delivered alert would be sent again.
func (e *Evaluator) settle(ctx context.Context, db *sql.DB, a Alert, pending, key string) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if _, err := db.ExecContext(ctx, `UPDATE alert_log SET dedupe_key = ? WHERE dedupe_key = ?`, key, pending); err != nil {
		e.warn("alert delivery mark failed; it may be sent again", "rule", a.RuleID, "err", err)
	}
}

// undelivered reports that every configured channel failed.
func undelivered(results []ChannelResult) bool {
	failed := false
	for _, r := range results {
		switch r.Status {
		case StatusSent, StatusQueued:
			return false
		case StatusFailed:
			failed = true
		}
	}
	return failed
}

// record writes the alert_log row and counts the alert.
func (e *Evaluator) record(ctx context.Context, db *sql.DB, a Alert, key string) error {
	labelsJSON, _ := json.Marshal(a.Labels)
	if _, err := db.ExecContext(ctx,
		//nolint:gosec // Now returns fixed SQL
		`INSERT INTO alert_log (rule_id, severity, title, detail, labels_json, dedupe_key, fired_at)
		 VALUES (?, ?, ?, ?, ?, ?, `+store.Now()+`)`,
		a.RuleID, string(a.Severity), a.Title, a.Detail, string(labelsJSON), key); err != nil {
		return err
	}
	if e.Metrics != nil {
		e.Metrics.AlertFired(a.RuleID, string(a.Severity))
	}
	return nil
}

// resolveAdminEmail returns the configured override or the first active
// super_admin email from DB, "" when there is none.
func (e *Evaluator) resolveAdminEmail(ctx context.Context, db *sql.DB, cfg Config) (string, error) {
	if cfg.AdminEmail != "" {
		return cfg.AdminEmail, nil
	}
	var email string
	err := db.QueryRowContext(ctx,
		`SELECT email FROM users
		  WHERE role = 'super_admin' AND is_active = 1
		  ORDER BY id LIMIT 1`).Scan(&email)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return email, err
}

// TestFire sends a one-off alert now and reports what each channel did. It
// bypasses the cooldown and never triggers failover.
func (e *Evaluator) TestFire(ctx context.Context, a Alert) ([]ChannelResult, error) {
	var db *sql.DB
	if e.DB != nil {
		db = e.DB()
	}
	if db == nil {
		return nil, errors.New("database not connected")
	}
	ctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	cfg := e.mergedCfg(ctx, db)
	if err := e.record(ctx, db, a, dedupeKey(a)); err != nil {
		e.warn("alert log insert failed", "rule", a.RuleID, "err", err)
	}
	return e.fanout(ctx, db, cfg, a), nil
}

// pruneLog bounds table size by dropping rows past the retention window.
func (e *Evaluator) pruneLog(ctx context.Context, db *sql.DB) {
	_, _ = db.ExecContext(ctx,
		`DELETE FROM alert_log WHERE fired_at < (`+store.DateSubParam("DAY")+`)`,
		e.Cfg.RetentionDays)
}

// telegramText renders a for parse_mode=HTML. Title and detail can carry
// customer-chosen names (e.g. a stale tunnel's), so they are escaped.
func telegramText(a Alert) string {
	sev := "ℹ️"
	switch a.Severity {
	case SeverityWarning:
		sev = "⚠️"
	case SeverityCritical:
		sev = "🔴"
	}
	return fmt.Sprintf("%s <b>[HPG Alert]</b> %s\n%s", sev, html.EscapeString(a.Title), html.EscapeString(a.Detail))
}

// sendTelegram posts a message to a Telegram chat via the Bot API.
func sendTelegram(ctx context.Context, token, chatID, text string) error {
	// The leader ticker waits for fanout before it can evaluate the next alert.
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	endpoint := "https://api.telegram.org/bot" + token + "/sendMessage"
	body, _ := json.Marshal(map[string]string{
		"chat_id":    chatID,
		"text":       text,
		"parse_mode": "HTML",
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		// The parse error quotes the URL, which carries the bot token.
		return errors.New("telegram: invalid bot token")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// *url.Error embeds the request URL, which carries the bot token.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("telegram: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		var reply struct {
			Description string `json:"description"`
		}
		_ = json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&reply)
		if reply.Description != "" {
			return fmt.Errorf("telegram: HTTP %d: %s", resp.StatusCode, strings.ReplaceAll(reply.Description, token, "[redacted]"))
		}
		return fmt.Errorf("telegram: HTTP %d", resp.StatusCode)
	}
	return nil
}

// volatileLabels are measurements that change every tick; keying on them defeats the cooldown.
var volatileLabels = map[string]bool{"age_sec": true, "pct": true, "error_pct": true, "blocks": true}

// dedupeKey builds a stable string from rule_id + labels (sorted keys) so
// the cooldown is per-entity (e.g. "node_offline|node_id=3"), not fleet-wide.
func dedupeKey(a Alert) string {
	// WAF webhooks include the current host, but renaming a route must
	// not reset its cooldown.
	if a.RuleID == "waf_attack_surge" && a.Labels["route_id"] != "" {
		key := a.RuleID + "|route_id=" + a.Labels["route_id"]
		if a.routeBinding != "" {
			key += "|route_binding=" + a.routeBinding
		}
		return key
	}
	// Renaming the destination must not repeat an alert already sent.
	if a.RuleID == "backup_failed" {
		// SQLite reuses the id of a deleted job, so the id alone is not enough.
		return a.RuleID + "|job_id=" + a.Labels["job_id"] + "|created=" + a.jobCreated
	}
	keys := make([]string, 0, len(a.Labels))
	for k := range a.Labels {
		if !volatileLabels[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString(a.RuleID)
	for _, k := range keys {
		b.WriteByte('|')
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(a.Labels[k])
	}
	return b.String()
}
