package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
)

// AllAuditRows as AuditErasure.Through sets no upper bound.
const AllAuditRows int64 = math.MaxInt64

const (
	erasedDomain     = "@hpg.invalid"
	auditEraseWindow = 5000
	// Signed by the impersonating admin, so the address is somebody else's.
	notImpersonated = `(meta IS NULL OR INSTR(CAST(meta AS CHAR), '"impersonated_user_id"') = 0)`
)

// ErasedEmail stands in for the address of an erased user.
func ErasedEmail(userID int64) string {
	return fmt.Sprintf("deleted-user-%d%s", userID, erasedDomain)
}

// AuditErasure is one person whose identity leaves audit_log.
type AuditErasure struct {
	UserID   int64
	ClientID int64 // 0 without a client record
	Email    string
	Linked   []string // other sign-in addresses of the same person
	// Through is the last audit row that can be about this person: user ids
	// (SQLite) and addresses can be given to somebody else later.
	Through int64
}

type auditQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type auditAddr struct {
	raw, mask string
	through   int64
	free      bool // nobody uses the address now, so later rows are masked too
}

type auditEraser struct {
	list           []AuditErasure
	users, clients map[int64][]AuditErasure
	addrs          map[string][]auditAddr // by lowercased address, oldest first
}

type auditMetaRow struct {
	id, userID                     int64
	action, entity, entityID, meta string
}

// AuditPrescan holds rows found before the transaction, so that reading a large
// log does not block other writers.
type AuditPrescan struct {
	ids     []int64
	through int64
	addrs   map[string][]auditAddr
}

// PrescanAudit finds the rows EraseAudit will have to rewrite.
func PrescanAudit(ctx context.Context, db *sql.DB, e AuditErasure) (*AuditPrescan, error) {
	er, err := newAuditEraser(ctx, db, []AuditErasure{e}, false)
	if err != nil {
		return nil, err
	}
	pre := &AuditPrescan{addrs: er.addrs}
	pre.through, err = auditWindows(ctx, db, 0, func(lo, hi int64) error {
		rows, err := auditMetaRows(ctx, db, "id BETWEEN ? AND ?", lo, hi)
		for _, r := range rows {
			if _, changed := er.maskMeta(r); changed {
				pre.ids = append(pre.ids, r.id)
			}
		}
		return err
	})
	return pre, err
}

// EraseAudit masks the addresses and drops the client IPs of erased people in
// audit_log, whoever wrote the rows. pre may be nil. Call it after users and
// oauth_identities no longer hold the addresses: one that is still there is
// taken to belong to somebody else.
func EraseAudit(ctx context.Context, tx *sql.Tx, list []AuditErasure, pre *AuditPrescan) error {
	er, err := newAuditEraser(ctx, tx, list, true)
	if err != nil {
		return err
	}
	if err := er.maskEntityIDs(ctx, tx); err != nil {
		return err
	}
	var after int64
	if pre != nil && er.coveredBy(pre) {
		after = pre.through
		for _, id := range pre.ids {
			if err := er.rewriteMeta(ctx, tx, "id = ?", id); err != nil {
				return err
			}
		}
	}
	_, err = auditWindows(ctx, tx, after, func(lo, hi int64) error {
		return er.rewriteMeta(ctx, tx, "id BETWEEN ? AND ?", lo, hi)
	})
	return err
}

func newAuditEraser(ctx context.Context, q auditQuerier, list []AuditErasure, checkHeld bool) (*auditEraser, error) {
	er := &auditEraser{
		list: slices.Clone(list), users: map[int64][]AuditErasure{},
		clients: map[int64][]AuditErasure{}, addrs: map[string][]auditAddr{},
	}
	slices.SortStableFunc(er.list, func(a, b AuditErasure) int {
		switch {
		case a.Through < b.Through:
			return -1
		case a.Through > b.Through:
			return 1
		}
		return 0
	})
	for _, e := range er.list {
		er.users[e.UserID] = append(er.users[e.UserID], e)
		if e.ClientID != 0 {
			er.clients[e.ClientID] = append(er.clients[e.ClientID], e)
		}
		logged, err := loggedAddresses(ctx, q, e)
		if err != nil {
			return nil, err
		}
		for i, addr := range slices.Concat([]string{e.Email}, e.Linked, logged) {
			key, mask := strings.ToLower(addr), ErasedEmail(e.UserID)
			// A pre-masked "j***@example.com" can stand for several people.
			if !strings.Contains(key, "@") || strings.Contains(key, "*") || strings.HasSuffix(key, erasedDomain) ||
				slices.ContainsFunc(er.addrs[key], func(a auditAddr) bool { return a.mask == mask && a.through == e.Through }) {
				continue
			}
			free := true
			if checkHeld {
				if free, err = addressFree(ctx, q, addr); err != nil {
					return nil, err
				}
			}
			if i > 0 && !free {
				continue
			}
			er.addrs[key] = append(er.addrs[key], auditAddr{raw: addr, mask: mask, through: e.Through, free: free})
		}
	}
	return er, nil
}

// loggedAddresses returns what the person signed in with or linked earlier.
func loggedAddresses(ctx context.Context, q auditQuerier, e AuditErasure) ([]string, error) {
	//nolint:gosec // constant condition
	out, err := auditStrings(ctx, q, `SELECT DISTINCT entity_id FROM audit_log
		WHERE user_id = ? AND id <= ? AND entity IN ('auth', 'user') AND entity_id LIKE '%@%' AND `+notImpersonated, e.UserID, e.Through)
	if err != nil {
		return nil, err
	}
	//nolint:gosec // constant condition
	metas, err := auditStrings(ctx, q, `SELECT CAST(meta AS CHAR) FROM audit_log
		WHERE user_id = ? AND id <= ? AND meta IS NOT NULL AND `+notImpersonated+`
		AND action IN ('oauth.link', 'oauth.unlink', 'oauth.user.provisioned', 'oidc.user.provisioned')`, e.UserID, e.Through)
	if err != nil {
		return nil, err
	}
	for _, raw := range metas {
		var m struct {
			Email string `json:"email"`
		}
		if json.Unmarshal([]byte(raw), &m) == nil {
			out = append(out, m.Email)
		}
	}
	return out, nil
}

func auditStrings(ctx context.Context, q auditQuerier, query string, args ...any) ([]string, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func addressFree(ctx context.Context, q auditQuerier, addr string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT (SELECT COUNT(*) FROM users WHERE LOWER(email) = LOWER(?)) +
		(SELECT COUNT(*) FROM oauth_identities WHERE LOWER(email) = LOWER(?))`, addr, addr).Scan(&n)
	return n == 0, err
}

func (er *auditEraser) coveredBy(pre *AuditPrescan) bool {
	for addr := range er.addrs {
		if _, ok := pre.addrs[addr]; !ok {
			return false
		}
	}
	return true
}

func (er *auditEraser) maskEntityIDs(ctx context.Context, tx *sql.Tx) error {
	for _, e := range er.list {
		//nolint:gosec // constant condition
		if _, err := tx.ExecContext(ctx, `UPDATE audit_log SET entity_id = ?
			WHERE user_id = ? AND id <= ? AND entity IN ('auth', 'user') AND entity_id LIKE '%@%' AND `+notImpersonated,
			ErasedEmail(e.UserID), e.UserID, e.Through); err != nil {
			return err
		}
	}
	// Refused sign-ins name no user. Once labelled with the account they must
	// not keep an IP; rows with a user carry that user's own.
	mask := func(a auditAddr, through int64) error {
		_, err := tx.ExecContext(ctx, `UPDATE audit_log SET
			ip = CASE WHEN user_id IS NULL THEN NULL ELSE ip END,
			user_agent = CASE WHEN user_id IS NULL THEN NULL ELSE user_agent END,
			entity_id = ?
			WHERE entity IN ('auth', 'user') AND entity_id IN (?, ?) AND id <= ?`,
			a.mask, a.raw, strings.ToLower(a.raw), through)
		return err
	}
	for _, addrs := range er.addrs {
		for _, a := range addrs {
			if err := mask(a, a.through); err != nil {
				return err
			}
		}
		if last := addrs[len(addrs)-1]; last.free {
			if err := mask(last, AllAuditRows); err != nil {
				return err
			}
		}
	}
	return nil
}

func auditWindows(ctx context.Context, q auditQuerier, after int64, fn func(lo, hi int64) error) (int64, error) {
	var lo, last int64
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(MIN(id), 0), COALESCE(MAX(id), 0) FROM audit_log WHERE id > ?",
		after).Scan(&lo, &last); err != nil {
		return 0, err
	}
	for ; lo > 0 && lo <= last; lo += auditEraseWindow {
		if err := fn(lo, min(lo+auditEraseWindow-1, last)); err != nil {
			return 0, err
		}
	}
	return max(after, last), nil
}

func auditMetaRows(ctx context.Context, q auditQuerier, where string, args ...any) ([]auditMetaRow, error) {
	//nolint:gosec // where is a constant of this file
	rows, err := q.QueryContext(ctx, `SELECT id, COALESCE(user_id, 0), action, entity, COALESCE(entity_id, ''), CAST(meta AS CHAR)
		FROM audit_log WHERE `+where+` AND meta IS NOT NULL
		AND (INSTR(CAST(meta AS CHAR), '@') > 0 OR INSTR(CAST(meta AS CHAR), '"ip"') > 0)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auditMetaRow
	for rows.Next() {
		var r auditMetaRow
		if err := rows.Scan(&r.id, &r.userID, &r.action, &r.entity, &r.entityID, &r.meta); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (er *auditEraser) rewriteMeta(ctx context.Context, tx *sql.Tx, where string, args ...any) error {
	rows, err := auditMetaRows(ctx, tx, where, args...)
	if err != nil {
		return err
	}
	for _, r := range rows {
		if meta, changed := er.maskMeta(r); changed {
			if _, err := tx.ExecContext(ctx, "UPDATE audit_log SET meta = ? WHERE id = ?", meta, r.id); err != nil {
				return err
			}
		}
	}
	return nil
}

// maskMeta returns the new meta value, nil for NULL.
func (er *auditEraser) maskMeta(r auditMetaRow) (any, bool) {
	dec := json.NewDecoder(strings.NewReader(r.meta))
	dec.UseNumber() // float64 would round large ids
	var v any
	if dec.Decode(&v) != nil {
		// Cannot be edited safely, and must not block the erasure.
		lower := strings.ToLower(r.meta)
		for addr := range er.addrs {
			if strings.Contains(lower, addr) && er.maskFor(addr, r.id) != "" {
				return nil, true
			}
		}
		return nil, false
	}
	changed := false
	if m, ok := v.(map[string]any); ok {
		changed = er.maskKeys(m, r)
	}
	// Only whole strings: a longer one may be another person's address.
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case string:
			if mask := er.maskFor(t, r.id); mask != "" {
				changed = true
				return mask
			}
		case []any:
			for i := range t {
				t[i] = walk(t[i])
			}
		case map[string]any:
			for k := range t {
				t[k] = walk(t[k])
			}
		}
		return v
	}
	v = walk(v)
	if !changed {
		return nil, false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, true // unreachable for decoded JSON
	}
	return string(b), true
}

// maskKeys handles addresses we do not know: what matters is who the row is about.
func (er *auditEraser) maskKeys(m map[string]any, r auditMetaRow) bool {
	changed := false
	mask := func(key string, e *AuditErasure) {
		if s, _ := m[key].(string); e != nil && strings.Contains(s, "@") && s != ErasedEmail(e.UserID) {
			m[key], changed = ErasedEmail(e.UserID), true
		}
	}
	about := er.subject(r)
	mask("email", about)
	if n, ok := m["impersonated_user_id"].(json.Number); ok {
		id, _ := n.Int64()
		mask("impersonated_email", erasureAt(er.users[id], r.id))
	} else {
		mask("impersonated_email", about)
	}
	// Elsewhere "ip" is a backend or tunnel address.
	if _, ok := m["ip"]; ok && (r.entity == "auth" || r.entity == "user") && erasureAt(er.users[r.userID], r.id) != nil {
		delete(m, "ip")
		changed = true
	}
	return changed
}

// subject returns the erased person the row is about.
func (er *auditEraser) subject(r auditMetaRow) *AuditErasure {
	id, err := strconv.ParseInt(r.entityID, 10, 64)
	if err != nil {
		return nil
	}
	switch {
	case r.entity == "user", r.action == "client.create": // logs the user id
		return erasureAt(er.users[id], r.id)
	case r.action == "client.update", r.action == "fossbilling.client.create":
		return erasureAt(er.clients[id], r.id)
	}
	return nil
}

func erasureAt(list []AuditErasure, rowID int64) *AuditErasure {
	for i := range list {
		if rowID <= list[i].Through {
			return &list[i]
		}
	}
	return nil
}

func (er *auditEraser) maskFor(addr string, rowID int64) string {
	list := er.addrs[strings.ToLower(addr)]
	for _, a := range list {
		if rowID <= a.through {
			return a.mask
		}
	}
	if len(list) > 0 && list[len(list)-1].free {
		return list[len(list)-1].mask
	}
	return ""
}
