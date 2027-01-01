package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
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
	auditRowColumns  = `id, COALESCE(user_id, 0), action, entity, COALESCE(entity_id, ''), COALESCE(CAST(meta AS CHAR), '')`
)

// ErasedEmail stands in for the address of an erased user.
func ErasedEmail(userID int64) string {
	return fmt.Sprintf("deleted-user-%d%s", userID, erasedDomain)
}

// AuditErasure is one person whose identity leaves audit_log. User ids, client
// ids (SQLite) and addresses can belong to different people over time, so an id
// counts only between From and Through.
type AuditErasure struct {
	UserID     int64
	ClientID   int64 // 0 without a client record
	Email      string
	Linked     []string // other sign-in addresses of the same person
	From       int64    // first audit row of the account
	ClientFrom int64    // first audit row of the client record
	Through    int64    // last audit row that can be about this person
	reused     bool     // the account row is gone or is somebody else's
}

type auditQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// BoundByAccount sets From and ClientFrom from the creation times of the
// account and its client record.
func (e *AuditErasure) BoundByAccount(ctx context.Context, q auditQuerier) (err error) {
	if e.From, err = firstAuditRow(ctx, q, "users", e.UserID, e.Email); err == nil && e.ClientID != 0 {
		e.ClientFrom, err = firstAuditRow(ctx, q, "clients", e.ClientID, e.Email)
	}
	return err
}

// firstAuditRow returns the first row after the second the record was created
// in. Rows of that second can belong to a previous owner of the id, so they
// count only from the entry that records the creation, and only when it names
// the account's address and nothing was deleted after it: not every way to
// create an account logs the user id.
func firstAuditRow(ctx context.Context, q auditQuerier, table string, id int64, email string) (int64, error) {
	var first int64
	created := "(SELECT created_at FROM " + table + " WHERE id = ?)"
	//nolint:gosec // table is a constant of the caller
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(MAX(id), 0) + 1 FROM audit_log WHERE created_at <= "+created, id).Scan(&first); err != nil {
		return 0, err
	}
	rows, err := auditRows(ctx, q, "created_at = "+created+" ORDER BY id DESC", id)
	for _, r := range rows {
		if r.action == "user.delete" || r.action == "client.delete" {
			break
		}
		if r.creates(table == "clients", id) {
			if r.names(table == "clients", id, email) {
				first = min(first, r.id)
			}
			break
		}
	}
	return first, err
}

type auditRow struct {
	id, userID                     int64
	action, entity, entityID, meta string
	doc                            any
	fields                         map[string]any // doc, when it is an object
	broken                         bool           // meta is not JSON (possible on SQLite)
}

func (r *auditRow) parse() {
	if r.meta == "" {
		return
	}
	dec := json.NewDecoder(strings.NewReader(r.meta))
	dec.UseNumber() // float64 would round large ids
	if dec.Decode(&r.doc) != nil || !errors.Is(dec.Decode(new(any)), io.EOF) {
		r.broken = true
		return
	}
	r.fields, _ = r.doc.(map[string]any)
}

func (r *auditRow) impersonated() bool {
	_, ok := r.fields["impersonated_user_id"]
	return ok || (r.broken && strings.Contains(r.meta, "impersonated_user_id"))
}

// actor is the account the row was written for: 0 for none, -1 when unreadable.
// An impersonating admin signs the row, but acts as somebody else.
func (r *auditRow) actor() int64 {
	if !r.impersonated() {
		return r.userID
	}
	if n, ok := r.fields["impersonated_user_id"].(json.Number); ok {
		if id, err := n.Int64(); err == nil && id > 0 {
			return id
		}
	}
	return -1
}

func (r *auditRow) signIn() bool { return r.entity == "auth" || r.entity == "user" }

// subject returns the user or client record the row is about, 0 for none.
func (r *auditRow) subject() (id int64, client bool) {
	switch {
	case r.entity == "user", r.action == "client.create": // logs the user id
	case r.action == "client.update", r.action == "fossbilling.client.create":
		client = true
	default:
		return 0, false
	}
	id, err := strconv.ParseInt(r.entityID, 10, 64)
	if err != nil {
		return 0, false
	}
	return id, client
}

func (r *auditRow) creates(client bool, id int64) bool {
	subject, isClient := r.subject()
	switch r.action {
	case "auth.register":
		return !client && r.actor() == id
	case "user.create", "client.create", "oauth.user.provisioned", "oidc.user.provisioned":
		return !client && subject == id
	case "fossbilling.client.create":
		return client && isClient && subject == id
	}
	return false
}

// auditHolder is an address the row ties to a user or client record. Key is the
// meta field holding it, "" for entity_id.
type auditHolder struct {
	id     int64
	client bool
	key    string
	addr   string
}

func (r *auditRow) holders() []auditHolder {
	var out []auditHolder
	add := func(id int64, client bool, key string) {
		addr := r.entityID
		if key != "" {
			addr, _ = r.fields[key].(string)
		}
		if id != 0 && strings.Contains(addr, "@") {
			out = append(out, auditHolder{id, client, key, addr})
		}
	}
	actor := r.actor()
	if r.signIn() {
		add(actor, false, "")
	}
	switch r.action {
	case "oauth.link", "oauth.unlink", "portal.access.deny":
		add(actor, false, "email")
	default:
		if r.entity == "auth" {
			add(actor, false, "email")
		}
	}
	id, client := r.subject()
	add(id, client, "email")
	add(id, client, "original_email")
	if r.impersonated() {
		id, client = actor, false
	}
	add(id, client, "impersonated_email")
	return out
}

// names reports whether the row ties the record to this address.
func (r *auditRow) names(client bool, id int64, email string) bool {
	email = strings.ToLower(email)
	return slices.ContainsFunc(r.holders(), func(h auditHolder) bool {
		return h.id == id && h.client == client && strings.ToLower(h.addr) == email
	})
}

func auditRows(ctx context.Context, q auditQuerier, where string, args ...any) ([]*auditRow, error) {
	//nolint:gosec // where is built from constants of this package
	rows, err := q.QueryContext(ctx, "SELECT "+auditRowColumns+" FROM audit_log WHERE "+where, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*auditRow
	for rows.Next() {
		r := &auditRow{}
		if err := rows.Scan(&r.id, &r.userID, &r.action, &r.entity, &r.entityID, &r.meta); err != nil {
			return nil, err
		}
		r.parse()
		out = append(out, r)
	}
	return out, rows.Err()
}

// scanAudit visits every row after the given id that can hold an address, a
// client IP or API key details, and returns the last id of the log.
func scanAudit(ctx context.Context, q auditQuerier, after int64, fn func(*auditRow)) (int64, error) {
	var lo, last int64
	if err := q.QueryRowContext(ctx, "SELECT COALESCE(MIN(id), 0), COALESCE(MAX(id), 0) FROM audit_log WHERE id > ?",
		after).Scan(&lo, &last); err != nil {
		return 0, err
	}
	for ; lo > 0 && lo <= last; lo += auditEraseWindow {
		rows, err := auditRows(ctx, q, `id BETWEEN ? AND ? AND (INSTR(entity_id, '@') > 0
			OR INSTR(CAST(meta AS CHAR), '@') > 0 OR INSTR(CAST(meta AS CHAR), '"ip"') > 0
			OR (entity = 'api_key' AND meta IS NOT NULL))`, lo, min(lo+auditEraseWindow-1, last))
		if err != nil {
			return 0, err
		}
		for _, r := range rows {
			fn(r)
		}
	}
	return max(after, last), nil
}

// auditOwner is who held an address: an erasure (index + 1), or any other user
// or client record.
type auditOwner struct {
	erasure int
	client  bool
	id      int64
}

type auditRange struct{ first, last int64 }

type auditSpan struct {
	auditRange
	erasure int
}

type auditEraser struct {
	list []AuditErasure
	// held has the rows that prove who used an address, by lowercased address.
	// Compared in Go: the databases disagree about case and accents.
	held map[string]map[auditOwner]auditRange
	// spans has the rows in which an address can only mean the erased person.
	spans map[string][]auditSpan
}

func newAuditEraser(list []AuditErasure) *auditEraser {
	er := &auditEraser{list: list, held: map[string]map[auditOwner]auditRange{}}
	for i, e := range list {
		for _, addr := range append([]string{e.Email}, e.Linked...) {
			er.saw(addr, auditOwner{erasure: i + 1}, e.Through)
		}
	}
	return er
}

func (er *auditEraser) saw(addr string, by auditOwner, rowID int64) {
	key := strings.ToLower(addr)
	// A pre-masked "j***@example.com" can stand for several people.
	if !strings.Contains(key, "@") || strings.Contains(key, "*") || strings.HasSuffix(key, erasedDomain) {
		return
	}
	if er.held[key] == nil {
		er.held[key] = map[auditOwner]auditRange{}
	}
	got, ok := er.held[key][by]
	if !ok {
		got = auditRange{rowID, rowID}
	}
	er.held[key][by] = auditRange{min(got.first, rowID), max(got.last, rowID)}
}

// erased returns the index of the erasure an id stood for in the given row.
func (er *auditEraser) erased(id int64, client bool, rowID int64) (int, bool) {
	if id <= 0 {
		return 0, false
	}
	for i, e := range er.list {
		own, from := e.UserID, e.From
		if client {
			own, from = e.ClientID, e.ClientFrom
		}
		if own == id && from <= rowID && rowID <= e.Through {
			return i, true
		}
	}
	return 0, false
}

func (er *auditEraser) note(r *auditRow) {
	for _, h := range r.holders() {
		by := auditOwner{client: h.client, id: h.id}
		if i, ok := er.erased(h.id, h.client, r.id); ok {
			by = auditOwner{erasure: i + 1}
		}
		er.saw(h.addr, by, r.id)
	}
}

// noteCurrent adds the accounts that use an address now.
func (er *auditEraser) noteCurrent(ctx context.Context, q auditQuerier) error {
	rows, err := q.QueryContext(ctx, `SELECT id, email FROM users
		UNION ALL SELECT user_id, email FROM oauth_identities WHERE email IS NOT NULL`)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var addr string
		if err := rows.Scan(&id, &addr); err != nil {
			return err
		}
		if er.held[strings.ToLower(addr)] == nil ||
			slices.ContainsFunc(er.list, func(e AuditErasure) bool { return e.UserID == id && !e.reused }) {
			continue
		}
		er.saw(addr, auditOwner{id: id}, AllAuditRows)
	}
	return rows.Err()
}

// resolve decides which rows an address may be masked in without an id to go
// by. That is the time the person demonstrably used it, and the time around it
// as long as nobody else did, but never past the erasure: the next owner of a
// free address need not show in the log. In doubt the rows stay as they are.
func (er *auditEraser) resolve() {
	er.spans = map[string][]auditSpan{}
	for addr, owners := range er.held {
		for by, own := range owners {
			if by.erasure == 0 {
				continue
			}
			span, clear := auditSpan{auditRange{0, er.list[by.erasure-1].Through}, by.erasure - 1}, true
			for other, seen := range owners {
				switch {
				case other == by:
				case seen.last < own.first:
					span.first = own.first
				case seen.first > own.last:
					span.last = own.last
				default:
					clear = false
				}
			}
			if clear {
				er.spans[addr] = append(er.spans[addr], span)
			}
		}
	}
}

func (er *auditEraser) maskFor(addr string, rowID int64) string {
	for _, s := range er.spans[strings.ToLower(addr)] {
		if s.first <= rowID && rowID <= s.last {
			return ErasedEmail(er.list[s.erasure].UserID)
		}
	}
	return ""
}

func (er *auditEraser) candidates(ctx context.Context, q auditQuerier, after int64) ([]int64, error) {
	var ids []int64
	_, err := scanAudit(ctx, q, after, func(r *auditRow) {
		if er.rewrite(r) != (auditChange{}) {
			ids = append(ids, r.id)
		}
	})
	return ids, err
}

// AuditPrescan holds what was read before the transaction, so that a large log
// does not block other writers.
type AuditPrescan struct {
	through int64
	held    map[string]map[auditOwner]auditRange
	known   map[string]bool // addresses of the person ids was collected for
	ids     []int64
}

func (er *auditEraser) known() map[string]bool {
	out := map[string]bool{}
	for addr, owners := range er.held {
		for by := range owners {
			if by.erasure != 0 {
				out[addr] = true
			}
		}
	}
	return out
}

// PrescanAudit reads the log for an EraseAudit of the same erasure.
func PrescanAudit(ctx context.Context, db *sql.DB, e AuditErasure) (*AuditPrescan, error) {
	er := newAuditEraser([]AuditErasure{e})
	through, err := scanAudit(ctx, db, 0, er.note)
	if err != nil {
		return nil, err
	}
	pre := &AuditPrescan{through: through, held: er.held, known: er.known()}
	// Every row with such an address: who else held it is settled in the transaction.
	er.spans = map[string][]auditSpan{}
	for addr := range pre.known {
		er.spans[addr] = []auditSpan{{auditRange: auditRange{0, AllAuditRows}}}
	}
	pre.ids, err = er.candidates(ctx, db, 0)
	return pre, err
}

// EraseAudit masks the addresses and drops the client IPs of erased people in
// audit_log, whoever wrote the rows. pre may be nil. Call it after users and
// oauth_identities no longer hold the addresses: one that is still there is
// taken to belong to somebody else.
func EraseAudit(ctx context.Context, tx *sql.Tx, list []AuditErasure, pre *AuditPrescan) error {
	er := newAuditEraser(list)
	var after int64
	var ids []int64
	if pre != nil {
		// A row can become visible after one with a higher id.
		after = max(0, pre.through-auditEraseWindow)
		for addr, owners := range pre.held {
			for by, seen := range owners {
				er.saw(addr, by, seen.first)
				er.saw(addr, by, seen.last)
			}
		}
	}
	// All evidence first: masking destroys it.
	if _, err := scanAudit(ctx, tx, after, er.note); err != nil {
		return err
	}
	if err := er.noteCurrent(ctx, tx); err != nil {
		return err
	}
	er.resolve()
	if pre != nil {
		if maps.Equal(er.known(), pre.known) {
			ids = slices.Clone(pre.ids)
		} else {
			after = 0
		}
	}
	found, err := er.candidates(ctx, tx, after)
	if err != nil {
		return err
	}
	ids = append(ids, found...)
	slices.Sort(ids) // one lock order for concurrent erasures
	for _, id := range slices.Compact(ids) {
		if err := er.update(ctx, tx, id); err != nil {
			return err
		}
	}
	for _, e := range er.list {
		if _, err := tx.ExecContext(ctx, `UPDATE audit_log SET ip = NULL, user_agent = NULL
			WHERE user_id = ? AND id BETWEEN ? AND ?`, e.UserID, e.From, e.Through); err != nil {
			return err
		}
	}
	return nil
}

// update rewrites one row from its locked state: another erasure may have
// changed it since it was read.
func (er *auditEraser) update(ctx context.Context, tx *sql.Tx, id int64) error {
	rows, err := auditRows(ctx, tx, "id = ?"+ForUpdate(), id)
	if err != nil || len(rows) == 0 { // pruned meanwhile
		return err
	}
	c := er.rewrite(rows[0])
	if c.entityID != "" {
		if _, err := tx.ExecContext(ctx, "UPDATE audit_log SET entity_id = ? WHERE id = ?", c.entityID, id); err != nil {
			return err
		}
	}
	if c.metaChanged {
		if _, err := tx.ExecContext(ctx, "UPDATE audit_log SET meta = ? WHERE id = ?", c.meta, id); err != nil {
			return err
		}
	}
	if c.dropClient {
		if _, err := tx.ExecContext(ctx, "UPDATE audit_log SET ip = NULL, user_agent = NULL WHERE id = ?", id); err != nil {
			return err
		}
	}
	return nil
}

type auditChange struct {
	entityID    string // "" when it stays
	metaChanged bool
	meta        sql.NullString
	dropClient  bool // ip and user_agent
}

func (er *auditEraser) rewrite(r *auditRow) (c auditChange) {
	own, isOwn := er.erased(r.actor(), false, r.id)
	// A refused sign-in names no user, so only the address tells whose it is.
	// Once labelled with the account it must not keep an IP.
	if r.signIn() && r.actor() == 0 {
		c.entityID = er.maskFor(r.entityID, r.id)
		c.dropClient = c.entityID != ""
	}
	if r.signIn() && isOwn && strings.Contains(r.entityID, "@") && r.entityID != ErasedEmail(er.list[own].UserID) {
		c.entityID = ErasedEmail(er.list[own].UserID)
	}
	if r.meta == "" {
		return c
	}
	if r.broken {
		// Cannot be edited safely, and must not block the erasure.
		c.metaChanged = (r.entity == "api_key" && isOwn) || er.mentioned(r)
		return c
	}

	for _, h := range r.holders() {
		if i, ok := er.erased(h.id, h.client, r.id); ok && h.key != "" {
			if mask := ErasedEmail(er.list[i].UserID); h.addr != mask {
				r.fields[h.key], c.metaChanged = mask, true
			}
		}
	}
	if r.entity == "api_key" && isOwn {
		for k := range r.fields { // key prefix, name, allowed addresses
			if k != "impersonated_user_id" && k != "impersonated_email" {
				delete(r.fields, k)
				c.metaChanged = true
			}
		}
	}
	// Elsewhere "ip" is a backend or tunnel address.
	if _, ok := r.fields["ip"]; ok && r.signIn() && (c.dropClient || (isOwn && !r.impersonated())) {
		delete(r.fields, "ip")
		c.metaChanged = true
	}
	// Only whole strings: a longer one may be another person's address.
	var walk func(any) any
	walk = func(v any) any {
		switch t := v.(type) {
		case string:
			if mask := er.maskFor(t, r.id); mask != "" {
				c.metaChanged = true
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
	r.doc = walk(r.doc)
	if c.metaChanged && (r.fields == nil || len(r.fields) > 0) {
		b, err := json.Marshal(r.doc)
		c.meta = sql.NullString{String: string(b), Valid: err == nil}
	}
	return c
}

// mentioned looks for an address in meta that is not JSON.
func (er *auditEraser) mentioned(r *auditRow) bool {
	text := strings.ToLower(r.meta)
	if !strings.Contains(text, "@") {
		return false
	}
	// Not a dot, quote or plus sign: those can continue a longer address.
	edge := func(s string) bool { return s == "" || strings.ContainsAny(s, "\" \t\r\n,:;<>()[]") }
	for addr := range er.spans {
		if er.maskFor(addr, r.id) == "" {
			continue
		}
		for at := 0; ; at++ {
			i := strings.Index(text[at:], addr)
			if i < 0 {
				break
			}
			at += i
			end := at + len(addr)
			if edge(text[max(0, at-1):at]) && edge(text[end:min(len(text), end+1)]) {
				return true
			}
		}
	}
	return false
}
