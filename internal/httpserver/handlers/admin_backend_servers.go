package handlers

// Backend-server registry: named IPs admins pick from a dropdown on the
// service form instead of retyping raw IPs. Scoping mirrors Plans: reseller_id
// NULL = global (every admin/reseller), set = owned by one reseller.

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/auth"
	"github.com/host-yt/caddy-proxy-manager/internal/httpserver/middleware"
)

type backendServerRow struct {
	ID           int64
	Name         string
	IP           string
	ExternalRef  string
	ResellerID   int64  // 0 = global
	ResellerName string // "" when global
	Notes        string
	Owned        bool // caller may edit/delete (own reseller row, or platform admin)
}

type backendServersData struct {
	baseAdminData
	Servers        []backendServerRow
	CanManage      bool
	ResellerScoped bool
}

// beginServerWrite checks live scope and holds the reseller row until the
// write commits. With an id, it also checks ownership of the existing server.
func (h *AdminHandlers) beginServerWrite(ctx context.Context, w http.ResponseWriter, db *sql.DB, sess *auth.Session, id *int64) (*sql.Tx, int64) {
	rid, all, ok := h.provisionOwner(ctx, sess)
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, 0
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		http.Error(w, "could not begin write", http.StatusServiceUnavailable)
		return nil, 0
	}
	if !lockActiveReseller(ctx, tx, rid) || (id != nil && !all && !serverOwnedBy(ctx, tx, *id, rid)) {
		_ = tx.Rollback()
		http.Error(w, "forbidden", http.StatusForbidden)
		return nil, 0
	}
	return tx, rid
}

func serverOwnedBy(ctx context.Context, tx *sql.Tx, id, rid int64) bool {
	var owner sql.NullInt64
	err := tx.QueryRowContext(ctx, "SELECT reseller_id FROM backend_servers WHERE id=?", id).Scan(&owner)
	return err == nil && owner.Valid && owner.Int64 == rid
}

func (h *AdminHandlers) ServersList(w http.ResponseWriter, r *http.Request) {
	d := backendServersData{baseAdminData: h.base(r, "Backend servers")}
	db := h.DB()
	if db == nil {
		h.render(w, "servers", d)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3_000_000_000)
	defer cancel()

	rid, all, ok := h.provisionOwner(ctx, middleware.SessionFromContext(r.Context()))
	if !ok {
		h.render(w, "servers", d)
		return
	}
	d.CanManage = true
	d.ResellerScoped = !all
	where := ""
	var args []any
	if d.ResellerScoped {
		where = " WHERE (bs.reseller_id IS NULL OR bs.reseller_id = ?)"
		args = append(args, rid)
	}
	rows, err := db.QueryContext(ctx,
		`SELECT bs.id, bs.name, bs.ip, bs.external_ref, COALESCE(bs.reseller_id,0),
		        COALESCE(res.name,''), bs.notes
		 FROM backend_servers bs LEFT JOIN resellers res ON res.id = bs.reseller_id`+where+`
		 ORDER BY bs.id DESC`, args...)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var s backendServerRow
			if err := rows.Scan(&s.ID, &s.Name, &s.IP, &s.ExternalRef, &s.ResellerID, &s.ResellerName, &s.Notes); err == nil {
				s.Owned = all || (d.ResellerScoped && s.ResellerID == rid)
				d.Servers = append(d.Servers, s)
			}
		}
	}
	h.render(w, "servers", d)
}

func (h *AdminHandlers) ServersCreate(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	_ = r.ParseForm()
	name := strings.TrimSpace(r.FormValue("name"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	externalRef := strings.TrimSpace(r.FormValue("external_ref"))
	notes := strings.TrimSpace(r.FormValue("notes"))
	if len(notes) > 512 {
		notes = notes[:512]
	}
	if name == "" || ip == "" {
		redirectWithFlash(w, r, "/admin/servers", "", "name and ip are required")
		return
	}
	if net.ParseIP(ip) == nil {
		redirectWithFlash(w, r, "/admin/servers", "", "ip is not a valid IP")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5_000_000_000)
	defer cancel()
	tx, rid := h.beginServerWrite(ctx, w, db, middleware.SessionFromContext(r.Context()), nil)
	if tx == nil {
		return
	}
	defer tx.Rollback() //nolint:errcheck
	// A reseller-admin's servers are owned by their reseller; platform admins
	// create global servers (reseller_id NULL).
	var resellerCol any
	if rid > 0 {
		resellerCol = rid
	}
	res, err := tx.ExecContext(ctx,
		`INSERT INTO backend_servers (name, ip, external_ref, reseller_id, notes) VALUES (?, ?, ?, ?, ?)`,
		name, ip, externalRef, resellerCol, notes)
	if err != nil {
		h.Logger.Error("backend server create", "err", err)
		redirectWithFlash(w, r, "/admin/servers", "", "insert failed: "+sanitizeErr(err)) // nosemgrep: go.lang.security.injection.tainted-sql-string.tainted-sql-string -- flash text, not SQL
		return
	}
	if err := tx.Commit(); err != nil {
		redirectWithFlash(w, r, "/admin/servers", "", "commit failed")
		return
	}
	id, _ := res.LastInsertId()
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(middleware.SessionFromContext(r.Context())),
		Action: "backend_server.create", Entity: "backend_server", EntityID: fmt.Sprintf("%d", id),
		Meta: map[string]any{"name": name, "ip": ip},
	})
	redirectWithFlash(w, r, "/admin/servers", "Server created", "")
}

func (h *AdminHandlers) ServersUpdate(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	_ = r.ParseForm()
	name := strings.TrimSpace(r.FormValue("name"))
	ip := strings.TrimSpace(r.FormValue("ip"))
	externalRef := strings.TrimSpace(r.FormValue("external_ref"))
	notes := strings.TrimSpace(r.FormValue("notes"))
	if len(notes) > 512 {
		notes = notes[:512]
	}
	if name == "" || ip == "" {
		redirectWithFlash(w, r, "/admin/servers", "", "name and ip are required")
		return
	}
	if net.ParseIP(ip) == nil {
		redirectWithFlash(w, r, "/admin/servers", "", "ip is not a valid IP")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5_000_000_000)
	defer cancel()
	tx, _ := h.beginServerWrite(ctx, w, db, middleware.SessionFromContext(r.Context()), &id)
	if tx == nil {
		return
	}
	defer tx.Rollback() //nolint:errcheck
	// reseller_id is immutable on update (ownership doesn't move), same as plans.
	if _, err := tx.ExecContext(ctx,
		`UPDATE backend_servers SET name=?, ip=?, external_ref=?, notes=? WHERE id=?`,
		name, ip, externalRef, notes, id); err != nil {
		h.Logger.Error("backend server update", "err", err)
		redirectWithFlash(w, r, "/admin/servers", "", "update failed: "+sanitizeErr(err)) // nosemgrep: go.lang.security.injection.tainted-sql-string.tainted-sql-string -- flash text, not SQL
		return
	}
	if err := tx.Commit(); err != nil {
		redirectWithFlash(w, r, "/admin/servers", "", "commit failed")
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(middleware.SessionFromContext(r.Context())),
		Action: "backend_server.update", Entity: "backend_server", EntityID: fmt.Sprintf("%d", id),
		Meta: map[string]any{"name": name, "ip": ip},
	})
	redirectWithFlash(w, r, "/admin/servers", "Server updated", "")
}

func (h *AdminHandlers) ServersDelete(w http.ResponseWriter, r *http.Request) {
	db := h.DB()
	if db == nil {
		http.Error(w, "no db", http.StatusServiceUnavailable)
		return
	}
	id, _ := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	ctx, cancel := context.WithTimeout(r.Context(), 5_000_000_000)
	defer cancel()
	tx, _ := h.beginServerWrite(ctx, w, db, middleware.SessionFromContext(r.Context()), &id)
	if tx == nil {
		return
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, "DELETE FROM backend_servers WHERE id = ?", id); err != nil {
		redirectWithFlash(w, r, "/admin/servers", "", "delete failed")
		return
	}
	if err := tx.Commit(); err != nil {
		redirectWithFlash(w, r, "/admin/servers", "", "commit failed")
		return
	}
	audit.Write(ctx, db, h.Logger, r, audit.Entry{
		UserID: actorUserID(middleware.SessionFromContext(r.Context())),
		Action: "backend_server.delete", Entity: "backend_server", EntityID: fmt.Sprintf("%d", id),
	})
	redirectWithFlash(w, r, "/admin/servers", "Server deleted", "")
}
