package handlers

import (
	"context"
	"net/http"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/i18n"
)

// ---- Certs (per-route SSL cockpit) -------------------------------------

type certRow struct {
	RouteID     int64
	Domain      string
	Status      string // route status
	SSLEnabled  bool
	IssuedAt    string
	ClientEmail string
	NodeName    string
	NodeHost    string
	LastError   string
	// Observed certificate (route_certs probe, or "manual" for an attached
	// manual cert). Empty = not probed yet.
	CertStatus string
	CertExpiry string
	CertError  string
}

type certsData struct {
	baseAdminData
	Certs []certRow
	Total int
}

// CertsList renders /admin/certs: SSL-focused per-route view. Reuses the
// retry / toggle endpoints under /admin/hosts/{id}/*, so renewal is a
// single button click that triggers a DNS re-check + Caddy re-push (and
// thereby reissues on-demand TLS).
func (h *AdminHandlers) CertsList(w http.ResponseWriter, r *http.Request) {
	d := certsData{baseAdminData: h.base(r, "Certificates")}
	db := h.DB()
	if db == nil {
		h.render(w, "certs", d)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
	defer cancel()
	rows, err := db.QueryContext(ctx,
		`SELECT r.id, r.domain, r.status, r.ssl_enabled,
		        COALESCE(DATE_FORMAT(r.ssl_issued_at,'%Y-%m-%d %H:%i'),''),
		        u.email, n.name, n.public_hostname, COALESCE(r.last_error,''),
		        COALESCE(CASE WHEN mc.na IS NOT NULL THEN 'manual' END, rc.status, ''),
		        COALESCE(DATE_FORMAT(COALESCE(mc.na, rc.not_after),'%Y-%m-%d %H:%i'),''),
		        COALESCE(rc.last_error,'')
		 FROM routes r
		 LEFT JOIN route_certs rc ON rc.route_id = r.id AND rc.domain = r.domain AND rc.node_id = r.caddy_node_id
		 LEFT JOIN (SELECT route_id, MAX(not_after) AS na FROM manual_certs
		             WHERE route_id IS NOT NULL GROUP BY route_id) mc ON mc.route_id = r.id
		 JOIN services s    ON s.id = r.service_id
		 JOIN clients c     ON c.id = s.client_id
		 JOIN users u       ON u.id = c.user_id
		 JOIN caddy_nodes n ON n.id = r.caddy_node_id
		 WHERE r.kind = 'proxy' OR r.kind IS NULL
		 ORDER BY r.ssl_enabled DESC, r.status, r.domain
		 LIMIT 500`)
	if err != nil {
		h.Logger.Error("certs list", "err", err)
		d.Error = i18n.Message(d.Lang, "Could not load the certificate list. Refresh to retry; if it persists, check the panel logs for 'certs list'.")
		h.render(w, "certs", d)
		return
	}
	defer rows.Close()
	for rows.Next() {
		var c certRow
		if err := rows.Scan(&c.RouteID, &c.Domain, &c.Status, &c.SSLEnabled,
			&c.IssuedAt, &c.ClientEmail, &c.NodeName, &c.NodeHost, &c.LastError,
			&c.CertStatus, &c.CertExpiry, &c.CertError); err == nil {
			d.Certs = append(d.Certs, c)
		}
	}
	if err := rows.Err(); err != nil {
		h.Logger.Error("certs list", "err", err)
		d.Error = i18n.Message(d.Lang, "The certificate list may be incomplete. Refresh to retry; if it persists, check the panel logs for 'certs list'.")
	}
	d.Total = len(d.Certs)
	h.render(w, "certs", d)
}
