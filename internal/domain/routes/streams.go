// Layer-4 stream build and destination screening.
package routes

import (
	"context"
	"database/sql"
	"fmt"
	"strings"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/domain/wgpeer"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// buildStreamsForNode reads the stream_routes table for one node and
// returns caddyapi.StreamRoute values ready for the L4 builder. Joins on
// services for the backend_ip, which npm clients can edit on shared services. Also loads stream_upstreams and advanced columns added
// in migration 00061. Every destination is re-screened here, so a row stored
// before a target became control-plane infrastructure cannot be re-emitted.
func (s *Service) buildStreamsForNode(ctx context.Context, nodeID int64) ([]caddyapi.StreamRoute, error) {
	owners, err := wgpeer.BackendOwners(ctx, s.DB, nodeID)
	if err != nil {
		return nil, fmt.Errorf("stream backend ownership: %w", err)
	}
	rows, err := s.DB.QueryContext(ctx,
		`SELECT sr.id, sr.protocol, sr.listen_port, sr.upstream_port,
		        COALESCE(NULLIF(sr.backend_ip_override,''), sv.backend_ip),
		        CASE WHEN pl.kind = 'npm' AND NULLIF(sr.backend_ip_override, '') IS NULL THEN sv.client_id END,
		        COALESCE(sr.match_mode,'any'),
		        COALESCE(sr.match_values,''),
		        COALESCE(sr.lb_policy,'round_robin'),
		        COALESCE(sr.proxy_proto_in,'none'),
		        COALESCE(sr.proxy_proto_out,'none'),
		        COALESCE(sr.cidr_allow,''),
		        COALESCE(sr.cidr_deny,''),
		        COALESCE(sr.proxy_proto_trusted,'')
		 FROM stream_routes sr JOIN services sv ON sv.id = sr.service_id
		 LEFT JOIN plans pl ON pl.id = sv.plan_id
		 WHERE sr.caddy_node_id = ? AND sr.status = 'active' AND sr.quarantined_at IS NULL
		 ORDER BY sr.listen_port ASC, sr.id ASC`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []caddyapi.StreamRoute
	for rows.Next() {
		var r caddyapi.StreamRoute
		var editableBackendOwner sql.NullInt64
		var matchValuesCSV, cidrAllow, cidrDeny, ppTrusted string
		if err := rows.Scan(
			&r.ID, &r.Protocol, &r.ListenPort, &r.UpstreamPort, &r.UpstreamIP, &editableBackendOwner,
			&r.MatchMode, &matchValuesCSV, &r.LBPolicy,
			&r.ProxyProtoIn, &r.ProxyProtoOut,
			&cidrAllow, &cidrDeny, &ppTrusted,
		); err != nil {
			return nil, fmt.Errorf("stream route scan: %w", err)
		}
		if editableBackendOwner.Valid && wgpeer.ForeignBackend(owners, r.UpstreamIP, editableBackendOwner.Int64) {
			s.Logger.Warn("skipping stream with unauthorized service backend", "stream_route_id", r.ID)
			continue
		}
		r.MatchValues = splitCSV(matchValuesCSV)
		r.CIDRAllow = splitCSV(cidrAllow)
		r.CIDRDeny = splitCSV(cidrDeny)
		r.ProxyProtoTrusted = splitCSV(ppTrusted)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return out, nil
	}
	// Attach multi-upstreams; routes without rows keep the legacy single-upstream.
	if err := s.attachStreamUpstreams(ctx, out); err != nil {
		return nil, err
	}
	return s.screenStreams(ctx, out)
}

// screenStreams re-validates every stream destination at emission time and
// quarantines rows that now point at node or control-plane addresses. A deny
// set that cannot be loaded fails the whole push closed.
func (s *Service) screenStreams(ctx context.Context, in []caddyapi.StreamRoute) ([]caddyapi.StreamRoute, error) {
	infra, err := streamguard.LoadInfraTargets(ctx, s.DB)
	if err != nil {
		return nil, fmt.Errorf("stream target screening unavailable: %w", err)
	}
	out, rejected := screenStreamSet(ctx, infra, in)
	for _, rej := range rejected {
		s.quarantineStream(ctx, rej.route, rej.cause)
	}
	return out, nil
}

// streamReject pairs a rejected stream with why it was rejected.
type streamReject struct {
	route caddyapi.StreamRoute
	cause error
}

// screenStreamSet splits streams into emittable (destinations pinned to a
// validated literal) and rejected. Pure, so the policy is testable without a DB.
func screenStreamSet(ctx context.Context, infra *streamguard.InfraTargets, in []caddyapi.StreamRoute) ([]caddyapi.StreamRoute, []streamReject) {
	out := make([]caddyapi.StreamRoute, 0, len(in))
	var rejected []streamReject
	// A "both" row shares tcp/udp listeners with tcp or udp rows on its port;
	// the oldest row keeps the listener instead of a silent last-write-wins.
	owner := map[string]int64{}
	for _, r := range in {
		pinnedIP, perr := infra.ScreenAndPin(ctx, r.UpstreamIP, r.UpstreamPort)
		if perr != nil {
			rejected = append(rejected, streamReject{r, perr})
			continue
		}
		r.UpstreamIP = pinnedIP
		var bad error
		for i, u := range r.Upstreams {
			pinned, uerr := infra.ScreenAndPinAddress(ctx, u.Address)
			if uerr != nil {
				bad = uerr
				break
			}
			r.Upstreams[i].Address = pinned
		}
		for _, key := range caddyapi.StreamListenerKeys(r) {
			if id, taken := owner[key]; bad == nil && taken {
				bad = fmt.Errorf("listener %s already used by stream #%d", key, id)
			}
		}
		if bad != nil {
			rejected = append(rejected, streamReject{r, bad})
			continue
		}
		for _, key := range caddyapi.StreamListenerKeys(r) {
			owner[key] = r.ID
		}
		out = append(out, r)
	}
	return out, rejected
}

// quarantineStream parks an unsafe stream so it stops being re-emitted, and
// leaves a visible trail instead of silently dropping it.
func (s *Service) quarantineStream(ctx context.Context, r caddyapi.StreamRoute, cause error) {
	reason := cause.Error()
	if len(reason) > 255 {
		reason = reason[:255]
	}
	if _, err := s.DB.ExecContext(ctx,
		`UPDATE stream_routes SET quarantined_at = `+store.Now()+`, quarantine_reason = ? WHERE id = ?`,
		reason, r.ID); err != nil && s.Logger != nil {
		s.Logger.Error("stream quarantine flag failed", "stream_id", r.ID, "err", err)
	}
	if s.Logger != nil {
		s.Logger.Warn("stream quarantined: unsafe destination", "stream_id", r.ID,
			"listen_port", r.ListenPort, "reason", reason)
	}
	audit.Write(ctx, s.DB, s.Logger, nil, audit.Entry{
		ActorType: audit.ActorSystem,
		Action:    "stream.quarantined",
		Entity:    "stream_route",
		EntityID:  fmt.Sprintf("%d", r.ID),
		Meta:      map[string]any{"reason": reason, "listen_port": r.ListenPort},
	})
}

// attachStreamUpstreams loads stream_upstreams rows and maps them onto the
// built StreamRoute slice by ID. Routes without upstream rows use the
// legacy UpstreamIP:UpstreamPort path. A read error must abort the build:
// empty Upstreams would silently fall back to the legacy single backend.
func (s *Service) attachStreamUpstreams(ctx context.Context, built []caddyapi.StreamRoute) error {
	if len(built) == 0 {
		return nil
	}
	// Collect IDs for IN(...) query - avoids N+1.
	ids := make([]int64, len(built))
	idx := make(map[int64]int, len(built))
	for i, r := range built {
		ids[i] = r.ID
		idx[r.ID] = i
	}

	// Build parameterized IN clause.
	placeholders := strings.Repeat("?,", len(ids))
	placeholders = placeholders[:len(placeholders)-1]
	args := make([]any, len(ids))
	for i, id := range ids {
		args[i] = id
	}

	rows, err := s.DB.QueryContext(ctx,
		`SELECT stream_route_id, address, weight
		 FROM stream_upstreams
		 WHERE stream_route_id IN (`+placeholders+`)
		 ORDER BY stream_route_id ASC, sort_order ASC, id ASC`, args...)
	if err != nil {
		return fmt.Errorf("stream_upstreams load: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var routeID int64
		var u caddyapi.StreamUpstream
		if err := rows.Scan(&routeID, &u.Address, &u.Weight); err != nil {
			return fmt.Errorf("stream_upstreams scan: %w", err)
		}
		if i, ok := idx[routeID]; ok {
			built[i].Upstreams = append(built[i].Upstreams, u)
		}
	}
	return rows.Err()
}
