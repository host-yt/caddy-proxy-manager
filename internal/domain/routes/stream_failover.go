package routes

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"

	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

type streamFailoverCandidate struct {
	caddyapi.StreamRoute
	source, group int64
	serviceIP     string
}

const streamFailoverSource = ` FROM stream_routes sr
	JOIN services sv ON sv.id = sr.service_id
	JOIN caddy_nodes n ON n.id = sr.caddy_node_id
	JOIN node_groups g ON g.id = n.node_group_id
	WHERE sr.status = 'active' AND sr.quarantined_at IS NULL AND sv.status = 'active'
	  AND g.mode = 'failover' AND n.is_draining = 0 AND n.health_status = 'down' AND `

func (s *Service) autoFailoverStreams(ctx context.Context, moved map[int64]int) {
	streams, err := s.streamFailoverCandidates(ctx)
	if err != nil {
		s.Logger.Warn("autofailover: list streams", "err", err)
		return
	}
	if len(streams) == 0 {
		s.streamFailoverCursor.Store(0)
		return
	}
	infra, err := streamguard.LoadInfraTargets(ctx, s.DB)
	if err != nil {
		s.Logger.Warn("autofailover: screen streams", "err", err)
		return
	}
	owners, err := loadTunnelOwners(ctx, s.DB, 0, "1 = 1")
	if err != nil {
		s.Logger.Warn("autofailover: load tunnel addresses", "err", err)
		return
	}
	// Streams have no tunnel peer binding to translate for the destination.
	targets := infra.WithAddressCheck(func(addr netip.Addr) error {
		if owners.reserved(addr) {
			return ErrTunnelNotOnNode
		}
		return nil
	}).WithStreamLookup(lookupTunnelHost)
	dnsCtx, cancel := context.WithTimeout(ctx, buildDNSBudget)
	defer cancel()
	for _, stream := range streams {
		if dnsCtx.Err() != nil {
			return
		}
		s.streamFailoverCursor.Store(stream.ID)
		dest, err := s.failoverStream(ctx, dnsCtx, stream, targets)
		if err != nil {
			s.Logger.Warn("autofailover: stream not moved", "stream_id", stream.ID, "err", err)
			continue
		}
		if dest != 0 {
			moved[dest]++
			s.Logger.Info("autofailover moved stream", "stream_id", stream.ID, "from_node", stream.source, "to_node", dest)
		}
	}
	if len(streams) < failoverBatch {
		s.streamFailoverCursor.Store(0)
	}
}

func (s *Service) streamFailoverCandidates(ctx context.Context) ([]streamFailoverCandidate, error) {
	rows, err := s.DB.QueryContext(ctx, `
		SELECT sr.id, sr.revision, n.id, g.id, sr.protocol, sr.listen_port, sr.match_mode,
		       sv.backend_ip, COALESCE(NULLIF(sr.backend_ip_override, ''), sv.backend_ip), sr.upstream_port
		`+streamFailoverSource+store.NodeLive("n")+`
		  AND (n.last_seen_at IS NULL OR n.last_seen_at < `+store.DateSubParam("MINUTE")+`)
		  AND sr.id > ?
		ORDER BY sr.id LIMIT ?`, failoverGraceMinutes, s.streamFailoverCursor.Load(), failoverBatch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var streams []streamFailoverCandidate
	for rows.Next() {
		var stream streamFailoverCandidate
		if err := rows.Scan(&stream.ID, &stream.Revision, &stream.source, &stream.group, &stream.Protocol,
			&stream.ListenPort, &stream.MatchMode, &stream.serviceIP, &stream.UpstreamIP, &stream.UpstreamPort); err != nil {
			return nil, err
		}
		streams = append(streams, stream)
	}
	return streams, rows.Err()
}

func (s *Service) failoverStream(ctx, dnsCtx context.Context, stream streamFailoverCandidate, targets *streamguard.InfraTargets) (int64, error) {
	config := []caddyapi.StreamRoute{stream.StreamRoute}
	if err := s.attachStreamUpstreams(ctx, config); err != nil {
		return 0, err
	}
	if len(config[0].Upstreams) == 0 {
		if _, err := targets.ScreenAndPin(dnsCtx, stream.UpstreamIP, stream.UpstreamPort); err != nil {
			return 0, err
		}
	}
	for _, upstream := range config[0].Upstreams {
		if _, err := targets.ScreenAndPinAddress(dnsCtx, upstream.Address); err != nil {
			return 0, err
		}
	}

	var opts *sql.TxOptions
	if store.ForUpdate() != "" {
		opts = &sql.TxOptions{Isolation: sql.LevelReadCommitted}
	}
	tx, err := s.DB.BeginTx(ctx, opts)
	if err != nil {
		return 0, err
	}
	defer rollbackRouteWrite(tx)
	var id int64
	if err := tx.QueryRowContext(ctx, `SELECT sr.id`+streamFailoverSource+store.NodeLive("n")+`
		AND sr.id = ? AND sr.revision = ? AND n.id = ? AND g.id = ? AND sv.backend_ip = ?`+store.ForUpdate(),
		stream.ID, stream.Revision, stream.source, stream.group, stream.serviceIP).Scan(&id); err != nil {
		return 0, err
	}

	// Reserve the node row before the listener lock, as stream creation does.
	// Check TCP/UDP overlap even for a disabled row that still owns its port.
	// Shared-port RDP inherits the destination's HTTP listener PROXY settings.
	const clash = `SELECT 1 FROM stream_routes other
		WHERE other.caddy_node_id = n.id AND other.listen_port = ?
		  AND (other.protocol = ? OR other.protocol = 'both' OR ? = 'both')`
	listener := []any{stream.ListenPort, stream.Protocol, stream.Protocol}
	shared := caddyapi.SharesHTTPPort(stream.StreamRoute)
	var dest int64
	if err := tx.QueryRowContext(ctx, `SELECT n.id FROM caddy_nodes n JOIN caddy_nodes source ON source.id = ?
		WHERE `+store.NodeLive("n")+`
		AND n.node_group_id = ? AND n.id <> ? AND n.is_draining = 0 AND n.health_status = 'healthy'
		AND CASE WHEN n.modules_probed_at IS NOT NULL THEN n.has_l4 ELSE ? END
		AND (? = 0 OR (n.proxy_protocol_in = source.proxy_protocol_in
		              AND n.proxy_protocol_allow = source.proxy_protocol_allow
		              AND n.proxy_protocol_timeout_ms = source.proxy_protocol_timeout_ms))
		AND NOT EXISTS (`+clash+`)
		ORDER BY n.priority DESC, n.id LIMIT 1`+store.ForUpdate(),
		append([]any{stream.source, stream.group, stream.source, s.Layer4ModuleAvailable, shared}, listener...)...).Scan(&dest); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	if err := tx.QueryRowContext(ctx, `SELECT id FROM stream_rdp_lock WHERE id = 1`+store.ForUpdate()).Scan(&id); err != nil {
		return 0, err
	}
	var occupied bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (`+clash+`) FROM caddy_nodes n WHERE n.id = ?`,
		append(listener, dest)...).Scan(&occupied); err != nil || occupied {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE stream_routes SET caddy_node_id = ?, revision = revision + 1,
		updated_at = NOW() WHERE id = ?`, dest, stream.ID); err != nil {
		return 0, err
	}
	if err := s.markPushPending(ctx, tx, stream.source, dest); err != nil {
		return 0, err
	}
	return dest, tx.Commit()
}
