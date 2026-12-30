// Layer-4 stream build and destination screening.
package routes

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// buildStreamsForNode reads the stream_routes table for one node and
// returns caddyapi.StreamRoute values ready for the L4 builder. Joins on
// services for the backend_ip (admin-only; stream routes never expose this
// to the customer); a suspended or terminated service emits none of its
// streams, and resume brings back exactly the ones still active. Also loads stream_upstreams and advanced columns added
// in migration 00061. Every destination is re-screened here, so a row stored
// before a target became control-plane infrastructure cannot be re-emitted.
func (s *Service) buildStreamsForNode(ctx context.Context, nodeID int64) ([]caddyapi.StreamRoute, error) {
	streams, _, err := s.buildStreamsWithPinStatus(ctx, nodeID)
	return streams, err
}

func (s *Service) buildStreamsWithPinStatus(ctx context.Context, nodeID int64) ([]caddyapi.StreamRoute, bool, error) {
	rows, err := s.DB.QueryContext(ctx,
		`SELECT sr.id, sr.protocol, sr.listen_port, sr.upstream_port,
		        COALESCE(NULLIF(sr.backend_ip_override,''), sv.backend_ip),
		        COALESCE(sr.match_mode,'any'),
		        COALESCE(sr.match_values,''),
		        COALESCE(sr.lb_policy,'round_robin'),
		        COALESCE(sr.proxy_proto_in,'none'),
		        COALESCE(sr.proxy_proto_out,'none'),
		        COALESCE(sr.cidr_allow,''),
		        COALESCE(sr.cidr_deny,''),
		        COALESCE(sr.proxy_proto_trusted,''), sr.revision, sv.client_id
		 FROM stream_routes sr JOIN services sv ON sv.id = sr.service_id
		 WHERE sr.caddy_node_id = ? AND sr.status = 'active' AND sr.quarantined_at IS NULL
		   AND sv.status = 'active'
		 ORDER BY sr.listen_port ASC, sr.id ASC`, nodeID)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []caddyapi.StreamRoute
	clients := map[int64]int64{}
	for rows.Next() {
		var r caddyapi.StreamRoute
		var client int64
		var matchValuesCSV, cidrAllow, cidrDeny, ppTrusted string
		if err := rows.Scan(
			&r.ID, &r.Protocol, &r.ListenPort, &r.UpstreamPort, &r.UpstreamIP,
			&r.MatchMode, &matchValuesCSV, &r.LBPolicy,
			&r.ProxyProtoIn, &r.ProxyProtoOut,
			&cidrAllow, &cidrDeny, &ppTrusted, &r.Revision, &client,
		); err != nil {
			return nil, false, fmt.Errorf("stream route scan: %w", err)
		}
		clients[r.ID] = client
		if r.MatchMode == "sni" || r.MatchMode == "http_host" {
			matchValuesCSV = strings.ReplaceAll(matchValuesCSV, "\n", ",")
		}
		r.MatchValues = splitCSV(matchValuesCSV)
		r.CIDRAllow = splitCSV(cidrAllow)
		r.CIDRDeny = splitCSV(cidrDeny)
		r.ProxyProtoTrusted = splitCSV(ppTrusted)
		out = append(out, r)
	}
	if err := rows.Err(); err != nil {
		return nil, false, err
	}
	if len(out) == 0 {
		s.pinMu.Lock()
		delete(s.streamRounds, nodeID)
		s.pinMu.Unlock()
		return out, false, nil
	}
	// Attach multi-upstreams; routes without rows keep the legacy single-upstream.
	if err := s.attachStreamUpstreams(ctx, out); err != nil {
		return nil, false, err
	}
	owners, err := nodeTunnelOwners(ctx, s.DB, nodeID)
	if err != nil {
		return nil, false, fmt.Errorf("stream tunnel owners: %w", err)
	}
	return s.screenStreams(ctx, nodeID, out, owners, clients)
}

// screenStreams re-validates every stream destination at emission time and
// quarantines rows that now point at node or control-plane addresses. A deny
// set that cannot be loaded fails the whole push closed.
func (s *Service) screenStreams(ctx context.Context, nodeID int64, in []caddyapi.StreamRoute, owners *tunnelOwners, clients map[int64]int64) ([]caddyapi.StreamRoute, bool, error) {
	infra, err := streamguard.LoadInfraTargets(ctx, s.DB)
	if err != nil {
		return nil, false, fmt.Errorf("stream target screening unavailable: %w", err)
	}
	out, rejected := s.screenOwnedStreamSet(ctx, nodeID, infra, in, owners, clients)
	var unresolved bool
	for _, rej := range rejected {
		// A missing DNS answer leaves the stream unpinned only for this build.
		if errors.Is(rej.cause, streamguard.ErrUnresolved) {
			unresolved = true
			continue
		}
		s.quarantineStream(ctx, rej.route, rej.cause)
	}
	return out, unresolved, nil
}

// streamReject pairs a rejected stream with why it was rejected.
type streamReject struct {
	route caddyapi.StreamRoute
	cause error
}

// Keep raw answers across rounds, never a screening verdict. ScreenAndPin
// checks every address against the current port, owner and infra targets.
type streamDNSAnswer struct {
	addrs []netip.Addr
	tried bool // completed this round, including a DNS miss
}

type streamDNSRound map[string]streamDNSAnswer

func (s *Service) screenOwnedStreamSet(ctx context.Context, nodeID int64, infra *streamguard.InfraTargets, in []caddyapi.StreamRoute, owners *tunnelOwners, clients map[int64]int64) ([]caddyapi.StreamRoute, []streamReject) {
	dnsCtx, cancel := context.WithTimeoutCause(ctx, buildDNSBudget, errPinBudget)
	defer cancel()
	s.pinMu.Lock()
	previous := s.streamRounds[nodeID]
	s.pinMu.Unlock()
	lookup := newBuildLookup()
	var mu sync.Mutex
	next := make(streamDNSRound)
	unfinished := false
	roundLookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		key := strings.ToLower(host)
		answer := previous[key]
		if !answer.tried {
			addrs, err := lookup(ctx, host)
			if !errors.Is(err, errPinBudget) {
				// Only an interrupted refresh may reuse the prior answer.
				// A completed failure must replace it with a miss.
				answer = streamDNSAnswer{tried: true}
				if err == nil {
					answer.addrs = addrs
				}
			}
		}
		mu.Lock()
		unfinished = unfinished || !answer.tried
		next[key] = answer
		mu.Unlock()
		return answer.addrs, nil
	}
	out, rejected := pinStreamTargets(dnsCtx, infra, in, owners, clients, roundLookup)
	if ctx.Err() == nil {
		if !unfinished {
			// Start refreshing again on the next build, retaining successes
			// for names that won't fit into its DNS budget.
			for key, answer := range next {
				if len(answer.addrs) == 0 {
					delete(next, key)
				} else {
					next[key] = streamDNSAnswer{addrs: answer.addrs}
				}
			}
		}
		s.pinMu.Lock()
		if len(next) > 0 {
			if s.streamRounds == nil {
				s.streamRounds = make(map[int64]streamDNSRound)
			}
			s.streamRounds[nodeID] = next
		} else {
			delete(s.streamRounds, nodeID)
		}
		s.pinMu.Unlock()
	}
	return out, rejected
}

// Primaries and pool members share the same workers. Even after the DNS
// deadline, literals and completed answers can still pass screening.
func pinStreamTargets(ctx context.Context, infra *streamguard.InfraTargets, in []caddyapi.StreamRoute, owners *tunnelOwners, clients map[int64]int64, lookup hostLookup) ([]caddyapi.StreamRoute, []streamReject) {
	infra = infra.WithStreamLookup(lookup)
	jobs := make(chan func())
	var workers sync.WaitGroup
	for range buildDNSWorkers {
		workers.Go(func() {
			for job := range jobs {
				job()
			}
		})
	}
	routes := slices.Clone(in)
	failures := make([][]error, len(routes))
	for i := range routes {
		r := &routes[i]
		values, err := caddyapi.NormalizeStreamMatchValues(r.MatchMode, r.MatchValues)
		if err != nil {
			failures[i] = []error{err}
			continue
		}
		r.MatchValues = values
		client := clients[r.ID]
		local := owners.streamTargets(infra, client)
		failures[i] = make([]error, len(r.Upstreams)+1)
		if len(r.Upstreams) == 0 {
			jobs <- func() {
				r.UpstreamIP, failures[i][0] = local.ScreenAndPin(ctx, r.UpstreamIP, r.UpstreamPort)
			}
			continue
		}
		// A pool never dials the stored primary. Only tunnel ownership applies.
		if owners.active() && r.UpstreamIP != "" {
			jobs <- func() {
				failures[i][0] = owners.checkHost(ctx, lookup, client, r.UpstreamIP)
			}
		}
		r.Upstreams = slices.Clone(r.Upstreams)
		for j := range r.Upstreams {
			jobs <- func() {
				u := &r.Upstreams[j]
				u.Address, failures[i][j+1] = local.ScreenAndPinAddress(ctx, u.Address)
			}
		}
	}
	close(jobs)
	workers.Wait()

	out := make([]caddyapi.StreamRoute, 0, len(in))
	var rejected []streamReject
	// A "both" row shares tcp/udp listeners with tcp or udp rows on its port;
	// the oldest row keeps the listener instead of a silent last-write-wins.
	owner := map[string]int64{}
	for i, r := range routes {
		var bad error
		for _, err := range failures[i] {
			if err != nil {
				bad = err
				break
			}
		}
		keys := caddyapi.StreamListenerKeys(r)
		conflict := false
		for _, key := range keys {
			if id, taken := owner[key]; taken {
				conflict = true
				if bad == nil {
					bad = fmt.Errorf("listener %s already used by stream #%d", key, id)
				}
				break
			}
		}
		if bad != nil {
			rejected = append(rejected, streamReject{r, bad})
			if conflict || !errors.Is(bad, streamguard.ErrUnresolved) || !caddyapi.SharesHTTPPort(r) || len(r.MatchValues) == 0 {
				continue
			}
			// Keep the prefix ahead of shorter prefixes and the default while
			// DNS retries. Only the matcher may reach the listener wrapper.
			r.TargetRejected = true
			r.UpstreamIP, r.UpstreamPort, r.Upstreams = "", 0, nil
		}
		for _, key := range keys {
			owner[key] = r.ID
		}
		out = append(out, r)
	}
	return out, rejected
}

const quarantineStreamSQL = `UPDATE stream_routes SET quarantined_at = ?, quarantine_reason = ? WHERE id = ? AND revision = ?`

// quarantineStream parks an unsafe stream so it stops being re-emitted, and
// leaves a visible trail instead of silently dropping it.
func (s *Service) quarantineStream(ctx context.Context, r caddyapi.StreamRoute, cause error) {
	reason := cause.Error()
	if len(reason) > 255 {
		reason = reason[:255]
	}
	// Compare-and-set on revision: the verdict is about the config rendered
	// earlier, so a stream edited since then is left for the next push.
	res, err := s.DB.ExecContext(ctx,
		quarantineStreamSQL, time.Now().UTC(), reason, r.ID, r.Revision)
	if err != nil {
		if s.Logger != nil {
			s.Logger.Error("stream quarantine flag failed", "stream_id", r.ID, "err", err)
		}
	} else if n, _ := res.RowsAffected(); n == 0 {
		if s.Logger != nil {
			s.Logger.Info("stream quarantine skipped: edited since render", "stream_id", r.ID)
		}
		return
	}
	if s.Logger != nil {
		s.Logger.Warn("stream quarantined", "stream_id", r.ID,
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
