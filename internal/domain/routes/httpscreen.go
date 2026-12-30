// Emission-time screening of tenant-controlled HTTP proxy targets.
package routes

import (
	"container/list"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
	"github.com/host-yt/caddy-proxy-manager/internal/store"
	"github.com/host-yt/caddy-proxy-manager/internal/streamguard"
)

// httpDrop records one target removed from the emitted config.
type httpDrop struct {
	route caddyapi.Route
	part  string
	cause error
}

// screenHTTPTargets re-screens every dial target of the built routes at
// emission time, so a row stored before its target became control-plane
// infrastructure (or stored through a path that predates the screener) is not
// re-emitted. A deny set that cannot be loaded fails the whole push closed.
func (s *Service) screenHTTPTargets(ctx context.Context, nodeID int64, built []caddyapi.Route, ids, clientIDs []int64, owners *tunnelOwners) ([]caddyapi.Route, []int64, []httpDrop, bool, error) {
	if len(built) == 0 {
		s.pinMu.Lock()
		delete(s.pinTried, nodeID)
		s.pinMu.Unlock()
		return built, ids, nil, false, nil
	}
	infra, err := streamguard.LoadInfraTargets(ctx, s.DB)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("http target screening unavailable: %w", err)
	}
	dnsCtx, cancel := context.WithTimeoutCause(ctx, buildDNSBudget, errPinBudget)
	defer cancel()
	if owners.forcePin() {
		owners.origins = s.DB
	}
	pin, ownership, unfinished := s.pinner(dnsCtx, nodeID, infra, built, clientIDs, owners, newBuildLookup())
	outRoutes, outIDs, drops, err := screenHTTPRoutes(ctx, ctx, infra, built, ids, clientIDs, pin, ownership, owners)
	if err != nil {
		return nil, nil, nil, false, err
	}
	for _, d := range drops {
		if s.Logger != nil {
			s.Logger.Warn("unsafe HTTP target dropped from config",
				"part", d.part, "route_id", d.route.ID, "reason", d.cause.Error())
		}
		if d.part != "primary backend" && d.part != "sso provider" {
			continue
		}
		// A dropped primary or SSO gate means the host stops being served: audit it.
		audit.Write(ctx, s.DB, s.Logger, nil, audit.Entry{
			ActorType: audit.ActorSystem,
			Action:    "route.blocked_target",
			Entity:    "route",
			EntityID:  d.route.ID,
			Meta:      map[string]any{"reason": d.cause.Error(), "backend": d.route.UpstreamIP, "part": d.part},
		})
	}
	return outRoutes, outIDs, drops, unfinished, nil
}

// screenMode says how one dial target of a route is handled.
type screenMode int

const (
	modePin    screenMode = iota // dialed and pinnable: resolve, screen, emit the address
	modeScreen                   // dialed but not pinnable: resolve and screen, emit the name
	modePeer                     // only the bound peer can resolve the container name
)

type pinFunc func(string, int) (pinEntry, error)

// Names kept for per-member TLS SNI need the entire screened answer set.
type pinEntry struct {
	addr       string
	addrs      []netip.Addr
	at         time.Time
	retryAfter time.Time
}

// pinnedAddrs survives across pushes on purpose. A backend name that once
// screened clean keeps its address when DNS later fails, so an outage (or a
// hostile answer that is simply withheld) freezes the destination instead of
// handing the name back to the node to resolve.
var pinnedAddrs = struct {
	sync.Mutex
	m         map[string]pinEntry
	nextSweep time.Time
}{m: map[string]pinEntry{}}

// pinFresh bounds how often one name is looked up again; emission runs on
// every push over every route, so without it a push is a DNS storm.
const pinFresh = 30 * time.Second

const (
	pinLookupTimeout = 3 * time.Second
	pinBudget        = 5 * time.Second
	pinWorkers       = 16
	pinRetry         = 2 * pendingBackoffBase
)

var errPinBudget = errors.New("shared DNS budget exhausted")

// Leave time in the 30s push for rendering and delivery even during an outage.
const buildDNSBudget = 6 * time.Second

// Each worker has at most one lookup outstanding.
const buildDNSWorkers = 8

// Share in-flight lookups, answers and failures across ports and clients,
// but never share a port or ownership verdict.
func newBuildLookup() hostLookup {
	var mu sync.Mutex
	seen := make(map[string]func() ([]netip.Addr, error))
	return func(ctx context.Context, host string) ([]netip.Addr, error) {
		key := strings.ToLower(host)
		mu.Lock()
		resolve := seen[key]
		if resolve == nil {
			resolve = sync.OnceValues(func() ([]netip.Addr, error) {
				if err := context.Cause(ctx); err != nil {
					return nil, err
				}
				addrs, err := lookupTunnelHost(ctx, host)
				if (err != nil || len(addrs) == 0) && errors.Is(context.Cause(ctx), errPinBudget) {
					return nil, errPinBudget
				}
				return addrs, err
			})
			seen[key] = resolve
		}
		mu.Unlock()
		return resolve()
	}
}

type pinTarget struct {
	host      string
	port      int
	ownership bool
}

// Node-side names have no pin. Keep raw answers across publications so each
// build can check them against current ownership, even on a short refresh.
type pinTurn struct {
	lastErr error
	addrs   []netip.Addr
	refresh bool
}

type pinRound struct {
	turns map[pinTarget]pinTurn
}

type pinLookup struct {
	pinTarget
	pinTurn
	pools   []int // routes waiting for this member or SSO provider
	started bool
	tried   bool
	skipped bool
	entry   pinEntry
	err     error
}

// Interleave clients within each queue. A client whose pool just finished
// can use the freed slot without waiting behind another client's backlog.
type pinQueue struct {
	clients map[int64][]*pinLookup
	ready   list.List
}

func (q *pinQueue) add(owner int64, job *pinLookup) {
	if q.clients == nil {
		q.clients = make(map[int64][]*pinLookup)
	}
	if len(q.clients[owner]) == 0 {
		q.ready.PushFront(owner)
	}
	q.clients[owner] = append(q.clients[owner], job)
}

func (q *pinQueue) pop() *pinLookup {
	front := q.ready.Front()
	owner := front.Value.(int64)
	jobs := q.clients[owner]
	q.clients[owner] = jobs[1:]
	if len(jobs) == 1 {
		q.ready.Remove(front)
	} else {
		q.ready.MoveToBack(front)
	}
	return jobs[0]
}

func activePool(r caddyapi.Route) bool {
	return !r.External && len(r.Upstreams) > 0
}

// Match Caddy's resolver preference when the emitted primary is a name.
func dynamicResolver(r caddyapi.Route) string {
	if r.BackendResolver != "" {
		return r.BackendResolver
	}
	if r.DNSResolverIP != "" {
		return r.DNSResolverIP
	}
	return r.DNSResolverViaWGPeerIP
}

func ownershipTarget(host string) pinTarget {
	return pinTarget{host: strings.ToLower(strings.TrimSpace(host)), ownership: true}
}

func (owners *tunnelOwners) forcePin() bool {
	return owners.active() && owners.enabled
}

func peerResolves(r caddyapi.Route) bool {
	return r.TunnelBound && r.ResolveNodeSide && !r.External
}

// Only the lookups run concurrently. Emission keeps the original route order.
func (s *Service) pinner(ctx context.Context, nodeID int64, infra *streamguard.InfraTargets, built []caddyapi.Route, clientIDs []int64, owners *tunnelOwners, lookup hostLookup) (pinFunc, hostLookup, bool) {
	s.pinMu.Lock()
	if s.pinTried == nil {
		s.pinTried = make(map[int64]*pinRound)
	}
	previous := s.pinTried[nodeID]
	if previous == nil {
		previous = &pinRound{}
		s.pinTried[nodeID] = previous
	}
	s.pinMu.Unlock()

	results := make(map[pinTarget]*pinLookup)
	var pending, refresh pinQueue
	waiting := make([]int, len(built))
	enqueue := func(i int, key pinTarget, dependency bool) {
		if key.ownership && (!owners.active() || tunnelAddr(key.host).IsValid()) {
			return
		}
		job := results[key]
		if job == nil {
			turn, done := previous.turns[key]
			job = &pinLookup{pinTarget: key, tried: done, pinTurn: turn}
			results[key] = job
		}
		if dependency {
			job.pools = append(job.pools, i)
			waiting[i]++
		}
		if job.started {
			return // a newly needed fallback already has a turn
		}
		// A shared target gets the earliest turn of any client using it.
		if job.tried && job.lastErr == nil {
			refresh.add(clientIDs[i], job)
		} else {
			pending.add(clientIDs[i], job)
		}
	}
	add := func(i int, host string, port int, dependency bool) {
		host = strings.TrimSpace(host)
		if host == "" || net.ParseIP(host) != nil || owners.reserved(tunnelAddr(host)) {
			return
		}
		if !owners.forcePin() && nodeResolvesHost(built[i], host) {
			if screenEmitted(infra, host, port) == nil {
				enqueue(i, ownershipTarget(host), dependency)
			}
			return
		}
		enqueue(i, pinTarget{host: host, port: port}, dependency)
	}
	pin := func(host string, port int) (pinEntry, error) {
		if job := results[pinTarget{host: host, port: port}]; job != nil && job.started {
			if job.skipped && job.err != nil {
				return pinEntry{}, errPinBudget
			}
			return job.entry, job.err
		}
		return pinEntry{}, streamguard.ErrUnresolved
	}
	ownership := func(_ context.Context, host string) ([]netip.Addr, error) {
		job := results[ownershipTarget(host)]
		if job == nil || !job.tried {
			return nil, errPinBudget
		}
		return job.addrs, job.lastErr
	}
	fallback := func(i int) {
		r := built[i]
		if !peerResolves(r) && needsPrimary(ctx, infra, r, pin, ownership, owners, clientIDs[i]) {
			add(i, r.UpstreamIP, r.UpstreamPort, false)
		}
	}
	for i, r := range built {
		pool := r.Kind != "redirect" && activePool(r)
		if host, port, ok := caddyapi.SSODialTarget(r); ok {
			add(i, host, port, pool)
		}
		if r.Kind == "redirect" {
			continue
		}
		if !pool && !peerResolves(r) {
			add(i, r.UpstreamIP, r.UpstreamPort, false)
		}
		for _, u := range r.Upstreams {
			add(i, u.Host, u.Port, pool)
		}
		if pool && waiting[i] == 0 {
			fallback(i)
		}
		for _, lr := range r.LocationRules {
			if lr.Action == "proxy" || lr.Action == "" {
				add(i, lr.UpstreamHost, lr.UpstreamPort, false)
			}
		}
	}
	phase, cancel := context.WithTimeoutCause(ctx, pinBudget, errPinBudget)
	defer cancel()
	s.runPinLookups(phase, infra, lookup, &pending, &refresh, func(job *pinLookup) {
		for _, i := range job.pools {
			waiting[i]--
			if waiting[i] == 0 {
				fallback(i)
			}
		}
	})
	return pin, ownership, (ctx.Err() == nil || errors.Is(context.Cause(ctx), errPinBudget)) && s.savePinRound(nodeID, previous, results)
}

// An interrupted refresh can use an earlier completed turn. Finish refreshing
// the skipped names before starting another round, regardless of publication.
func (s *Service) savePinRound(nodeID int64, previous *pinRound, results map[pinTarget]*pinLookup) bool {
	var unfinished, refreshing bool
	for _, job := range results {
		unfinished = unfinished || (job.skipped && !job.tried)
		refreshing = refreshing || (job.ownership && job.skipped)
	}
	next := &pinRound{turns: make(map[pinTarget]pinTurn)}
	for key, job := range results {
		if job.tried && (unfinished || job.ownership) {
			turn := job.pinTurn
			turn.refresh = job.ownership && (job.skipped || (!unfinished && !refreshing))
			next.turns[key] = turn
		}
	}
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	// A slower drift build must not overwrite a newer round.
	if s.pinTried[nodeID] == previous {
		s.pinTried[nodeID] = next
	}
	return unfinished
}

func needsPrimary(ctx context.Context, infra *streamguard.InfraTargets, r caddyapi.Route, pin pinFunc, lookup hostLookup, owners *tunnelOwners, client int64) bool {
	screen := screenerFor(ctx, infra, r, pin, lookup, owners, client)
	if screenSSO(&r, screen) != nil {
		return false
	}
	// Match emission: only mixed-name HTTPS pools retain all answers.
	mode := modePin
	if !poolPinnable(r) {
		mode = modeScreen
	}
	for _, u := range r.Upstreams {
		if _, _, err := screen(u.Host, u.Port, mode); err == nil {
			return false
		}
	}
	return true
}

// One dispatcher owns the queues and releases each fallback as soon as its
// dependencies finish. Never queue work in front of a busy worker.
func (s *Service) runPinLookups(phase context.Context, infra *streamguard.InfraTargets, lookup hostLookup, pending, refresh *pinQueue, complete func(*pinLookup)) {
	hasWork := func() bool { return pending.ready.Len()+refresh.ready.Len() > 0 }
	if !hasWork() {
		return
	}
	jobs := make(chan *pinLookup)
	done := make(chan *pinLookup)
	var workers sync.WaitGroup
	for range pinWorkers {
		workers.Go(func() {
			for job := range jobs {
				c, stop := context.WithTimeout(phase, pinLookupTimeout)
				if job.ownership {
					if !job.tried || job.refresh {
						addrs, err := lookup(c, job.host)
						job.skipped = errors.Is(err, errPinBudget)
						if !job.skipped {
							job.addrs, job.lastErr, job.tried = addrs, err, true
						}
					}
				} else {
					job.entry, job.err = s.pinHTTPTarget(c, infra, lookup, job, pinRetry)
				}
				stop()
				done <- job
			}
		})
	}
	// Reserve turns for both unfinished lookups and expired successful pins.
	refreshNext := false
	for active := 0; hasWork() || active > 0; {
		if active == pinWorkers || !hasWork() {
			complete(<-done)
			active--
			continue
		}
		q := pending
		if pending.ready.Len() == 0 || (refreshNext && refresh.ready.Len() > 0) {
			q = refresh
		}
		job := q.pop()
		if !job.started {
			refreshNext = q == pending
			job.started = true
			jobs <- job
			active++
		}
	}
	close(jobs)
	workers.Wait()
}

// A cached answer must still pass today's deny set on every address.
func (entry pinEntry) screen(ctx context.Context, infra *streamguard.InfraTargets, host string, port int) (pinEntry, error) {
	_, err := infra.PinHTTPBackendWithLookup(ctx, host, port, func(context.Context, string) ([]netip.Addr, error) {
		return entry.addrs, nil
	})
	return entry, err
}

func (s *Service) pinHTTPTarget(ctx context.Context, infra *streamguard.InfraTargets, lookup hostLookup, job *pinLookup, retry time.Duration) (pinEntry, error) {
	host, port := job.host, job.port
	if err := screenEmitted(infra, host, port); err != nil {
		return pinEntry{}, err
	}
	if job.lastErr != nil && !errors.Is(job.lastErr, streamguard.ErrUnresolved) {
		return pinEntry{}, job.lastErr
	}
	key := fmt.Sprintf("%s|%d", strings.TrimSpace(host), port)
	pinnedAddrs.Lock()
	cached := pinnedAddrs.m[key]
	pinnedAddrs.Unlock()
	// Unstarted lookups can use a previous pin but must still get a turn next push.
	fresh := time.Now().Before(cached.retryAfter) || time.Since(cached.at) < pinFresh
	if job.lastErr != nil || fresh || ctx.Err() != nil {
		job.skipped = job.lastErr == nil && !fresh
		if cached.addr == "" {
			return pinEntry{}, fmt.Errorf("%w: %s", streamguard.ErrUnresolved, host)
		}
		return cached.screen(ctx, infra, host, port)
	}
	var addrs []netip.Addr
	addr, err := infra.PinHTTPBackendWithLookup(ctx, host, port, func(ctx context.Context, host string) ([]netip.Addr, error) {
		var err error
		addrs, err = lookup(ctx, host)
		return addrs, err
	})
	if err != nil && !errors.Is(err, streamguard.ErrUnresolved) && !errors.Is(err, context.DeadlineExceeded) {
		job.tried, job.lastErr = true, err
		return pinEntry{}, err
	}
	// PinHTTPBackend reports both timeouts as ErrUnresolved. Only a full
	// lookup gets a retry delay. A truncated fallback needs the next
	// build's budget before the failed pool members get another turn.
	job.skipped = err != nil && errors.Is(context.Cause(ctx), errPinBudget)
	job.tried = job.tried || !job.skipped
	if !job.skipped && err != nil {
		job.lastErr = streamguard.ErrUnresolved
	}
	pinnedAddrs.Lock()
	now := time.Now()
	if err == nil {
		entry := pinEntry{addr: addr, addrs: addrs, at: now}
		pinnedAddrs.m[key] = entry
		pinnedAddrs.Unlock()
		return entry, nil
	}
	// A concurrent push may already have refreshed the address.
	cached = pinnedAddrs.m[key]
	if retry > 0 && !job.skipped && !errors.Is(ctx.Err(), context.Canceled) && now.Sub(cached.at) >= pinFresh {
		if now.After(pinnedAddrs.nextSweep) {
			for k, entry := range pinnedAddrs.m {
				if entry.addr == "" && !now.Before(entry.retryAfter) {
					delete(pinnedAddrs.m, k)
				}
			}
			pinnedAddrs.nextSweep = now.Add(retry)
		}
		cached.retryAfter = now.Add(retry)
		pinnedAddrs.m[key] = cached
	}
	pinnedAddrs.Unlock()
	if cached.addr == "" {
		return pinEntry{}, err
	}
	if s.Logger != nil {
		s.Logger.Warn("backend name did not resolve; keeping last screened address",
			"host", host, "pinned", cached.addr, "age", time.Since(cached.at).String())
	}
	return cached.screen(ctx, infra, host, port)
}

// screenHTTPRoutes screens every built route and pins every backend name the
// panel can resolve to the address it screened. A route whose primary or SSO
// target is refused stays in the set flagged TargetRejected, so it is emitted
// as a terminal 503 for its host/path rather than left to a broader route.
// ids follows the same permutation as built.
func screenHTTPRoutes(ctx, dnsCtx context.Context, infra *streamguard.InfraTargets, built []caddyapi.Route, ids, clientIDs []int64, pin pinFunc, lookup hostLookup, owners *tunnelOwners) ([]caddyapi.Route, []int64, []httpDrop, error) {
	// Route workers only coordinate results. All routes share one target
	// queue so a single pool can use idle workers without multiplying the limit.
	targets := make(chan func())
	var workers sync.WaitGroup
	for range buildDNSWorkers {
		workers.Go(func() {
			for job := range targets {
				job()
			}
		})
	}
	type result struct {
		addr, sni string
		err       error
	}
	outRoutes := make([]caddyapi.Route, len(built))
	outIDs := make([]int64, len(built))
	copy(outIDs, ids)
	dropsByRoute := make([][]httpDrop, len(built))
	// The DNS deadline must not cancel reads of persisted origin pins.
	boundedLookup := func(_ context.Context, host string) ([]netip.Addr, error) {
		addrs, err := lookup(dnsCtx, host)
		if dnsCtx.Err() != nil {
			return nil, errPinBudget
		}
		return addrs, err
	}
	screenRoute := func(i int) (caddyapi.Route, []httpDrop) {
		r := built[i]
		var drops []httpDrop
		reject := func(part string, err error) (caddyapi.Route, []httpDrop) {
			drops = append(drops, httpDrop{r, part, err})
			r.TargetRejected = true
			return r, drops
		}
		client := clientIDs[i]
		screen := screenerFor(ctx, infra, r, pin, boundedLookup, owners, client)
		var pending sync.WaitGroup
		submit := func(job func()) {
			pending.Add(1)
			targets <- func() {
				defer pending.Done()
				job()
			}
		}
		check := func(dst *result, host string, port int, mode screenMode) {
			submit(func() { dst.addr, dst.sni, dst.err = screen(host, port, mode) })
		}
		// A redirect route still emits the SSO subroutes, so the provider is
		// screened before any shortcut.
		var ssoErr error
		ssoResolver := r.SSOResolver
		if r.SSOProviderURL != "" {
			submit(func() {
				provider := built[i]
				ssoErr = screenSSO(&provider, screen)
				ssoResolver = provider.SSOResolver
			})
		}
		if r.Kind == "redirect" {
			pending.Wait()
			if ssoErr != nil {
				return reject("sso provider", ssoErr)
			}
			r.SSOResolver = ssoResolver
			return r, drops
		}
		// A static pool only needs the primary if every member is refused.
		poolActive := activePool(r)
		primaryMode := modePin
		if peerResolves(r) {
			primaryMode = modePeer
		}
		var primary result
		if !poolActive {
			check(&primary, r.UpstreamIP, r.UpstreamPort, primaryMode)
		}
		poolMode := modePin
		if !poolPinnable(r) {
			poolMode = modeScreen
		}
		pool := make([]result, len(r.Upstreams))
		for i, u := range r.Upstreams {
			check(&pool[i], u.Host, u.Port, poolMode)
		}
		locations := make([]result, len(r.LocationRules))
		for i, lr := range r.LocationRules {
			if lr.Action == "proxy" || lr.Action == "" {
				check(&locations[i], lr.UpstreamHost, lr.UpstreamPort, modePin)
			}
		}
		pending.Wait()
		// Apply decisions in configuration order, including rejection priority.
		if ssoErr != nil {
			return reject("sso provider", ssoErr)
		}
		r.SSOResolver = ssoResolver
		ups := r.Upstreams[:0:0]
		poolSNI := ""
		for i, u := range r.Upstreams {
			p := pool[i]
			if p.err != nil {
				drops = append(drops, httpDrop{r, "upstream", p.err})
				continue
			}
			u.Host = p.addr
			if p.sni != "" {
				poolSNI = p.sni
			}
			ups = append(ups, u)
		}
		r.Upstreams = ups
		if poolActive && len(ups) > 0 {
			// A stored resolver would override the screened pool in Caddy.
			r.PinnedSNI = poolSNI
			r.BackendResolver, r.DNSResolverIP, r.DNSResolverViaWGPeerIP = "", "", ""
		} else {
			if poolActive {
				check(&primary, r.UpstreamIP, r.UpstreamPort, primaryMode)
				pending.Wait()
			}
			if primary.err != nil {
				return reject("primary backend", primary.err)
			}
			r.UpstreamIP, r.PinnedSNI = primary.addr, primary.sni
			if net.ParseIP(primary.addr) != nil {
				r.BackendResolver, r.DNSResolverIP, r.DNSResolverViaWGPeerIP = "", "", ""
			} else if resolver := dynamicResolver(r); resolver != "" {
				// A DNS server may be on the management mesh. Only the
				// tunnel reservation applies to the selected resolver.
				a, err := netip.ParseAddr(strings.TrimSpace(resolver))
				if err != nil {
					return reject("primary backend", err)
				}
				if err := owners.checkAddrs(client, []netip.Addr{a}); err != nil {
					return reject("primary backend", err)
				}
			}
		}
		rules := r.LocationRules[:0:0]
		for i, lr := range r.LocationRules {
			// "" renders as a proxy rule too.
			if lr.Action == "proxy" || lr.Action == "" {
				p := locations[i]
				if p.err != nil {
					drops = append(drops, httpDrop{r, "location rule", p.err})
					// Dropping the rule would hand its path to the primary
					// backend; block it instead.
					lr = caddyapi.LocationRule{Path: lr.Path, Action: "block"}
				} else {
					lr.UpstreamHost, lr.PinnedSNI = p.addr, p.sni
				}
			}
			rules = append(rules, lr)
		}
		r.LocationRules = rules
		return r, drops
	}

	// Keep route, ID and audit order independent of lookup completion order.
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(buildDNSWorkers, len(built)) {
		wg.Go(func() {
			for i := range jobs {
				outRoutes[i], dropsByRoute[i] = screenRoute(i)
			}
		})
	}
	for i := range built {
		if ctx.Err() != nil {
			break
		}
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	close(targets)
	workers.Wait()
	// Expiring the DNS budget only stops lookups. Finish screening literals,
	// cached answers and unresolved targets unless the push itself was cancelled.
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, fmt.Errorf("HTTP target screening incomplete: %w", err)
	}
	return outRoutes, outIDs, slices.Concat(dropsByRoute...), nil
}

// Only the operator waiver covers the whole route. An allow-listed external
// origin does not waive screening of other location and SSO targets.
func nodeResolvesHost(r caddyapi.Route, host string) bool {
	if r.ExternalWildcard && strings.EqualFold(host, r.UpstreamIP) {
		return false
	}
	return r.ResolveNodeSide || (nodeResolves(r) && strings.EqualFold(host, strings.TrimSpace(r.UpstreamIP)))
}

// Keep all exact-origin answers across restarts, including refused ones.
// A DNS outage must not turn a known tunnel address back into a name.
func originAnswers(ctx context.Context, db *sql.DB, host string, addrs []netip.Addr) ([]netip.Addr, error) {
	name := strings.ToLower(strings.TrimSuffix(host, "."))
	key := fmt.Sprintf("routes.origin_pin.%x", sha256.Sum256([]byte(name)))
	if len(addrs) > 0 {
		raw, err := json.Marshal(addrs)
		if err != nil {
			return nil, err
		}
		_, err = db.ExecContext(ctx, store.UpsertSettingSQL(), key, string(raw), false)
		return addrs, err
	}
	var raw string
	err := db.QueryRowContext(ctx, "SELECT value FROM settings WHERE `key` = ?", key).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(raw), &addrs); err != nil || len(addrs) == 0 {
		return nil, errors.New("invalid stored origin pin")
	}
	for _, a := range addrs {
		if !a.IsValid() || a.Zone() != "" {
			return nil, errors.New("invalid stored origin pin")
		}
	}
	return addrs, nil
}

func preferredAddress(addrs []netip.Addr, ipv6 bool) string {
	best := ""
	for _, a := range addrs {
		best = streamguard.PreferredHTTPAddress(best, a.Unmap().String(), ipv6)
	}
	return best
}

func screenerFor(ctx context.Context, infra *streamguard.InfraTargets, r caddyapi.Route, pin pinFunc, lookup hostLookup, owners *tunnelOwners, client int64) func(host string, port int, mode screenMode) (string, string, error) {
	return func(host string, port int, mode screenMode) (string, string, error) {
		host = strings.TrimSpace(host)
		if host == "" {
			return host, "", nil
		}
		// Legacy numeric peer addresses must be screened and dialed alike.
		if a := tunnelAddr(host); a.IsValid() && net.ParseIP(host) == nil {
			if owners.reserved(a) {
				host = a.String()
			}
		}
		waived := nodeResolvesHost(r, host)
		if net.ParseIP(host) != nil || mode == modePeer || (waived && !owners.forcePin()) {
			if err := screenEmitted(infra, host, port); err != nil {
				return host, "", err
			}
			if mode == modePeer && !tunnelAddr(host).IsValid() {
				return host, "", nil
			}
			if waived && owners.active() && !tunnelAddr(host).IsValid() {
				addrs, err := lookup(ctx, host)
				if ctx.Err() != nil || errors.Is(err, errPinBudget) {
					return host, "", streamguard.ErrUnresolved
				}
				return host, "", owners.checkAddrs(client, addrs)
			}
			return host, "", owners.checkHost(ctx, lookup, client, host)
		}
		entry, err := pin(host, port)
		interrupted := errors.Is(err, errPinBudget)
		if interrupted {
			entry = pinEntry{} // never persist or dial a partial answer
		} else if err != nil && (!waived || !errors.Is(err, streamguard.ErrUnresolved)) {
			return host, "", err
		}
		if waived && owners.origins != nil && r.External && strings.EqualFold(host, r.UpstreamIP) {
			// Save all answers before checking ownership, even on a cache hit.
			entry.addrs, err = originAnswers(ctx, owners.origins, host, entry.addrs)
			if err != nil {
				return host, "", err
			}
			if len(entry.addrs) > 0 {
				if _, err := entry.screen(ctx, infra, host, port); err != nil {
					return host, "", err
				}
			}
		}
		addr := entry.addr
		if len(entry.addrs) > 0 {
			err = owners.checkAddrs(client, entry.addrs)
			addr = preferredAddress(entry.addrs, r.DNSAddressFamily == "ipv6")
		} else if interrupted {
			// Only a restored, screened address can cover an incomplete lookup.
			return host, "", streamguard.ErrUnresolved
		} else if waived && addr == "" {
			return host, "", screenEmitted(infra, host, port)
		} else {
			err = owners.checkHost(ctx, lookup, client, addr)
		}
		if err == nil && r.ExternalWildcard {
			// The deny set allows RFC1918; a wildcard origin must stay public.
			err = security.ValidateOutboundHost(context.Background(), addr)
		}
		if err != nil || mode == modeScreen || addr == host {
			return host, "", err
		}
		return addr, host, nil
	}
}

// screenSSO screens the route's SSO provider dial target and pins it. The
// provider feeds the UNAUTHENTICATED /outpost.goauthentik.io/* passthrough as
// well as the forward-auth subrequest, so it is a tenant-controlled dial
// target like any other (HPG-SEC-001b); the emitted config dials the screened
// address while SNI and the Host header keep the provider name.
func screenSSO(r *caddyapi.Route, screen func(string, int, screenMode) (string, string, error)) error {
	host, port, ok := caddyapi.SSODialTarget(*r)
	if !ok {
		if strings.TrimSpace(r.SSOProviderURL) == "" {
			return nil
		}
		return errors.New("provider URL has no dialable host:port")
	}
	addr, sni, err := screen(host, port, modePin)
	if err != nil {
		return err
	}
	if sni != "" {
		r.SSOResolver = addr
	}
	return nil
}

// nodeResolves reports whether the NODE, not the panel, picks the address
// behind this route's names. Nothing screens what DNS answers then, so it is
// an operator decision (super_admin waiver / allow-listed external origin) -
// a tunnel, a bound peer or a custom resolver must never grant it by itself.
// A wildcard-only external origin had no operator consent, so it is pinned.
func nodeResolves(r caddyapi.Route) bool {
	return r.ResolveNodeSide || (r.External && !r.ExternalWildcard)
}

// tunnelBackendDial returns the address a tunnel-bound route dials for its
// backend: a name collapses to the peer address the panel already screened,
// unless the operator waived panel-side resolution (HPG-SEC-001a).
func tunnelBackendDial(external, resolveNodeSide bool, backend, peerIP string) string {
	if external || resolveNodeSide || peerIP == "" || backend == "" || tunnelAddr(backend).IsValid() {
		return backend
	}
	return peerIP
}

// poolPinnable reports whether the members of a multi-backend pool may be
// pinned. One transport carries one server_name, so an https pool spread over
// several hostnames keeps its names - each dial then derives its own SNI.
func poolPinnable(r caddyapi.Route) bool {
	if r.UpstreamScheme != "https" {
		return true
	}
	name := ""
	for _, u := range r.Upstreams {
		h := strings.TrimSpace(u.Host)
		if h == "" || net.ParseIP(h) != nil {
			continue
		}
		if name != "" && !strings.EqualFold(name, h) {
			return false
		}
		name = h
	}
	return true
}

// screenEmitted applies the deny set without resolving.
func screenEmitted(infra *streamguard.InfraTargets, host string, port int) error {
	if strings.TrimSpace(host) == "" {
		return nil
	}
	// Socket and file-descriptor upstreams name no address, so the deny set
	// cannot see them; reject the whole shape before screening the rest.
	if err := caddyapi.ScreenDialTarget(host); err != nil {
		return err
	}
	return infra.ScreenHTTPTargetLiteral(host, port)
}

// firstErrOf returns the first non-nil error.
func firstErrOf(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return nil
}
