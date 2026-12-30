// Emission-time screening of tenant-controlled HTTP proxy targets.
package routes

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/host-yt/caddy-proxy-manager/internal/audit"
	"github.com/host-yt/caddy-proxy-manager/internal/caddyapi"
	"github.com/host-yt/caddy-proxy-manager/internal/security"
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
func (s *Service) screenHTTPTargets(ctx context.Context, nodeID int64, built []caddyapi.Route, ids, clientIDs []int64) ([]caddyapi.Route, []int64, []httpDrop, bool, error) {
	if len(built) == 0 {
		s.savePinRound(nodeID, nil)
		return built, ids, nil, false, nil
	}
	infra, err := streamguard.LoadInfraTargets(ctx, s.DB)
	if err != nil {
		return nil, nil, nil, false, fmt.Errorf("http target screening unavailable: %w", err)
	}
	pin, unfinished := s.pinner(ctx, nodeID, infra, built, clientIDs)
	outRoutes, outIDs, drops := screenHTTPSet(infra, built, ids, pin)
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
	modePin     screenMode = iota // dialed and pinnable: resolve, screen, emit the address
	modeScreen                    // dialed but not pinnable: resolve and screen, emit the name
	modeLiteral                   // not dialed here, or resolved on the node: deny set only
)

// pinFunc screens one dial target and returns the address to emit for it:
// the host itself when it is a literal or must stay a name, the resolved
// address when the panel pins it.
type pinFunc func(host string, port int) (string, error)

// pinEntry is the last address a backend name screened to.
type pinEntry struct {
	addr       string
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

// pinResolve is a var so the cache behaviour can be exercised without DNS.
var pinResolve = func(ctx context.Context, infra *streamguard.InfraTargets, host string, port int) (string, error) {
	return infra.PinHTTPBackend(ctx, host, port)
}

type pinTarget struct {
	host string
	port int
}

// A turn records the DNS outcome, independently of the address cache.
// Failures wait for the round to finish. Successful names can refresh.
type pinRound map[pinTarget]error

type pinLookup struct {
	pinTarget
	pools   []int // routes waiting for this member or SSO provider
	started bool
	tried   bool
	skipped bool
	lastErr error
	addr    string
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

// Only the lookups run concurrently. Emission keeps the original route order.
func (s *Service) pinner(ctx context.Context, nodeID int64, infra *streamguard.InfraTargets, built []caddyapi.Route, clientIDs []int64) (pinFunc, bool) {
	s.pinMu.Lock()
	tried := s.pinTried[nodeID]
	s.pinMu.Unlock()

	results := make(map[pinTarget]*pinLookup)
	var pending, refresh pinQueue
	waiting := make([]int, len(built))
	add := func(i int, host string, port int, dependency bool) {
		host = strings.TrimSpace(host)
		if host == "" || nodeResolvesHost(built[i], host) || net.ParseIP(host) != nil {
			return
		}
		key := pinTarget{host, port}
		job := results[key]
		if job == nil {
			lastErr, done := tried[key]
			job = &pinLookup{pinTarget: key, tried: done, lastErr: lastErr}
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
	pin := func(host string, port int) (string, error) {
		if job := results[pinTarget{host, port}]; job != nil && job.started {
			return job.addr, job.err
		}
		return "", streamguard.ErrUnresolved
	}
	fallback := func(i int) {
		r := built[i]
		if needsPrimary(infra, r, pin) {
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
		if !pool {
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
	s.runPinLookups(phase, infra, &pending, &refresh, func(job *pinLookup) {
		for _, i := range job.pools {
			waiting[i]--
			if waiting[i] == 0 {
				fallback(i)
			}
		}
	})
	return pin, ctx.Err() == nil && s.savePinRound(nodeID, results)
}

// Keep progress only while a lookup still needs a turn. Report that fact
// for this snapshot even if no lookup managed to finish.
func (s *Service) savePinRound(nodeID int64, results map[pinTarget]*pinLookup) bool {
	var completed pinRound
	for _, job := range results {
		// Interrupting an optional refresh does not undo a completed
		// turn. Otherwise a slow successful set can retry forever.
		if job.skipped && !job.tried {
			completed = make(pinRound)
			break
		}
	}
	if completed != nil {
		for key, job := range results {
			if job.tried {
				completed[key] = job.lastErr
			}
		}
	}
	s.pinMu.Lock()
	defer s.pinMu.Unlock()
	if len(completed) == 0 {
		delete(s.pinTried, nodeID)
	} else {
		if s.pinTried == nil {
			s.pinTried = make(map[int64]pinRound)
		}
		s.pinTried[nodeID] = completed
	}
	return completed != nil
}

func needsPrimary(infra *streamguard.InfraTargets, r caddyapi.Route, pin pinFunc) bool {
	screen := screenerFor(infra, r, pin)
	if screenSSO(&r, screen) != nil || screenEmitted(infra, r.UpstreamIP, r.UpstreamPort) != nil {
		return false
	}
	for _, u := range r.Upstreams {
		if _, _, err := screen(u.Host, u.Port, modeScreen); err == nil {
			return false
		}
	}
	return true
}

// One dispatcher owns the queues and releases each fallback as soon as its
// dependencies finish. Never queue work in front of a busy worker.
func (s *Service) runPinLookups(phase context.Context, infra *streamguard.InfraTargets, pending, refresh *pinQueue, complete func(*pinLookup)) {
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
				job.addr, job.err = job.resolve(c, infra, s.Logger)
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

func (job *pinLookup) resolve(ctx context.Context, infra *streamguard.InfraTargets, logger *slog.Logger) (string, error) {
	host, port := job.host, job.port
	if err := infra.ScreenHTTPTargetLiteral(host, port); err != nil {
		return "", err
	}
	if job.lastErr != nil && !errors.Is(job.lastErr, streamguard.ErrUnresolved) {
		return "", job.lastErr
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
			return "", fmt.Errorf("%w: %s", streamguard.ErrUnresolved, host)
		}
		return cached.addr, infra.ScreenHTTPTargetLiteral(cached.addr, port)
	}
	addr, err := pinResolve(ctx, infra, host, port)
	if err != nil && !errors.Is(err, streamguard.ErrUnresolved) && !errors.Is(err, context.DeadlineExceeded) {
		job.tried, job.lastErr = true, err
		return "", err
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
		pinnedAddrs.m[key] = pinEntry{addr: addr, at: now}
		pinnedAddrs.Unlock()
		return addr, nil
	}
	// A concurrent push may already have refreshed the address.
	cached = pinnedAddrs.m[key]
	if !job.skipped && !errors.Is(ctx.Err(), context.Canceled) && now.Sub(cached.at) >= pinFresh {
		if now.After(pinnedAddrs.nextSweep) {
			for k, entry := range pinnedAddrs.m {
				if entry.addr == "" && !now.Before(entry.retryAfter) {
					delete(pinnedAddrs.m, k)
				}
			}
			pinnedAddrs.nextSweep = now.Add(pinRetry)
		}
		cached.retryAfter = now.Add(pinRetry)
		pinnedAddrs.m[key] = cached
	}
	pinnedAddrs.Unlock()
	if cached.addr == "" {
		return "", err
	}
	if logger != nil {
		logger.Warn("backend name did not resolve; keeping last screened address",
			"host", host, "pinned", cached.addr, "age", time.Since(cached.at).String())
	}
	return cached.addr, infra.ScreenHTTPTargetLiteral(cached.addr, port)
}

// screenHTTPSet screens every built route and pins every backend name the
// panel can resolve to the address it screened. A route whose primary or SSO
// target is refused stays in the set flagged TargetRejected, so it is emitted
// as a terminal 503 for its host/path rather than left to a broader route.
// Pure apart from pin, so the policy is testable without a DB or a resolver.
// ids follows the same permutation as built.
func screenHTTPSet(infra *streamguard.InfraTargets, built []caddyapi.Route, ids []int64, pin pinFunc) ([]caddyapi.Route, []int64, []httpDrop) {
	outRoutes := make([]caddyapi.Route, 0, len(built))
	outIDs := make([]int64, 0, len(ids))
	var drops []httpDrop
	for i, r := range built {
		reject := func(part string, err error) {
			drops = append(drops, httpDrop{r, part, err})
			r.TargetRejected = true
			outRoutes, outIDs = append(outRoutes, r), append(outIDs, idAt(ids, i))
		}
		screen := screenerFor(infra, r, pin)
		// A redirect route still emits the SSO subroutes, so the provider is
		// screened before any shortcut.
		if err := screenSSO(&r, screen); err != nil {
			reject("sso provider", err)
			continue
		}
		if r.Kind == "redirect" {
			outRoutes, outIDs = append(outRoutes, r), append(outIDs, idAt(ids, i))
			continue
		}
		// A pool overrides the single dial, so with one present the primary
		// is deny-set screened only: nothing dials it, and a name nobody
		// dials must not be able to drop the route.
		poolActive := activePool(r)
		primaryMode := modePin
		if poolActive {
			primaryMode = modeLiteral
		}
		addr, sni, err := screen(r.UpstreamIP, r.UpstreamPort, primaryMode)
		if err != nil {
			reject("primary backend", err)
			continue
		}
		r.UpstreamIP, r.PinnedSNI = addr, sni
		// The panel picked the address, so a stored resolver decides nothing:
		// drop it rather than emit a dynamic upstream that is ignored. With a
		// pool the resolver would instead override the pool and dial the
		// deny-set-only primary name, so it goes there too.
		if !nodeResolves(r) && (poolActive || net.ParseIP(r.UpstreamIP) != nil) {
			r.BackendResolver, r.DNSResolverIP, r.DNSResolverViaWGPeerIP = "", "", ""
		}
		ups := r.Upstreams[:0:0]
		poolSNI, poolMode := "", modePin
		if !poolPinnable(r) {
			poolMode = modeScreen
		}
		for _, u := range r.Upstreams {
			addr, sni, err := screen(u.Host, u.Port, poolMode)
			if err != nil {
				drops = append(drops, httpDrop{r, "upstream", err})
				continue
			}
			u.Host = addr
			if sni != "" {
				poolSNI = sni
			}
			ups = append(ups, u)
		}
		r.Upstreams = ups
		if poolActive && len(ups) == 0 {
			// Every member dropped: the renderer falls back to the single
			// dial, so the primary is dialed after all and must be pinned
			// like any other live target, not just deny-set screened.
			addr, sni, err := screen(r.UpstreamIP, r.UpstreamPort, modePin)
			if err != nil {
				reject("primary backend", err)
				continue
			}
			r.UpstreamIP, r.PinnedSNI = addr, sni
		}
		if poolActive && poolSNI != "" {
			r.PinnedSNI = poolSNI
		}
		rules := r.LocationRules[:0:0]
		for _, lr := range r.LocationRules {
			// "" renders as a proxy rule too.
			if lr.Action == "proxy" || lr.Action == "" {
				addr, sni, err := screen(lr.UpstreamHost, lr.UpstreamPort, modePin)
				if err != nil {
					drops = append(drops, httpDrop{r, "location rule", err})
					// Dropping the rule would hand its path to the primary
					// backend; block it instead.
					lr = caddyapi.LocationRule{Path: lr.Path, Action: "block"}
				} else {
					lr.UpstreamHost, lr.PinnedSNI = addr, sni
				}
			}
			rules = append(rules, lr)
		}
		r.LocationRules = rules
		outRoutes, outIDs = append(outRoutes, r), append(outIDs, idAt(ids, i))
	}
	return outRoutes, outIDs, drops
}

// Only the operator waiver covers the whole route. An allow-listed external
// origin does not waive screening of other location and SSO targets.
func nodeResolvesHost(r caddyapi.Route, host string) bool {
	return r.ResolveNodeSide || (nodeResolves(r) && strings.EqualFold(host, strings.TrimSpace(r.UpstreamIP)))
}

func screenerFor(infra *streamguard.InfraTargets, r caddyapi.Route, pin pinFunc) func(host string, port int, mode screenMode) (string, string, error) {
	return func(host string, port int, mode screenMode) (string, string, error) {
		host = strings.TrimSpace(host)
		if host == "" {
			return host, "", nil
		}
		if nodeResolvesHost(r, host) {
			mode = modeLiteral
		}
		if mode == modeLiteral || net.ParseIP(host) != nil {
			// Deny set only: a name the node resolves has to reach it as a
			// name, and a target nobody dials must not drop the route.
			return host, "", screenEmitted(infra, host, port)
		}
		addr, err := pin(host, port)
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
	if external || resolveNodeSide || peerIP == "" || backend == "" || looksLikeIP(backend) {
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

func idAt(ids []int64, i int) int64 {
	if i < len(ids) {
		return ids[i]
	}
	return 0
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
