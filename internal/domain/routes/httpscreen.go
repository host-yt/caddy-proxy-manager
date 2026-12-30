// Emission-time screening of tenant-controlled HTTP proxy targets.
package routes

import (
	"context"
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
func (s *Service) screenHTTPTargets(ctx context.Context, built []caddyapi.Route, ids []int64, owners tunnelOwners, clients map[int64]int64) ([]caddyapi.Route, []int64, []httpDrop, error) {
	if len(built) == 0 {
		return built, ids, nil, nil
	}
	infra, err := streamguard.LoadInfraTargets(ctx, s.DB)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("http target screening unavailable: %w", err)
	}
	outRoutes, outIDs, drops, err := screenOwnedHTTPSet(ctx, infra, built, ids, s.pinHTTPTarget, owners, clients)
	if err != nil {
		return nil, nil, nil, err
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
	return outRoutes, outIDs, drops, nil
}

// screenMode says how one dial target of a route is handled.
type screenMode int

const (
	modePin     screenMode = iota // dialed and pinnable: resolve, screen, emit the address
	modeScreen                    // dialed but not pinnable: resolve and screen, emit the name
	modeLiteral                   // unused primary: deny set only
)

type pinFunc func(context.Context, *streamguard.InfraTargets, hostLookup, string, int) (pinEntry, error)

// Names kept for per-member TLS SNI need the entire screened answer set.
type pinEntry struct {
	addr  string
	addrs []netip.Addr
	at    time.Time
}

// pinnedAddrs survives across pushes on purpose. A backend name that once
// screened clean keeps its address when DNS later fails, so an outage (or a
// hostile answer that is simply withheld) freezes the destination instead of
// handing the name back to the node to resolve.
var pinnedAddrs = struct {
	sync.Mutex
	m map[string]pinEntry
}{m: map[string]pinEntry{}}

// pinFresh bounds how often one name is looked up again; emission runs on
// every push over every route, so without it a push is a DNS storm.
const pinFresh = 30 * time.Second

// pinLookupTimeout caps one lookup: a backend whose DNS server has gone dark
// must not spend the whole push deadline that every other route shares.
const pinLookupTimeout = 3 * time.Second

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
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return lookupTunnelHost(ctx, host)
			})
			seen[key] = resolve
		}
		mu.Unlock()
		return resolve()
	}
}

func (s *Service) pinHTTPTarget(ctx context.Context, infra *streamguard.InfraTargets, lookup hostLookup, host string, port int) (pinEntry, error) {
	key := fmt.Sprintf("%s|%d", strings.TrimSpace(host), port)
	pinnedAddrs.Lock()
	cached, ok := pinnedAddrs.m[key]
	pinnedAddrs.Unlock()
	// Feed cached answers through the same screen as a fresh lookup. Only
	// DNS failure permits fallback, and fallback never renews the entry.
	var fresh []netip.Addr
	addr, err := infra.PinHTTPBackendWithLookup(ctx, host, port, func(ctx context.Context, host string) ([]netip.Addr, error) {
		if ok && time.Since(cached.at) < pinFresh {
			return cached.addrs, nil
		}
		addrs, err := lookup(ctx, host)
		if err != nil || len(addrs) == 0 {
			if !ok {
				return nil, streamguard.ErrUnresolved
			}
			if s.Logger != nil {
				s.Logger.Warn("backend name did not resolve; keeping last screened address",
					"host", host, "pinned", cached.addr, "age", time.Since(cached.at).String())
			}
			return cached.addrs, nil
		}
		fresh = addrs
		return addrs, nil
	})
	if err != nil {
		return pinEntry{}, err
	}
	if fresh == nil {
		return cached, nil
	}
	entry := pinEntry{addr: addr, addrs: fresh, at: time.Now()}
	pinnedAddrs.Lock()
	pinnedAddrs.m[key] = entry
	pinnedAddrs.Unlock()
	return entry, nil
}

// screenOwnedHTTPSet screens every built route and pins every backend name the
// panel can resolve to the address it screened. A route whose primary or SSO
// target is refused stays in the set flagged TargetRejected, so it is emitted
// as a terminal 503 for its host/path rather than left to a broader route.
// ids follows the same permutation as built.
func screenOwnedHTTPSet(ctx context.Context, infra *streamguard.InfraTargets, built []caddyapi.Route, ids []int64, pin pinFunc, owners tunnelOwners, clients map[int64]int64) ([]caddyapi.Route, []int64, []httpDrop, error) {
	dnsCtx, cancel := context.WithTimeout(ctx, buildDNSBudget)
	defer cancel()
	lookup := newBuildLookup()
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
	screenRoute := func(i int) (caddyapi.Route, []httpDrop) {
		r := built[i]
		var drops []httpDrop
		reject := func(part string, err error) (caddyapi.Route, []httpDrop) {
			drops = append(drops, httpDrop{r, part, err})
			r.TargetRejected = true
			return r, drops
		}
		client := clients[outIDs[i]]
		screen := screenerFor(dnsCtx, infra, r, pin, lookup, owners, client)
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
		// A dynamic resolver takes precedence over a static pool in Caddy.
		resolver := r.BackendResolver
		if resolver == "" {
			resolver = r.DNSResolverIP
		}
		if resolver == "" {
			resolver = r.DNSResolverViaWGPeerIP
		}
		dynamic := nodeResolves(r) && resolver != "" && net.ParseIP(r.UpstreamIP) == nil
		var resolverErr error
		if dynamic {
			submit(func() { resolverErr = owners.checkHost(dnsCtx, lookup, client, resolver) })
		}
		poolActive := !dynamic && !r.External && len(r.Upstreams) > 0
		primaryMode := modePin
		if poolActive {
			primaryMode = modeLiteral
		}
		var primary result
		check(&primary, r.UpstreamIP, r.UpstreamPort, primaryMode)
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
		if err := firstErrOf(resolverErr, primary.err); err != nil {
			return reject("primary backend", err)
		}
		r.UpstreamIP, r.PinnedSNI = primary.addr, primary.sni
		// The panel picked the address, so a stored resolver decides nothing:
		// drop it rather than emit a dynamic upstream that is ignored. With a
		// pool the resolver would instead override the pool and dial the
		// deny-set-only primary name, so it goes there too.
		if !nodeResolves(r) && (poolActive || net.ParseIP(r.UpstreamIP) != nil) {
			r.BackendResolver, r.DNSResolverIP, r.DNSResolverViaWGPeerIP = "", "", ""
		}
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
		if poolActive && len(ups) == 0 {
			// Every member dropped: the renderer falls back to the single
			// dial, so the primary is dialed after all and must be pinned
			// like any other live target, not just deny-set screened.
			check(&primary, r.UpstreamIP, r.UpstreamPort, modePin)
			pending.Wait()
			if primary.err != nil {
				return reject("primary backend", primary.err)
			}
			r.UpstreamIP, r.PinnedSNI = primary.addr, primary.sni
		}
		if poolActive && poolSNI != "" {
			r.PinnedSNI = poolSNI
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

// screenerFor returns the screen+pin policy for one route. Pinning is what
// keeps a screened destination from moving under a later DNS answer, so it is
// skipped only where an operator accepted that nothing screens the answer:
// the super_admin node-side waiver and allow-listed external origins.
func screenerFor(ctx context.Context, infra *streamguard.InfraTargets, r caddyapi.Route, pin pinFunc, lookup hostLookup, owners tunnelOwners, client int64) func(host string, port int, mode screenMode) (string, string, error) {
	// The super_admin waiver covers the whole route. An allow-listed external
	// origin covers only that origin: location and SSO targets on the same
	// route were never approved, so they are pinned like any other name.
	waivedOrigin := ""
	if nodeResolves(r) && !r.ResolveNodeSide {
		waivedOrigin = strings.TrimSpace(r.UpstreamIP)
	}
	return func(host string, port int, mode screenMode) (string, string, error) {
		host = strings.TrimSpace(host)
		if host == "" {
			return host, "", nil
		}
		if mode == modeLiteral {
			// A pool replaces this primary. Recheck if the pool empties.
			return host, "", screenEmitted(infra, host, port)
		}
		// Legacy numeric peer addresses must be screened and dialed alike.
		if a := tunnelAddr(host); a.IsValid() && net.ParseIP(host) == nil {
			if _, peer := owners[a]; peer {
				host = a.String()
			}
		}
		waived := r.ResolveNodeSide || (waivedOrigin != "" && strings.EqualFold(host, waivedOrigin))
		if waived || net.ParseIP(host) != nil {
			if err := screenEmitted(infra, host, port); err != nil {
				return host, "", err
			}
			err := owners.checkHost(ctx, lookup, client, host)
			// A node-only name can fail panel DNS. An exhausted build budget
			// may have prevented the ownership lookup from even starting.
			if waived && errors.Is(err, streamguard.ErrUnresolved) && ctx.Err() == nil {
				err = nil
			}
			return host, "", err
		}
		entry, err := pin(ctx, infra, lookup, host, port)
		if err != nil {
			return host, "", err
		}
		addr := entry.addr
		if mode == modeScreen {
			err = owners.checkAddrs(client, entry.addrs)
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
