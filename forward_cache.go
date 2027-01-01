package dnsx

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

// Allow one server timeout between routine probes. This amortizes process
// startup over bursts while keeping discovery on the scale of DNS failover.
const routeLifetime = upstreamTimeout

const (
	// With reports of the system the age is only for one that went missing.
	followedLifetime = time.Minute
	// The system reports one change in several steps.
	changeSettle = 100 * time.Millisecond
)

// A server that failed comes after the others for this long. Then the order
// of the system counts again.
const failureMemory = 30 * time.Second

type routeCache struct {
	clock   timeshim.Clock
	lookup  func(context.Context) ([]dnsRoute, error)
	latest  *routeSnapshot
	pending *routeRefresh
	// spawn runs work that ends with the cache; stop waits for it.
	spawn func(func(context.Context))
	stop  func()

	listener netip.AddrPort

	mu     sync.Mutex
	closed bool
	// followed: the system reports changes, so that age alone ends nothing
	// but after followedLifetime.
	followed bool
}

type routeSnapshot struct {
	expires time.Time
	order   *serverOrder
	routes  []dnsRoute
}

type routeRefresh struct {
	done     chan struct{}
	cancel   context.CancelFunc
	snapshot *routeSnapshot
	err      error
}

// The cache isn't visible until Install publishes it. A failed probe leaves
// no snapshot, so the first queries share a fresh attempt.
func (s *System) prepareRoutes(ctx context.Context, f forwarding, port uint16) *routeCache {
	c := &routeCache{clock: timeshim.Or(s.clock), lookup: f.lookup, listener: netip.AddrPortFrom(s.addr, port)}
	c.start(context.WithoutCancel(ctx))
	if f.watch != nil {
		c.publish(nil)
		f.watch(c)
	} else if routes, err := c.lookup(ctx); err == nil {
		c.publish(routes)
	}
	if f.notify != nil {
		c.spawn(func(ctx context.Context) { c.follow(ctx, f.notify) })
	}
	return c
}

func (c *routeCache) start(ctx context.Context) {
	ctx, cancel := context.WithCancel(ctx)
	var work sync.WaitGroup
	c.spawn = func(f func(context.Context)) { work.Go(func() { f(ctx) }) }
	c.stop = func() {
		cancel()
		work.Wait()
	}
}

// follow keeps the routes current while the system reports its changes. In
// between they count as fresh. Several changes at once take one look.
func (c *routeCache) follow(ctx context.Context, notify func(context.Context, func()) error) {
	events := make(chan struct{}, 1)
	c.spawn(func(ctx context.Context) { c.lookAgain(ctx, events) })
	event := func() {
		select {
		case events <- struct{}{}:
		default:
		}
	}
	for ctx.Err() == nil {
		c.setFollowed(true)
		event() // what changed before the watch began
		_ = notify(ctx, event)
		c.setFollowed(false)
		_ = timeshim.Sleep(ctx, c.clock, failureMemory)
	}
}

func (c *routeCache) lookAgain(ctx context.Context, events <-chan struct{}) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-events:
		}
		if timeshim.Sleep(ctx, c.clock, changeSettle) != nil {
			return
		}
		select {
		case <-events: // this look covers it
		default:
		}
		c.mu.Lock()
		current := c.latest
		c.mu.Unlock()
		_, _ = c.snapshot(ctx, current)
	}
}

func (c *routeCache) setFollowed(on bool) {
	c.mu.Lock()
	c.followed = on
	c.mu.Unlock()
}

func sameRoute(a, b dnsRoute) bool {
	return a.defaultRoute == b.defaultRoute && slices.Equal(a.domains, b.domains) && slices.Equal(a.servers, b.servers)
}

// Always publish a new identity, even on an unchanged refresh. Queries
// that failed using the previous snapshot can reuse this probe.
func (c *routeCache) publish(routes []dnsRoute) {
	order := c.newOrder()
	if c.latest != nil && slices.EqualFunc(c.latest.routes, routes, sameRoute) {
		order = c.latest.order
	}
	lifetime := routeLifetime
	if c.followed {
		lifetime = followedLifetime
	}
	c.latest = &routeSnapshot{routes: routes, expires: c.clock.Now().Add(lifetime), order: order}
}

func (c *routeCache) newOrder() *serverOrder {
	return &serverOrder{clock: c.clock, failed: make(map[upstream]time.Time), loops: newLoopGuard(c.clock)}
}

// Recheck forgets which upstreams failed or forwarded back here, and reads
// them again in the background. Call it when the network changed: the system
// reports only changes of its DNS settings.
func (s *System) Recheck() {
	if f := s.active.Load(); f != nil {
		f.recheck()
	}
}

func (c *routeCache) recheck() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	if c.latest != nil {
		fresh := *c.latest
		fresh.order = c.newOrder()
		c.latest = &fresh
	}
	if c.lookup == nil {
		return // the backend publishes its changes
	}
	before := c.pending
	c.spawn(func(ctx context.Context) {
		if before != nil { // it may have read what was there before
			select {
			case <-ctx.Done():
				return
			case <-before.done:
			}
		}
		c.mu.Lock()
		current := c.latest
		c.mu.Unlock()
		_, _ = c.snapshot(ctx, current)
	})
}

// Called with mu held.
func (c *routeCache) reusable(failed *routeSnapshot) bool {
	if c.lookup == nil && !c.closed {
		return true
	}
	if failed != nil {
		return c.latest != failed
	}
	return c.latest != nil && c.clock.Now().Before(c.latest.expires)
}

// A non-nil failed snapshot requests a synchronous refresh unless another
// query has already refreshed it. Ordinary hits never wait for discovery.
func (c *routeCache) snapshot(ctx context.Context, failed *routeSnapshot) (*routeSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("read upstreams: %w", err)
	}
	c.mu.Lock()
	current := c.latest
	usable, closed := c.reusable(failed), c.closed
	if usable || closed {
		c.mu.Unlock()
		if !usable {
			return nil, ErrClosed
		}
		return current, nil
	}
	if c.pending == nil {
		probe, cancel := context.WithCancel(context.WithoutCancel(ctx))
		c.pending = &routeRefresh{done: make(chan struct{}), cancel: cancel}
		go c.refresh(probe, c.pending)
	}
	pending := c.pending
	c.mu.Unlock()
	if current != nil && failed == nil {
		return current, nil
	}
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("wait for upstreams: %w", ctx.Err())
	case <-pending.done:
		return pending.snapshot, pending.err
	}
}

func (c *routeCache) refresh(ctx context.Context, p *routeRefresh) {
	routes, err := c.lookup(ctx)
	p.cancel()
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case c.closed:
		p.err = ErrClosed
	case err == nil:
		c.publish(routes)
		p.snapshot = c.latest
	case c.latest != nil:
		// A failing command must not turn every cache hit into a process launch.
		c.publish(c.latest.routes)
		p.snapshot = c.latest
	default:
		p.err = fmt.Errorf("dnsx: read upstream resolvers: %w", err)
	}
	c.pending = nil
	close(p.done)
}

func (c *routeCache) live() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return !c.closed
}

// The system may send a few more queries to the listener while it takes
// up the restored settings. The last snapshot serves them, without probes.
func (c *routeCache) close() {
	c.mu.Lock()
	c.closed = true
	if c.latest != nil {
		c.publish(c.latest.routes)
	}
	p := c.pending
	c.mu.Unlock()
	if p != nil {
		p.cancel()
		<-p.done
	}
	c.stop()
}

// serverOrder keeps the order of the system, except that servers which failed
// lately come last.
type serverOrder struct {
	loops  *loopGuard
	clock  timeshim.Clock
	failed map[upstream]time.Time // when to ask the server in its turn again
	mu     sync.Mutex
}

func (o *serverOrder) preferred(servers []upstream) []upstream {
	if len(servers) <= 1 {
		return servers
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	now := o.clock.Now()
	result := make([]upstream, 0, len(servers))
	var last []upstream
	for _, server := range servers {
		until, failed := o.failed[server]
		if failed && now.Before(until) {
			last = append(last, server)
			continue
		}
		if failed {
			// This query finds out. Others need not wait for the same timeout.
			o.failed[server] = now.Add(upstreamTimeout)
		}
		result = append(result, server)
	}
	return append(result, last...)
}

func (o *serverOrder) record(server upstream, success bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if success {
		delete(o.failed, server)
	} else {
		o.failed[server] = o.clock.Now().Add(failureMemory)
	}
}
