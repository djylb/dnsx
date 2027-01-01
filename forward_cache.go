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

// A server that failed comes after the others for this long. Then the order
// of the system counts again.
const failureMemory = 30 * time.Second

type routeCache struct {
	clock   timeshim.Clock
	lookup  func(context.Context) ([]dnsRoute, error)
	latest  *routeSnapshot
	pending *routeRefresh

	listener netip.AddrPort

	mu     sync.Mutex
	closed bool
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
	if f.watch != nil {
		c.publish(nil)
		f.watch(c)
	} else if routes, err := c.lookup(ctx); err == nil {
		c.publish(routes)
	}
	return c
}

func sameRoute(a, b dnsRoute) bool {
	return a.defaultRoute == b.defaultRoute && slices.Equal(a.domains, b.domains) && slices.Equal(a.servers, b.servers)
}

// Always publish a new identity, even on an unchanged refresh. Queries
// that failed using the previous snapshot can reuse this probe.
func (c *routeCache) publish(routes []dnsRoute) {
	var order *serverOrder
	if c.latest != nil && slices.EqualFunc(c.latest.routes, routes, sameRoute) {
		order = c.latest.order
	} else {
		order = &serverOrder{clock: c.clock, failed: make(map[upstream]time.Time)}
	}
	c.latest = &routeSnapshot{routes: routes, expires: c.clock.Now().Add(routeLifetime), order: order}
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
}

// serverOrder keeps the order of the system, except that servers which failed
// lately come last.
type serverOrder struct {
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
