package dnsx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/djylb/timeshim"
)

const (
	upstreamTimeout = 2 * time.Second
	// Leave as much time for plain DNS where nothing answers on the TLS port.
	opportunisticTimeout = upstreamTimeout / 2

	tlsPort     = 853
	upstreamTCP = "tcp"
	upstreamUDP = "udp"
)

var (
	errUpstreamResponse = errors.New("invalid upstream DNS response")
	errNoUpstreamConn   = errors.New("upstream dial returned no connection")
)

type upstreamDial func(context.Context, string, string, string) (net.Conn, error)

type forwarding struct {
	// A watched source pushes snapshots instead of probing on queries.
	watch   func(*routeCache)
	changes <-chan struct{}
	lookup  func(context.Context) ([]dnsRoute, error)
	// notify tells when to look again, in place of the age of the routes. It
	// returns when it cannot, or after ctx.
	notify func(ctx context.Context, changed func()) error
	// setPort chooses the port that later rules name. Nil means always 53.
	setPort      func(uint16)
	root, global bool
}

func (f forwarding) enabled(root bool, want []string) bool {
	return root || f.global && len(want) > 0
}

type upstream struct {
	addr                     netip.AddrPort
	link, serverName         string
	encrypted, opportunistic bool
}

type dnsRoute struct {
	domains      []string
	servers      []upstream
	defaultRoute bool
	// reserve marks servers that the system asks only for one interface. They
	// stand in where the others forward back here.
	reserve bool
}

// Ranks of a match. That of a suffix grows with its length.
const (
	reserveRank = -1
	rootRank    = 1
)

func (r dnsRoute) match(name string) int {
	best := reserveRank
	if r.defaultRoute {
		best = 0
	}
	for _, domain := range r.domains {
		if domain == "." {
			best = max(best, rootRank)
		} else if name == domain || strings.HasSuffix(name, "."+domain) {
			best = max(best, rootRank+len(domain))
		}
	}
	return best
}

// listensAt compares the address and, where the system gives one, the port.
func (s upstream) listensAt(listener netip.AddrPort) bool {
	return s.addr.Addr().Unmap().WithZone("") == listener.Addr().Unmap().WithZone("") &&
		(s.addr.Port() == listener.Port() || s.addr.Port() == 0 && listener.Port() == dnsPort)
}

// rankServers sorts the servers for the name by how well their route matches.
func rankServers(routes []dnsRoute, name string, listener netip.AddrPort) (map[int][]upstream, int) {
	ranks := make(map[int][]upstream)
	best := reserveRank
	for _, r := range routes {
		rank := r.match(name)
		if rank == reserveRank && !r.reserve {
			continue
		}
		for _, s := range r.servers {
			a := s.addr.Addr().Unmap().WithZone("")
			if !a.IsValid() || a.IsUnspecified() || s.listensAt(listener) {
				continue
			}
			if a.IsLoopback() {
				s.addr = netip.AddrPortFrom(a, s.addr.Port())
				s.link = ""
			}
			ranks[rank] = append(ranks[rank], s)
			best = max(best, rank)
		}
	}
	return ranks, best
}

// selectServers returns the servers of the best matching route. Names under a
// suffix of their own stay with its servers, even if all of them forward back
// here: others must not learn the names of an internal domain. For the others, servers that
// skip leaves out make room for those of lesser routes. The second result
// reports that it left out any.
func selectServers(routes []dnsRoute, name string, listener netip.AddrPort, skip func(upstream) bool) ([]upstream, bool) {
	ranks, best := rankServers(routes, name, listener)
	skipped := false
	for rank := best; rank > reserveRank || rank == reserveRank && skipped; rank-- {
		all := ranks[rank]
		kept := slices.DeleteFunc(slices.Clone(all), func(s upstream) bool { return skip != nil && skip(s) })
		skipped = skipped || len(kept) < len(all)
		if len(kept) > 0 || rank > rootRank {
			return kept, skipped
		}
	}
	return nil, skipped
}

// Forward asks the current upstreams outside the registration, on their
// original interfaces. It never resolves a server address through DNS.
// With systemd-resolved it keeps the port, TLS mode and server name of each
// server; strict TLS never falls back to plain DNS.
func (s *System) Forward(ctx context.Context, message []byte) ([]byte, error) {
	f := s.active.Load()
	if f == nil {
		return nil, nil
	}
	x, code, ok := ParseQuery(message)
	if !ok {
		return nil, nil
	}
	if code != RCodeOK {
		return Reply(x, code, nil), nil
	}
	b, err := s.forwardVia(ctx, f, x, message)
	if errors.Is(err, ErrClosed) {
		return nil, nil // the registration ended
	}
	return b, err
}

func (s *System) forwardVia(ctx context.Context, f *routeCache, x Query, message []byte) ([]byte, error) {
	snap, err := f.snapshot(ctx, nil)
	if err != nil {
		return nil, err
	}
	if snap.order.loops.returned(x.Name) {
		return Reply(x, RCodeNXDomain, nil), nil
	}
	b, servers, err := s.askUpstreams(ctx, f, snap, x, message, nil)
	if err == nil || len(servers) == 0 {
		return b, err
	}
	next, refreshErr := f.snapshot(ctx, snap)
	if refreshErr != nil {
		return nil, refreshErr
	}
	b, _, again := s.askUpstreams(ctx, f, next, x, message, servers)
	if again != nil && errors.Is(again, errSameServers) {
		return nil, err
	}
	return b, again
}

var errSameServers = errors.New("dnsx: no other upstream")

// askUpstreams asks the servers for the name, and others when these turn out
// to forward back here. It returns the servers asked last, and does not repeat
// the query to those in tried.
func (s *System) askUpstreams(ctx context.Context, f *routeCache, snap *routeSnapshot, x Query, message []byte, tried []upstream) ([]byte, []upstream, error) {
	loops := snap.order.loops
	for {
		servers, skipped := selectServers(snap.routes, x.Name, f.listener, func(s upstream) bool { return loops.blocked(s, x.Name) })
		switch {
		case len(servers) == 0 && skipped:
			return nil, nil, loopError(x.Name)
		case len(servers) == 0:
			return nil, nil, ErrNoUpstream
		case slices.Equal(servers, tried):
			return nil, nil, errSameServers
		}
		b, err := s.tryServers(ctx, f, snap.order, servers, x, message)
		if err == nil || !errors.Is(err, ErrForwardLoop) {
			return b, servers, err
		}
		tried = nil // the next round has fewer of them
	}
}

// tryServers returns the first answer. A server that cannot or will not
// answer the question leaves it to the next one, but its reply counts if no
// other server does better.
func (s *System) tryServers(ctx context.Context, f *routeCache, order *serverOrder, servers []upstream, x Query, message []byte) ([]byte, error) {
	var refusal []byte
	var err error
	for _, server := range order.preferred(servers) {
		if ctx.Err() != nil {
			break
		}
		var b []byte
		b, err = s.askServer(ctx, f, order, server, x, message)
		switch {
		case err != nil:
		case !declined(b):
			return b, nil
		case refusal == nil:
			refusal = b
		}
	}
	if refusal != nil {
		return refusal, nil
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("forward: %w", ctx.Err())
	}
	return nil, fmt.Errorf("dnsx: forward query: %w", err)
}

func (s *System) askServer(ctx context.Context, f *routeCache, order *serverOrder, server upstream, x Query, message []byte) ([]byte, error) {
	loops := order.loops
	suspect := func() { s.probeLoop(f, loops, server, x.Name) }
	turn, leave := loops.enter(ctx, openKey{x.Name, server, x.Type}, suspect)
	try, cancel := timeshim.WithTimeout(turn, f.clock, upstreamTimeout)
	b, err := server.exchange(try, f.clock, s.dial, message)
	cancel()
	looped := errors.Is(context.Cause(turn), ErrForwardLoop)
	repeated := leave()
	answered := err == nil && !declined(b)
	switch {
	case ctx.Err() != nil:
		return b, err
	case looped && !answered:
		return nil, loopError(x.Name)
	case answered:
		loops.answered(server, x.Name)
	case repeated:
		suspect()
	}
	order.record(server, err == nil)
	return b, err
}

// probeLoop runs until the forwarding ends at the latest.
func (s *System) probeLoop(f *routeCache, loops *loopGuard, server upstream, name string) {
	if !loops.claim(server) {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.spawn(func(ctx context.Context) { loops.probe(ctx, server, name, s.dial) })
	}
}

func declined(reply []byte) bool {
	code := RCode(reply[3] & rcodeMask)
	return code == RCodeServFail || code == RCodeRefused
}

func (s upstream) exchange(ctx context.Context, clock timeshim.Clock, dial upstreamDial, q []byte) ([]byte, error) {
	switch {
	case s.encrypted && !s.opportunistic:
		return s.query(ctx, dial, upstreamTCP, q)
	case s.encrypted:
		try, cancel := timeshim.WithTimeout(ctx, clock, opportunisticTimeout)
		b, err := s.query(try, dial, upstreamTCP, q)
		cancel()
		if err == nil {
			return b, nil
		}
		s.encrypted = false
	}
	b, err := s.query(ctx, dial, upstreamUDP, q)
	if err == nil && binary.BigEndian.Uint16(b[2:])&flagTruncated != 0 {
		return s.query(ctx, dial, upstreamTCP, q)
	}
	return b, err
}

func (s upstream) connect(ctx context.Context, dial upstreamDial, network string) (net.Conn, error) {
	server := s.addr
	if server.Port() == 0 {
		port := uint16(dnsPort)
		if s.encrypted {
			port = tlsPort
		}
		server = netip.AddrPortFrom(server.Addr(), port)
	}
	if dial == nil {
		d := net.Dialer{}
		if s.link != "" {
			bindInterface(&d, s.link)
		}
		c, err := d.DialContext(ctx, network, server.String())
		if err != nil {
			return nil, fmt.Errorf("dial upstream: %w", err)
		}
		return c, nil
	}
	return upstreamDialResult(dial(ctx, network, server.String(), s.link))
}

func (s upstream) query(ctx context.Context, dial upstreamDial, protocol string, q []byte) ([]byte, error) {
	raw, err := s.connect(ctx, dial, protocol)
	if err != nil {
		return nil, err
	}
	defer func() { _ = raw.Close() }()
	// Closing interrupts both reads and writes, including when the injected
	// clock uses a different epoch from the socket's wall clock.
	stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stop()
	c := raw
	if s.encrypted {
		c = s.secure(c)
	}
	return sendQuery(c, protocol, q)
}

// secure returns c with TLS. Whoever owns c closes it, without waiting to
// say goodbye.
func (s upstream) secure(c net.Conn) net.Conn {
	name := s.serverName
	if name == "" {
		name = s.addr.Addr().WithZone("").String()
	}
	return tls.Client(c, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
}

func sendQuery(c net.Conn, protocol string, q []byte) ([]byte, error) {
	if protocol == upstreamTCP {
		framed := binary.BigEndian.AppendUint16(nil, uint16(len(q)&math.MaxUint16))
		if _, writeErr := c.Write(append(framed, q...)); writeErr != nil {
			return nil, fmt.Errorf("send upstream query: %w", writeErr)
		}
		b, err := readForwardFrame(c)
		if err != nil {
			return nil, err
		}
		if !matchesReply(b, q) {
			return nil, errUpstreamResponse
		}
		return b, nil
	}
	if _, writeErr := c.Write(q); writeErr != nil {
		return nil, fmt.Errorf("send upstream query: %w", writeErr)
	}
	buf := make([]byte, math.MaxUint16)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, fmt.Errorf("read upstream datagram: %w", err)
		}
		if matchesReply(buf[:n], q) {
			return buf[:n], nil
		}
	}
}

func matchesReply(b, q []byte) bool {
	if len(q) < HeaderLen || !matchesResponseHeader(b, binary.BigEndian.Uint16(q)) {
		return false
	}
	// ParseQuery requires one uncompressed question. Compare its original
	// labels without folding the type and class bytes or comparing EDNS.
	name, next, ok := responseQuestion(b)
	end := HeaderLen + len(name)
	return ok && len(q)-end >= questionFieldsLen &&
		equalDomain(name, q[HeaderLen:end]) && bytes.Equal(b[next:next+questionFieldsLen], q[end:end+questionFieldsLen])
}

// Normalize the extension point before transferring its connection to I/O.
func upstreamDialResult(c net.Conn, err error) (net.Conn, error) {
	if c != nil {
		v := reflect.ValueOf(c)
		if v.Kind() == reflect.Pointer && v.IsNil() {
			c = nil
		}
	}
	if err != nil {
		if c != nil {
			_ = c.Close()
		}
		return nil, err
	}
	if c == nil {
		return nil, errNoUpstreamConn
	}
	return c, nil
}

func readForwardFrame(c net.Conn) ([]byte, error) {
	var size [2]byte
	if _, err := io.ReadFull(c, size[:]); err != nil {
		return nil, fmt.Errorf("read upstream frame size: %w", err)
	}
	b := make([]byte, binary.BigEndian.Uint16(size[:]))
	_, err := io.ReadFull(c, b)
	if err != nil {
		return b, fmt.Errorf("read upstream frame: %w", err)
	}
	return b, nil
}
