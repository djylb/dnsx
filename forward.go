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
}

func (r dnsRoute) match(name string) int {
	best := -1
	if r.defaultRoute {
		best = 0
	}
	for _, domain := range r.domains {
		if domain == "." {
			best = max(best, 1)
		} else if name == domain || strings.HasSuffix(name, "."+domain) {
			best = max(best, 1+len(domain))
		}
	}
	return best
}

// listensAt compares the address and, where the system gives one, the port.
func (s upstream) listensAt(listener netip.AddrPort) bool {
	return s.addr.Addr().Unmap().WithZone("") == listener.Addr().Unmap().WithZone("") &&
		(s.addr.Port() == listener.Port() || s.addr.Port() == 0 && listener.Port() == dnsPort)
}

func selectServers(routes []dnsRoute, name string, listener netip.AddrPort) []upstream {
	var result []upstream
	best := 0
	for _, r := range routes {
		score := r.match(name)
		if score < best {
			continue
		}
		for _, s := range r.servers {
			a := s.addr.Addr().Unmap().WithZone("")
			if !a.IsValid() || a.IsUnspecified() || s.listensAt(listener) {
				continue
			}
			if score > best {
				best = score
				result = nil
			}
			if a.IsLoopback() {
				s.addr = netip.AddrPortFrom(a, s.addr.Port())
				s.link = ""
			}
			result = append(result, s)
		}
	}
	return result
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
	b, err := s.forwardVia(ctx, f, x.Name, message)
	if errors.Is(err, ErrClosed) {
		return nil, nil // the registration ended
	}
	return b, err
}

func (s *System) forwardVia(ctx context.Context, f *routeCache, name string, message []byte) ([]byte, error) {
	snap, err := f.snapshot(ctx, nil)
	if err != nil {
		return nil, err
	}
	servers := selectServers(snap.routes, name, f.listener)
	if len(servers) == 0 {
		return nil, ErrNoUpstream
	}
	b, err := s.tryServers(ctx, f, snap.order, servers, message)
	if err == nil {
		return b, nil
	}
	next, refreshErr := f.snapshot(ctx, snap)
	if refreshErr != nil {
		return nil, refreshErr
	}
	updated := selectServers(next.routes, name, f.listener)
	if len(updated) == 0 {
		return nil, ErrNoUpstream
	}
	if slices.Equal(servers, updated) {
		return nil, err
	}
	return s.tryServers(ctx, f, next.order, updated, message)
}

// tryServers returns the first answer. A server that cannot or will not
// answer the question leaves it to the next one, but its reply counts if no
// other server does better.
func (s *System) tryServers(ctx context.Context, f *routeCache, order *serverOrder, servers []upstream, message []byte) ([]byte, error) {
	var refusal []byte
	var err error
	for _, server := range order.preferred(servers) {
		if ctx.Err() != nil {
			break
		}
		try, cancel := timeshim.WithTimeout(ctx, f.clock, upstreamTimeout)
		var b []byte
		b, err = server.exchange(try, f.clock, s.dial, message)
		cancel()
		if ctx.Err() != nil {
			break
		}
		order.record(server, err == nil)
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
