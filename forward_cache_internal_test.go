package dnsx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

type routeDriver struct {
	systemDriver
	lookup func(context.Context) ([]dnsRoute, error)
}

func (d routeDriver) forwarding() forwarding {
	return forwarding{root: true, lookup: d.lookup}
}

func forwardSystem(t *testing.T, lookup func(context.Context) ([]dnsRoute, error)) (*System, *timeshim.Fake) {
	t.Helper()
	s := testSystem(routeDriver{new(fakeResolved).driver(t), lookup})
	clock := new(timeshim.Fake)
	s.clock = clock
	registerRoot(t, s)
	t.Cleanup(func() {
		if err := s.Close(context.WithoutCancel(t.Context())); err != nil {
			t.Error(err)
		}
	})
	return s, clock
}

func forwardMessages(t *testing.T) ([]byte, []byte) {
	t.Helper()
	q, err := NewQuery(Question{Name: otherZone, Type: TypeA})
	if err != nil {
		t.Fatal(err)
	}
	x, _, _ := ParseQuery(q)
	return q, Reply(x, RCodeNXDomain, nil)
}

func forwardServer(n byte) upstream {
	return upstream{addr: netip.AddrPortFrom(dnsLinkAddress(n), dnsPort)}
}

func defaultRoutes(servers ...upstream) []dnsRoute {
	return []dnsRoute{{defaultRoute: true, servers: servers}}
}

type replyConn struct {
	net.Conn
	packets [][]byte
}

func responses(packets ...[]byte) *replyConn { return &replyConn{packets: packets} }

func (c *replyConn) Write(b []byte) (int, error) { return len(b), nil }
func (c *replyConn) Close() error                { return nil }
func (c *replyConn) Read(b []byte) (int, error) {
	if len(c.packets) == 0 {
		return 0, io.EOF
	}
	n := copy(b, c.packets[0])
	c.packets[0] = c.packets[0][n:]
	if len(c.packets[0]) == 0 {
		c.packets = c.packets[1:]
	}
	return n, nil
}

func expectReply(t *testing.T, s *System, q, answer []byte) {
	t.Helper()
	got, err := s.Forward(t.Context(), q)
	if err != nil || !bytes.Equal(got, answer) {
		t.Errorf("forward returned %x, %v", got, err)
	}
}

func TestForwardConcurrentCold(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		release := make(chan struct{})
		s, _ := forwardSystem(t, func(ctx context.Context) ([]dnsRoute, error) {
			if calls.Add(1) == 1 {
				return nil, io.ErrUnexpectedEOF
			}
			select {
			case <-ctx.Done():
				return nil, io.ErrClosedPipe
			case <-release:
				return defaultRoutes(forwardServer(2)), nil
			}
		})
		if calls.Load() != 1 {
			t.Fatal("missing Install lookup")
		}
		q, answer := forwardMessages(t)
		s.dial = func(context.Context, string, string, string) (net.Conn, error) {
			return responses(answer), nil
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		first := make(chan error, 1)
		go func() { _, err := s.Forward(ctx, q); first <- err }()
		synctest.Wait()
		const queries = 100
		var completed atomic.Int32
		for range queries - 1 {
			go func() {
				expectReply(t, s, q, answer)
				completed.Add(1)
			}()
		}
		synctest.Wait()
		cancel()
		if err := <-first; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		if completed.Load() != 0 {
			t.Fatal(calls.Load(), completed.Load())
		}
		close(release)
		synctest.Wait()
		if calls.Load() != 2 || completed.Load() != queries-1 {
			t.Fatal(calls.Load(), completed.Load())
		}
	})
}

func TestForwardExpired(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		old, next := forwardServer(2), forwardServer(3)
		release := make(chan struct{})
		var calls atomic.Int32
		s, clock := forwardSystem(t, func(ctx context.Context) ([]dnsRoute, error) {
			if calls.Add(1) == 1 {
				return defaultRoutes(old), nil
			}
			select {
			case <-ctx.Done():
				return nil, io.ErrClosedPipe
			case <-release:
				return defaultRoutes(next), nil
			}
		})
		q, answer := forwardMessages(t)
		var dials []string
		s.dial = func(_ context.Context, _, addr, _ string) (net.Conn, error) {
			dials = append(dials, addr)
			return responses(answer), nil
		}
		expectReply(t, s, q, answer)
		synctest.Wait()
		if calls.Load() != 1 {
			t.Fatal("fresh snapshot refreshed")
		}
		clock.Advance(routeLifetime)
		expectReply(t, s, q, answer)
		expectReply(t, s, q, answer)
		synctest.Wait()
		if calls.Load() != 2 {
			t.Fatal(calls.Load())
		}
		close(release)
		synctest.Wait()
		expectReply(t, s, q, answer)
		if !slices.Equal(dials, []string{old.addr.String(), old.addr.String(), old.addr.String(), next.addr.String()}) || calls.Load() != 2 {
			t.Fatal(dials, calls.Load())
		}
	})
}

func TestForwardClose(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		var calls atomic.Int32
		exiting, release := make(chan struct{}), make(chan struct{})
		s, _ := forwardSystem(t, func(ctx context.Context) ([]dnsRoute, error) {
			if calls.Add(1) == 1 {
				return defaultRoutes(forwardServer(2)), nil
			}
			<-ctx.Done()
			close(exiting)
			<-release
			return nil, io.ErrClosedPipe
		})
		q, _ := forwardMessages(t)
		s.dial = func(context.Context, string, string, string) (net.Conn, error) {
			return nil, io.ErrClosedPipe
		}
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		result := make(chan error, 1)
		go func() { _, err := s.Forward(ctx, q); result <- err }()
		synctest.Wait()
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		synctest.Wait()
		select {
		case <-exiting:
			t.Fatal("query canceled the shared refresh")
		default:
		}
		go func() { result <- s.Close(t.Context()) }()
		<-exiting
		synctest.Wait()
		select {
		case err := <-result:
			t.Fatal("Close returned during lookup", err)
		default:
		}
		close(release)
		if err := <-result; err != nil {
			t.Fatal(err)
		}
	})
}

func TestForwardFailureRefresh(t *testing.T) {
	t.Parallel()
	old, next := forwardServer(2), forwardServer(3)
	var calls atomic.Int32
	s, _ := forwardSystem(t, func(context.Context) ([]dnsRoute, error) {
		if calls.Add(1) == 1 {
			return defaultRoutes(old), nil
		}
		return defaultRoutes(next), nil
	})
	q, answer := forwardMessages(t)
	var dials []string
	s.dial = func(_ context.Context, _, addr, _ string) (net.Conn, error) {
		dials = append(dials, addr)
		if addr == old.addr.String() {
			return nil, io.ErrClosedPipe
		}
		return responses(answer), nil
	}
	expectReply(t, s, q, answer)
	expectReply(t, s, q, answer)
	if !slices.Equal(dials, []string{old.addr.String(), next.addr.String(), next.addr.String()}) || calls.Load() != 2 {
		t.Fatal(dials, calls.Load())
	}
}

func TestForwardConcurrentFailure(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		release := make(chan struct{})
		var calls, dials atomic.Int32
		s, _ := forwardSystem(t, func(ctx context.Context) ([]dnsRoute, error) {
			if calls.Add(1) > 1 {
				select {
				case <-ctx.Done():
					return nil, io.ErrClosedPipe
				case <-release:
				}
			}
			return defaultRoutes(forwardServer(2)), nil
		})
		q, _ := forwardMessages(t)
		s.dial = func(context.Context, string, string, string) (net.Conn, error) {
			dials.Add(1)
			return nil, io.ErrClosedPipe
		}
		const queries = 100
		for range queries {
			go func() {
				if _, err := s.Forward(t.Context(), q); !errors.Is(err, io.ErrClosedPipe) {
					t.Error(err)
				}
			}()
		}
		synctest.Wait()
		close(release)
		synctest.Wait()
		// The copies may have started one probe for a loop.
		probes := len(probeSuffixes(otherZone))
		if n := int(dials.Load()); calls.Load() != 2 || n < queries || n > queries+probes {
			t.Fatal("unchanged servers retried", calls.Load(), dials.Load())
		}
	})
}

func TestForwardLoopback(t *testing.T) {
	t.Parallel()
	q, answer := forwardMessages(t)
	for _, a := range []netip.Addr{resolverLoopback(), netip.IPv6Loopback().WithZone(otherZone)} {
		local := upstream{addr: netip.AddrPortFrom(a, dnsPort), link: otherZone}
		s, _ := forwardSystem(t, func(context.Context) ([]dnsRoute, error) {
			return defaultRoutes(forwardServer(1), local), nil
		})
		s.dial = func(_ context.Context, _, addr, link string) (net.Conn, error) {
			if addr != netip.AddrPortFrom(a.WithZone(""), dnsPort).String() || link != "" {
				t.Fatal(addr, link)
			}
			return responses(answer), nil
		}
		expectReply(t, s, q, answer)
	}
}

func TestForwardPreference(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		first, second := forwardServer(2), forwardServer(3)
		routes := defaultRoutes(first, second)
		s, clock := forwardSystem(t, func(context.Context) ([]dnsRoute, error) { return routes, nil })
		q, answer := forwardMessages(t)
		var dials []string
		s.dial = func(_ context.Context, _, addr, _ string) (net.Conn, error) {
			dials = append(dials, addr)
			if len(dials) == 1 {
				client, peer := net.Pipe()
				go func() {
					defer func() { _ = peer.Close() }()
					if _, err := io.ReadFull(peer, make([]byte, len(q))); err != nil {
						t.Error(err)
					}
					clock.Advance(upstreamTimeout)
					_, _ = peer.Read(make([]byte, 1))
				}()
				return client, nil
			}
			return responses(answer), nil
		}
		expectReply(t, s, q, answer)
		expectReply(t, s, q, answer)
		synctest.Wait()
		routes = defaultRoutes(first, second, forwardServer(4))
		clock.Advance(routeLifetime)
		expectReply(t, s, q, answer)
		synctest.Wait()
		expectReply(t, s, q, answer)
		if !slices.Equal(dials, []string{first.addr.String(), second.addr.String(), second.addr.String(), second.addr.String(), first.addr.String()}) {
			t.Fatal(dials)
		}
	})
}

// silentConn swallows a query, lets the server timeout pass and never answers.
func silentConn(t *testing.T, q []byte, clock *timeshim.Fake) net.Conn {
	t.Helper()
	client, peer := net.Pipe()
	go func() {
		defer func() { _ = peer.Close() }()
		if _, err := io.ReadFull(peer, make([]byte, len(q))); err != nil {
			t.Error(err)
		}
		clock.Advance(upstreamTimeout)
		_, _ = peer.Read(make([]byte, 1))
	}()
	return client
}

func TestForwardPreferenceExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		first, second := forwardServer(2), forwardServer(3)
		s, clock := forwardSystem(t, func(context.Context) ([]dnsRoute, error) { return defaultRoutes(first, second), nil })
		q, answer := forwardMessages(t)
		down := true
		var dials []string
		s.dial = func(_ context.Context, _, addr, _ string) (net.Conn, error) {
			dials = append(dials, addr)
			if down && addr == first.addr.String() {
				return silentConn(t, q, clock), nil
			}
			return responses(answer), nil
		}
		expect := func(want ...upstream) {
			t.Helper()
			dials = nil
			expectReply(t, s, q, answer)
			synctest.Wait()
			if !slices.EqualFunc(dials, want, func(addr string, u upstream) bool { return addr == u.addr.String() }) {
				t.Fatal(dials)
			}
		}
		expect(first, second)
		clock.Advance(failureMemory - 1)
		expect(second)
		// Still down: one query finds out, and the memory starts again.
		clock.Advance(1)
		expect(first, second)
		expect(second)
		down = false
		clock.Advance(failureMemory)
		expect(first)
		expect(first)
	})
}

// Only one query at a time waits for a server that may still be down.
func TestForwardPreferenceSingleProbe(t *testing.T) {
	t.Parallel()
	var clock timeshim.Fake
	first, second := forwardServer(2), forwardServer(3)
	o := serverOrder{clock: &clock, failed: make(map[upstream]time.Time)}
	servers := []upstream{first, second}
	o.record(first, false)
	clock.Advance(failureMemory)
	if got := o.preferred(servers); !slices.Equal(got, servers) {
		t.Fatal(got)
	}
	if got := o.preferred(servers); got[0] != second {
		t.Fatal(got)
	}
	// The probe ended without a verdict.
	clock.Advance(upstreamTimeout)
	if got := o.preferred(servers); got[0] != first {
		t.Fatal(got)
	}
	o.record(first, true)
	if got := o.preferred(servers); !slices.Equal(got, servers) {
		t.Fatal(got)
	}
}

func TestForwardServerFailure(t *testing.T) {
	t.Parallel()
	first, second := forwardServer(2), forwardServer(3)
	q, answer := forwardMessages(t)
	x, _, _ := ParseQuery(q)
	servfail, refused, good := Reply(x, RCodeServFail, nil), Reply(x, RCodeRefused, nil), Reply(x, RCodeOK, nil)
	for _, test := range []struct {
		name               string
		one, two, expected []byte
		dials              int
	}{
		{"server failure", servfail, good, good, 2},
		{"refused", refused, good, good, 2},
		{"no such name", answer, good, answer, 1},
		{"all fail", refused, servfail, refused, 2},
		{"rest down", servfail, nil, servfail, 2},
		{"first down", nil, servfail, servfail, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			s, _ := forwardSystem(t, func(context.Context) ([]dnsRoute, error) { return defaultRoutes(first, second), nil })
			dials := 0
			s.dial = func(_ context.Context, _, addr, _ string) (net.Conn, error) {
				dials++
				b := test.one
				if addr == second.addr.String() {
					b = test.two
				}
				if b == nil {
					return nil, io.ErrClosedPipe
				}
				return responses(bytes.Clone(b)), nil
			}
			expectReply(t, s, q, test.expected)
			if dials != test.dials {
				t.Fatal(dials)
			}
		})
	}
}

func TestForwardReplyMatching(t *testing.T) {
	t.Parallel()
	q, answer := forwardMessages(t)
	offsets := []int{0, 2, 5, HeaderLen + 1, len(answer) - 3, len(answer) - 1}
	packets := make([][]byte, 0, len(offsets)+1)
	for _, off := range offsets {
		bad := bytes.Clone(answer)
		bad[off] ^= 0x80
		packets = append(packets, bad)
		if _, err := sendQuery(responses(frameWire(bad), frameWire(answer)), upstreamTCP, q); !errors.Is(err, errUpstreamResponse) {
			t.Fatalf("accepted mismatched TCP field at %d: %v", off, err)
		}
	}
	answer[HeaderLen+1] ^= 'A' ^ 'a'
	got, err := sendQuery(responses(append(packets, answer)...), upstreamUDP, q)
	if err != nil || !bytes.Equal(got, answer) {
		t.Fatal(got, err)
	}
}
