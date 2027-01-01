package dnsx

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

// loopProgram makes the answers of a program on that host.
type loopProgram func(*loopNet) func(ctx context.Context, q []byte) []byte

// loopNet is a host with this resolver and some other programs.
type loopNet struct {
	*System
	programs map[upstream]func(ctx context.Context, q []byte) []byte
	queries  map[upstream]int
	routes   []dnsRoute
	mu       sync.Mutex
}

func (n *loopNet) setRoutes(routes ...dnsRoute) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.routes = routes
}

func (n *loopNet) count(server upstream) int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.queries[server]
}

func (n *loopNet) connect(ctx context.Context, network, addr, link string) (net.Conn, error) {
	server := upstream{addr: netip.MustParseAddrPort(addr), link: link}
	n.mu.Lock()
	program := n.programs[server]
	n.queries[server]++
	n.mu.Unlock()
	client, peer := net.Pipe()
	context.AfterFunc(ctx, func() { _ = peer.Close() })
	go func() {
		defer func() { _ = peer.Close() }()
		q, err := readLoopQuery(peer, network)
		if err != nil {
			return
		}
		answer := program(ctx, q)
		if answer == nil {
			<-ctx.Done()
			return
		}
		if network == upstreamTCP {
			answer = frameWire(answer)
		}
		_, _ = peer.Write(answer)
	}()
	return client, nil
}

func readLoopQuery(c net.Conn, network string) ([]byte, error) {
	if network == upstreamTCP {
		return readForwardFrame(c)
	}
	b := make([]byte, 1500)
	k, err := c.Read(b)
	if err != nil {
		return nil, fmt.Errorf("read query: %w", err)
	}
	return b[:k], nil
}

// runLoopNet runs f in virtual time.
func runLoopNet(t *testing.T, programs map[upstream]loopProgram, f func(t *testing.T, n *loopNet), routes ...dnsRoute) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		n := &loopNet{routes: routes, queries: make(map[upstream]int), programs: make(map[upstream]func(context.Context, []byte) []byte)}
		n.System = testSystem(routeDriver{new(fakeResolved).driver(t), func(context.Context) ([]dnsRoute, error) {
			n.mu.Lock()
			defer n.mu.Unlock()
			return slices.Clone(n.routes), nil
		}})
		n.clock, n.dial = timeshim.Real, n.connect
		for server, program := range programs {
			n.programs[server] = program(n)
		}
		registerRoot(t, n.System)
		defer time.Sleep(time.Minute) // the programs finish
		defer func() {
			if err := n.Close(context.WithoutCancel(t.Context())); err != nil {
				t.Error(err)
			}
		}()
		f(t, n)
	})
}

// back is a program that asks the system for names under the suffix, in a
// message of its own, and answers the others.
func back(suffix string, hop time.Duration) loopProgram {
	return func(n *loopNet) func(context.Context, []byte) []byte {
		return func(ctx context.Context, q []byte) []byte {
			x, _, _ := ParseQuery(q)
			if !under(x.Name, suffix) {
				return Reply(x, RCodeOK, nil)
			}
			time.Sleep(hop)
			own, err := NewQuery(Question{Name: x.Name, Type: x.Type, ID: x.ID + 1})
			if err != nil {
				return nil
			}
			answer, err := n.Forward(ctx, own)
			if err != nil || answer == nil {
				return Reply(x, RCodeServFail, nil)
			}
			answer = bytes.Clone(answer)
			binary.BigEndian.PutUint16(answer, x.ID)
			return answer
		}
	}
}

// answers is a server that needs the time given; a negative one never answers.
func answers(after time.Duration) loopProgram {
	return func(*loopNet) func(context.Context, []byte) []byte {
		return func(_ context.Context, q []byte) []byte {
			if after < 0 {
				return nil
			}
			time.Sleep(after)
			x, _, _ := ParseQuery(q)
			return Reply(x, RCodeOK, nil)
		}
	}
}

func (n *loopNet) ask(t *testing.T, name string) (time.Duration, error) {
	t.Helper()
	q, err := NewQuery(Question{Name: name, Type: TypeA})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	answer, err := n.Forward(t.Context(), q)
	if err == nil {
		x, _, _ := ParseQuery(q)
		if !bytes.Equal(answer, Reply(x, RCodeOK, nil)) {
			t.Errorf("%s answered with %x", name, answer)
		}
	}
	return time.Since(start), err
}

const loopName = "www.example.com"

func TestForwardLoopFails(t *testing.T) {
	t.Parallel()
	server := forwardServer(2)
	runLoopNet(t, map[upstream]loopProgram{server: back(".", time.Millisecond)}, func(t *testing.T, n *loopNet) {
		t.Helper()
		took, err := n.ask(t, loopName)
		if !errors.Is(err, ErrForwardLoop) || took > upstreamTimeout/10 {
			t.Fatal(took, err)
		}
		if got := n.Loops(); len(got) != 1 || got[0] != (ForwardLoop{Server: server.addr, Suffix: "."}) {
			t.Fatal(got)
		}
		asked := n.count(server)
		if took, err = n.ask(t, "another.example.org"); !errors.Is(err, ErrForwardLoop) || took != 0 || n.count(server) != asked {
			t.Fatal(took, err)
		}
	}, defaultRoutes(server)...)
}

// The next server answers: one of the same rank, the one of the uplink
// behind a program that takes all names, or one asked for its link only.
func TestForwardLoopFallsBack(t *testing.T) {
	t.Parallel()
	good := upstream{addr: netip.AddrPortFrom(dnsLinkAddress(9), dnsPort), link: otherZone}
	six := upstream{addr: netip.MustParseAddrPort("[2001:db8::2]:53")}
	all := func(s ...upstream) dnsRoute { return dnsRoute{domains: []string{"."}, servers: s} }
	tls := forwardServer(2)
	tls.addr = netip.AddrPortFrom(tls.addr.Addr(), 5300)
	for name, c := range map[string]struct {
		routes []dnsRoute
		server upstream
		hop    time.Duration
	}{
		"same rank":    {defaultRoutes(forwardServer(2), good), forwardServer(2), time.Millisecond},
		"uplink":       {append(defaultRoutes(good), all(forwardServer(2))), forwardServer(2), time.Millisecond},
		"link only":    {[]dnsRoute{all(forwardServer(2)), {servers: []upstream{good}, reserve: true}}, forwardServer(2), time.Millisecond},
		"IPv6":         {append(defaultRoutes(good), all(six)), six, time.Millisecond},
		"another port": {append(defaultRoutes(good), all(tls)), tls, time.Millisecond},
		"long way":     {append(defaultRoutes(good), all(forwardServer(2))), forwardServer(2), 300 * time.Millisecond},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			programs := map[upstream]loopProgram{c.server: back(".", c.hop), good: answers(0)}
			runLoopNet(t, programs, func(t *testing.T, n *loopNet) {
				t.Helper()
				if took, err := n.ask(t, loopName); err != nil || took > upstreamTimeout {
					t.Fatal(took, err)
				}
				time.Sleep(upstreamTimeout)
				asked := n.count(c.server)
				if took, err := n.ask(t, "another.example.org"); err != nil || took != 0 || n.count(c.server) != asked {
					t.Fatal(took, err, n.Loops())
				}
			}, c.routes...)
		})
	}
}

// A second program between passes each question on once, over TCP.
func TestForwardLoopChain(t *testing.T) {
	t.Parallel()
	first, second, good := forwardServer(2), forwardServer(3), forwardServer(9)
	relay := func(n *loopNet) func(context.Context, []byte) []byte {
		var waiting sync.Map
		return func(ctx context.Context, q []byte) []byte {
			x, _, _ := ParseQuery(q)
			if _, open := waiting.LoadOrStore(x.Name, true); open {
				return nil
			}
			defer waiting.Delete(x.Name)
			c, err := n.connect(ctx, upstreamTCP, second.addr.String(), "")
			if err != nil {
				return nil
			}
			answer, err := sendQuery(c, upstreamTCP, q)
			if err != nil {
				return nil
			}
			return answer
		}
	}
	programs := map[upstream]loopProgram{first: relay, second: back(".", time.Millisecond), good: answers(0)}
	runLoopNet(t, programs, func(t *testing.T, n *loopNet) {
		t.Helper()
		if took, err := n.ask(t, loopName); err != nil || took > upstreamTimeout/4 {
			t.Fatal(took, err)
		}
		time.Sleep(upstreamTimeout)
		if got := n.Loops(); len(got) != 1 || got[0].Server != first.addr || got[0].Suffix != "." {
			t.Fatal(got)
		}
	}, append(defaultRoutes(good), dnsRoute{domains: []string{"."}, servers: []upstream{first}})...)
}

// Only the suffix that comes back is left out. Names under a suffix of their
// own never go to the servers for the others.
func TestForwardLoopSuffix(t *testing.T) {
	t.Parallel()
	partly, own, good := forwardServer(2), forwardServer(3), forwardServer(9)
	programs := map[upstream]loopProgram{partly: back("example.com", time.Millisecond), own: back(".", time.Millisecond), good: answers(0)}
	runLoopNet(t, programs, func(t *testing.T, n *loopNet) {
		t.Helper()
		if _, err := n.ask(t, "a.b."+loopName); err != nil {
			t.Fatal(err)
		}
		if got := n.Loops(); len(got) != 1 || got[0].Suffix != "example.com" {
			t.Fatal(got)
		}
		before, other := n.count(partly), n.count(good)
		if _, err := n.ask(t, "www.example.org"); err != nil || n.count(partly) != before+1 || n.count(good) != other {
			t.Fatal(err, n.Loops())
		}
		if _, err := n.ask(t, "host.corp"); !errors.Is(err, ErrForwardLoop) || n.count(good) != other {
			t.Fatal(err, n.Loops())
		}
	}, append(defaultRoutes(good), dnsRoute{domains: []string{"."}, servers: []upstream{partly}}, dnsRoute{domains: []string{"corp"}, servers: []upstream{own}})...)
}

// Programs that ask the same, clients that repeat a question and servers that
// are slow or gone are no loop.
func TestForwardNoLoop(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct {
		after time.Duration
		fails bool
	}{"quick": {time.Millisecond, false}, "slow": {upstreamTimeout - time.Millisecond, false}, "gone": {-1, true}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			server := forwardServer(2)
			runLoopNet(t, map[upstream]loopProgram{server: answers(c.after)}, func(t *testing.T, n *loopNet) {
				t.Helper()
				const queries = 3 * maxCopies
				var done atomic.Int32
				for i := range queries {
					go func() {
						time.Sleep(time.Duration(i) * time.Millisecond)
						if _, err := n.ask(t, loopName); err != nil != c.fails || errors.Is(err, ErrForwardLoop) {
							t.Error(err)
						}
						done.Add(1)
					}()
				}
				time.Sleep(time.Minute)
				if done.Load() != queries || len(n.Loops()) != 0 {
					t.Fatal(done.Load(), n.Loops())
				}
			}, defaultRoutes(server)...)
		})
	}
}

// The pause ends by itself, and at once with a change of the system.
func TestForwardLoopEnds(t *testing.T) {
	t.Parallel()
	server, second := forwardServer(2), forwardServer(3)
	var fixed atomic.Bool
	program := func(n *loopNet) func(context.Context, []byte) []byte {
		loop, answer := back(".", time.Millisecond)(n), answers(0)(n)
		return func(ctx context.Context, q []byte) []byte {
			if fixed.Load() {
				return answer(ctx, q)
			}
			return loop(ctx, q)
		}
	}
	runLoopNet(t, map[upstream]loopProgram{server: program, second: answers(-1)}, func(t *testing.T, n *loopNet) {
		t.Helper()
		pauses := 0
		for range 3 {
			if _, err := n.ask(t, loopName); !errors.Is(err, ErrForwardLoop) {
				t.Fatal(err)
			}
			for len(n.Loops()) > 0 {
				time.Sleep(loopPause)
				pauses++
			}
		}
		if pauses != 1+2+4 {
			t.Fatal("pauses of", pauses)
		}
		if _, err := n.ask(t, loopName); !errors.Is(err, ErrForwardLoop) {
			t.Fatal(err)
		}
		fixed.Store(true)
		n.setRoutes(dnsRoute{defaultRoute: true, servers: []upstream{server}}, dnsRoute{domains: []string{"corp"}, servers: []upstream{second}})
		time.Sleep(routeLifetime)
		_, _ = n.ask(t, loopName) // starts reading the routes again
		synctest.Wait()
		if _, err := n.ask(t, loopName); err != nil || len(n.Loops()) != 0 {
			t.Fatal(err, n.Loops())
		}
	}, defaultRoutes(server)...)
}

// A change of the network that leaves the DNS settings alone ends the pause too.
func TestForwardLoopRecheck(t *testing.T) {
	t.Parallel()
	server := forwardServer(2)
	var fixed atomic.Bool
	program := func(n *loopNet) func(context.Context, []byte) []byte {
		loop, answer := back(".", time.Millisecond)(n), answers(0)(n)
		return func(ctx context.Context, q []byte) []byte {
			if fixed.Load() {
				return answer(ctx, q)
			}
			return loop(ctx, q)
		}
	}
	runLoopNet(t, map[upstream]loopProgram{server: program}, func(t *testing.T, n *loopNet) {
		t.Helper()
		if _, err := n.ask(t, loopName); !errors.Is(err, ErrForwardLoop) {
			t.Fatal(err)
		}
		n.Recheck()
		synctest.Wait()
		if _, err := n.ask(t, loopName); !errors.Is(err, ErrForwardLoop) || len(n.Loops()) == 0 {
			t.Fatal("still there", err, n.Loops())
		}
		fixed.Store(true)
		n.Recheck()
		if loops := n.Loops(); len(loops) != 0 {
			t.Fatal(loops)
		}
		if _, err := n.ask(t, loopName); err != nil {
			t.Fatal(err)
		}
	}, defaultRoutes(server)...)
}

func TestProbeName(t *testing.T) {
	t.Parallel()
	if got := probeSuffixes("a.b.c.d.e.f"); !slices.Equal(got, []string{"a.b.c.d.e.f", "c.d.e.f", "d.e.f", "e.f", "f", "."}) {
		t.Fatal(got)
	}
	if got := probeSuffixes("host"); !slices.Equal(got, []string{"host", "."}) {
		t.Fatal(got)
	}
	name := probeName(".")
	if first, last, ok := strings.Cut(name, "."); !ok || first == last || len(last) < 16 || !validName(name) {
		t.Fatal(name)
	}
}
