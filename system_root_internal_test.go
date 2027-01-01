package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/djylb/timeshim"
)

// Replay a complete lifecycle, interrupting after each mutation. Recovery
// always uses a new object, with no in-memory claims or rollback state.
func checkStops(t *testing.T, fixture func(func()) (run, recoverState func())) {
	t.Helper()
	type stopped struct{}
	for cut := 1; ; cut++ {
		step := 0
		running := true
		run, repair := fixture(func() {
			step++
			if running && step == cut {
				panic(stopped{})
			}
		})
		func() {
			defer func() {
				if v := recover(); v != nil && v != (stopped{}) {
					panic(v)
				}
			}()
			run()
		}()
		complete := step < cut
		running = false
		repair()
		if complete {
			return
		}
	}
}

func testSystem(driver systemDriver) *System {
	return &System{tag: ownTag, driver: driver, claim: fakeClaims{}.claim, clock: new(timeshim.Fake)}
}

func registerRoot(t *testing.T, s *System) []Overlap {
	t.Helper()
	ctx := t.Context()
	if _, err := s.Open(ctx, netip.IPv6Loopback()); err != nil {
		t.Fatal(err)
	}
	if !s.SupportsRoot() {
		t.Fatal("missing root capability")
	}
	overlaps, err := s.Install(ctx, InstallOptions{Suffixes: []string{"Zone.", ".", "."}})
	if err != nil {
		t.Fatal(err)
	}
	return overlaps
}

func TestRootUnsupported(t *testing.T) {
	t.Parallel()
	d := newResolverFiles(t.TempDir(), resolverMarker+ownTag)
	s := testSystem(d)
	ctx := t.Context()
	if _, err := s.Open(ctx, netip.IPv6Loopback()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(ctx, InstallOptions{Suffixes: []string{otherZone}}); err != nil {
		t.Fatal(err)
	}
	d.list = func(string) ([]os.DirEntry, error) { t.Fatal("touched files"); return nil, nil }
	if _, err := s.Install(ctx, InstallOptions{Suffixes: []string{".", "Zone."}}); !errors.Is(err, ErrRootUnsupported) || s.SupportsRoot() {
		t.Fatal(err)
	}
	if _, err := s.Install(ctx, InstallOptions{Suffixes: []string{".."}}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	d.list = os.ReadDir
	if _, err := os.Stat(filepath.Join(d.dir, otherZone)); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestResolvedRootStops(t *testing.T) {
	t.Parallel()
	checkStops(t, func(step func()) (func(), func()) {
		f := new(fakeResolved)
		d := f.driver(t)
		create := d.create
		d.create = func(name string, prefix netip.Prefix) (func() error, error) {
			step()
			f.links = []dnsLink{{name: name, index: 1, kind: dummyKind}}
			step()
			f.links[0].alias = dummyAlias(name)
			step()
			f.links = nil
			remove, err := create(name, prefix)
			step()
			return remove, err
		}
		d.run = func(ctx context.Context, args ...string) ([]byte, error) {
			out, err := f.run(ctx, args...)
			if len(args) == 1 {
				return append(out, []byte("Link 8 (other): ~.\n")...), err
			}
			if args[0] == "default-route" && args[2] != "true" {
				t.Fatal(args)
			}
			step()
			return out, err
		}
		return func() {
				got := registerRoot(t, testSystem(d))
				if !slices.Contains(got, Overlap{Suffix: ".", Other: otherZone, Domain: "."}) || f.domains != "~. ~zone" {
					t.Fatalf("domains %q report %v", f.domains, got)
				}
			}, func() {
				fresh := f.driver(t)
				fresh.pending = d.pending
				fresh.deleteLink = func(index int32) error {
					if index != 1 {
						t.Fatal(index)
					}
					f.links = nil
					return nil
				}
				if err := testSystem(fresh).Sweep(t.Context()); err != nil || len(f.links) > 0 {
					t.Fatalf("links %v: %v", f.links, err)
				}
			}
	})
}

func TestRootForwarding(t *testing.T) {
	t.Parallel()
	f := new(fakeResolved)
	d := f.driver(t)
	own := fmt.Sprintf("Link 1 (%s)\n Protocols: +DefaultRoute\n DNS Servers: %s", d.name, d.addr)
	status := own + fmt.Sprintf("\n\nLink 2 (a)\n Protocols: +DefaultRoute\n DNS Servers: %s %s", d.addr, dnsLinkAddress(2))
	d.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "status" {
			return []byte(status), nil
		}
		return f.run(ctx, args...)
	}
	s := testSystem(d)
	registerRoot(t, s)
	q, err := NewQuery(Question{Name: otherZone, Type: TypeA})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	plain := upstream{addr: netip.AddrPortFrom(dnsLinkAddress(2), dnsPort), link: "a"}
	secure := upstream{addr: netip.AddrPortFrom(dnsLinkAddress(3), tlsPort), link: "b", encrypted: true}
	checkDials(t, s, q, plain)
	status += fmt.Sprintf("\n\nLink 3 (b)\n Protocols: -DefaultRoute +DNSOverTLS\n DNS Servers: %s#%s\n DNS Domain: ~.", dnsLinkAddress(3), otherZone)
	checkDials(t, s, q, plain, secure)
	routes, err := d.routes(ctx)
	if err != nil || routes[1].servers[0].serverName != otherZone {
		t.Fatal(routes, err)
	}
	status = own
	s.dial = func(context.Context, string, string, string) (net.Conn, error) { return nil, io.ErrClosedPipe }
	if _, err = s.Forward(ctx, q); !errors.Is(err, ErrNoUpstream) {
		t.Fatal(err)
	}
	if _, err = s.Install(ctx, InstallOptions{}); err != nil {
		t.Fatal(err)
	}
	// Queries of the changeover meet the last snapshot, later ones nothing.
	if _, err = s.Forward(ctx, q); !errors.Is(err, ErrNoUpstream) {
		t.Fatal(err)
	}
	s.active.Load().latest.expires = time.Time{}
	if b, e := s.Forward(ctx, q); e != nil || b != nil {
		t.Fatal(b, e)
	}
}

func checkDials(t *testing.T, s *System, q []byte, want ...upstream) {
	t.Helper()
	var got []upstream
	s.dial = func(_ context.Context, n, a, l string) (net.Conn, error) {
		got = append(got, upstream{addr: netip.MustParseAddrPort(a), link: l, encrypted: n == upstreamTCP})
		return nil, io.ErrClosedPipe
	}
	if _, err := s.Forward(t.Context(), q); !errors.Is(err, io.ErrClosedPipe) || !slices.Equal(got, want) {
		t.Fatal(got, err)
	}
}

func TestStoreRootStops(t *testing.T) {
	t.Parallel()
	checkStops(t, func(step func()) (func(), func()) {
		dir := t.TempDir()
		var owner string
		store := fakeStore(t, step, &owner)
		adapter := func() *System {
			d := newResolverFiles(dir, resolverMarker+ownTag)
			d.store = &store
			return testSystem(d)
		}
		return func() {
				s := adapter()
				registerRoot(t, s)
				if err := s.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			}, func() {
				if err := os.WriteFile(filepath.Join(dir, otherZone), []byte(otherZone), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := adapter().Sweep(t.Context()); err != nil {
					t.Fatal(err)
				}
				entries, err := os.ReadDir(dir)
				if err != nil || owner != "" || len(entries) != 1 || entries[0].Name() != otherZone {
					t.Fatal(owner, entries, err)
				}
			}
	})
}

func fakeStore(t *testing.T, step func(), owner *string) dynamicStore {
	t.Helper()
	const key = servicePrefix + ownTag + "/DNS"
	return dynamicStore{dns: func(context.Context) (string, error) { return "", nil }, run: func(_ context.Context, in string) (string, error) {
		switch {
		case strings.HasPrefix(in, "list "):
			return "subKey [0] = " + key + "\n", nil
		case in == "show "+key+"\n":
			return *owner, nil
		case strings.HasPrefix(in, "d.init"):
			step()
			if !strings.Contains(in, `SupplementalMatchDomains * ""`) || !strings.Contains(in, "add "+key+"\n") {
				t.Fatal(in)
			}
			*owner = " DNSXOwner : " + ownTag + "\n"
			step()
		case in == "remove "+key+"\n":
			*owner = ""
			step()
		case in == "notify "+rereadKey+"\n":
			step()
		default:
			t.Fatal(in)
		}
		return "", nil
	}}
}

func TestStoreUpstreams(t *testing.T) {
	t.Parallel()
	s := dynamicStore{run: func(context.Context, string) (string, error) { return "", nil }, dns: func(context.Context) (string, error) {
		return fmt.Sprintf("resolver #1\n nameserver[0] : %s\nDNS configuration (for scoped queries)\nresolver #2\n nameserver[0] : %s\n if_index : 4 (b)\n port : 54\n", resolverLoopback(), dnsLinkAddress(2)), nil
	}}
	routes, err := s.routes(t.Context(), netip.AddrPortFrom(resolverLoopback(), dnsPort))
	servers, _ := selectServers(routes, otherZone, netip.AddrPortFrom(resolverLoopback(), dnsPort), nil)
	if err != nil || len(servers) != 1 || servers[0].link != "b" || servers[0].addr.Port() != 54 {
		t.Fatal(servers, err)
	}
}

// Listeners outside the system's rules need the servers of the system, too.
func TestForwardWithoutRoot(t *testing.T) {
	t.Parallel()
	var owner string
	store := fakeStore(t, func() {}, &owner)
	d := newResolverFiles(t.TempDir(), resolverMarker+ownTag)
	d.store = &store
	s := testSystem(d)
	ctx := t.Context()
	if _, err := s.Open(ctx, netip.IPv6Loopback()); err != nil {
		t.Fatal(err)
	}
	store.dns = func(context.Context) (string, error) {
		return fmt.Sprintf("resolver #1\n nameserver[0] : %s\nresolver #2\n domain : %s\n nameserver[0] : %s\n", dnsLinkAddress(2), otherZone, s.addr), nil
	}
	q, err := NewQuery(Question{Name: "example", Type: TypeA})
	if err != nil {
		t.Fatal(err)
	}
	opts := InstallOptions{Suffixes: []string{otherZone}, Forward: true}
	if _, err = s.Install(ctx, opts); err != nil || owner != "" {
		t.Fatal(owner, err)
	}
	checkDials(t, s, q, upstream{addr: netip.AddrPortFrom(dnsLinkAddress(2), dnsPort)})
	opts.Forward = false
	if _, err = s.Install(ctx, opts); err != nil {
		t.Fatal(err)
	}
	if s.active.Load().live() {
		t.Fatal("still forwarding")
	}
}
