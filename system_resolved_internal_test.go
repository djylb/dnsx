package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
)

type fakeResolved struct {
	busErr, listErr error
	domains         string
	version         string
	links           []dnsLink
	creates         int32
	writes, repairs int
}

func (f *fakeResolved) driver(t *testing.T) *linuxDNS {
	t.Helper()
	l := &linuxDNS{pending: intents(t.TempDir()), name: "dx" + ownTag, addr: dnsLinkAddress(1)}
	l.listLinks = func() ([]dnsLink, error) { return f.links, f.listErr }
	l.create = func(name string, addr netip.Prefix) (func() error, error) {
		if len(f.links) > 0 {
			t.Fatal("created over an existing link")
		}
		f.creates++
		index := f.creates
		f.links = []dnsLink{{name, dummyKind, dummyAlias(name), []netip.Addr{addr.Addr()}, index}}
		return func() error {
			if len(f.links) > 0 && f.links[0].index == index && f.links[0].alias == dummyAlias(name) {
				f.links = nil
			}
			return nil
		}, nil
	}
	l.addAddress = func(index int32, addr netip.Addr) error {
		if index != f.links[0].index || addr != l.addr {
			t.Fatal("wrong repair")
		}
		f.repairs++
		f.links[0].addrs = append(f.links[0].addrs, addr)
		return nil
	}
	l.run = f.run
	return l
}

func (f *fakeResolved) run(_ context.Context, args ...string) ([]byte, error) {
	if slices.Equal(args, []string{"status"}) {
		return nil, nil
	}
	if slices.Equal(args, []string{"--version"}) {
		return []byte(f.version), nil
	}
	if slices.Equal(args, []string{"domain"}) {
		if f.busErr != nil {
			return nil, f.busErr
		}
		return fmt.Appendf(nil, "Global: ~zone\nLink %d (%s): %s\nLink 7 (vpn): ~ZONE. zone sub.zone\nLink 8 (peer): other\n", f.creates, "dx"+ownTag, strings.ReplaceAll(f.domains, " ", "\n        ")), nil
	}
	if len(f.links) == 0 || args[1] != strconv.Itoa(int(f.links[0].index)) {
		return nil, io.ErrClosedPipe
	}
	f.writes++
	if args[0] == "domain" {
		f.domains = strings.Join(args[2:], " ")
	}
	return nil, nil
}

func TestResolvedOpenBus(t *testing.T) {
	t.Parallel()
	f := fakeResolved{busErr: io.ErrClosedPipe}
	_, err := f.driver(t).Open(t.Context(), netip.Addr{})
	if !errors.Is(err, ErrNotReady) || !errors.Is(err, io.ErrClosedPipe) || f.creates != 0 {
		t.Fatalf("open=%v created=%d", err, f.creates)
	}
}

const otherZone = "other"

func openResolved(t *testing.T) (*fakeResolved, *System) {
	t.Helper()
	return openResolvedVersion(t, "systemd 249 (249.11)\n+PAM +AUDIT\n")
}

func openResolvedVersion(t *testing.T, version string) (*fakeResolved, *System) {
	t.Helper()
	ctx := t.Context()
	f := &fakeResolved{version: version}
	s := &System{driver: f.driver(t), tag: ownTag, claim: fakeClaims{}.claim}
	if _, err := s.Open(ctx, netip.IPv6Loopback()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(context.WithoutCancel(ctx)); err != nil {
			t.Error(err)
		}
	})
	return f, s
}

func TestResolvedInstall(t *testing.T) {
	t.Parallel()
	f, s := openResolved(t)
	install := func(creates int32, repairs int) {
		t.Helper()
		report, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"Zone", otherZone, "zone."}})
		if err != nil || f.creates != creates || f.repairs != repairs {
			t.Fatalf("install %v %+v", err, f)
		}
		want := []Overlap{{Suffix: otherZone, Other: "peer", Domain: otherZone}, {Suffix: "zone", Other: "vpn", Domain: "zone"}}
		if !slices.Equal(report, want) {
			t.Fatalf("report=%+v", report)
		}
	}
	install(1, 0)
	f.links[0].addrs = nil
	install(1, 1)
	f.links = nil
	install(2, 1)
	install(2, 1)
}

func TestResolvedLinkInspection(t *testing.T) {
	t.Parallel()
	f, s := openResolved(t)
	opts := InstallOptions{Suffixes: []string{otherZone}}
	f.listErr = io.ErrUnexpectedEOF
	if _, err := s.Install(t.Context(), opts); !errors.Is(err, f.listErr) {
		t.Fatal(err)
	}
	f.listErr = nil
	f.links[0].alias = ""
	for _, want := range []InstallOptions{opts, {}} {
		if _, err := s.Install(t.Context(), want); !errors.Is(err, errForeignLink) {
			t.Fatal(err)
		}
	}
	if f.writes != 0 || f.creates != 1 || f.repairs != 0 {
		t.Fatalf("unsafe install %+v", f)
	}
}

func TestResolvedReadFailure(t *testing.T) {
	t.Parallel()
	f, s := openResolved(t)
	f.busErr = io.ErrClosedPipe
	_, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{otherZone}})
	if !errors.Is(err, io.ErrClosedPipe) || f.writes != 5 {
		t.Fatalf("read and rollback %v %+v", err, f)
	}
}

func TestResolvedPortVersion(t *testing.T) {
	t.Parallel()
	for version, want := range map[string]bool{
		"systemd 245 (245.4-4ubuntu3.24)\n+PAM +AUDIT\n": false,
		"systemd 246 (v246.15-1.fc33)\n+PAM +AUDIT\n":    true,
		"systemd 256~rc3\n":                              true,
		"resolvectl\n":                                   false,
		"":                                               false,
	} {
		_, s := openResolvedVersion(t, version)
		if got := s.SupportsPort(); got != want {
			t.Errorf("%q: port supported %v", version, got)
		}
		_, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{otherZone}, Port: otherPort})
		if (err == nil) != want || !want && !errors.Is(err, errSystemPort) {
			t.Errorf("%q: %v", version, err)
		}
	}
}

// The rules of NetworkManager name an address alone, also where it hands them
// to systemd-resolved.
func TestNetworkManagerPort(t *testing.T) {
	t.Parallel()
	f := &fakeResolved{version: "systemd 249\n"}
	resolved := f.driver(t)
	if _, err := resolved.Open(t.Context(), netip.Addr{}); err != nil {
		t.Fatal(err)
	}
	if f := (&networkManagerDNS{useResolved: true, resolved: resolved}).forwarding(); f.setPort != nil || f.lookup == nil {
		t.Fatalf("%+v", f)
	}
}

func TestResolvedPort(t *testing.T) {
	t.Parallel()
	f, s := openResolved(t)
	d, ok := s.driver.(*linuxDNS)
	if !ok {
		t.Fatalf("driver %T", s.driver)
	}
	var servers []string
	d.run = func(ctx context.Context, args ...string) ([]byte, error) {
		if args[0] == "dns" {
			servers = append(servers, args[2])
		}
		return f.run(ctx, args...)
	}
	for _, port := range []uint16{0, otherPort} {
		if _, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{otherZone}, Port: port}); err != nil {
			t.Fatal(err)
		}
	}
	if !slices.Equal(servers, []string{"169.254.53.1", "169.254.53.1:5300"}) {
		t.Fatal(servers)
	}
}

func TestResolvedStatusSettings(t *testing.T) {
	t.Parallel()
	// Version 245 writes a row per setting.
	const status = `Global
       LLMNR setting: no
  DNSOverTLS setting: no

Link 3 (eth0)
      Current Scopes: DNS
DefaultRoute setting: yes
       LLMNR setting: yes
  DNSOverTLS setting: opportunistic
         DNS Servers: 192.0.2.1
                      192.0.2.2

Link 4 (vpn)
      Current Scopes: DNS
DefaultRoute setting: no
  DNSOverTLS setting: yes
         DNS Servers: 192.0.2.3
          DNS Domain: ~other
`
	routes := resolvedRoutes(status, "own")
	if len(routes) != 2 {
		t.Fatalf("%+v", routes)
	}
	plain, vpn := routes[0], routes[1]
	if !plain.defaultRoute || len(plain.servers) != 2 || !plain.servers[0].encrypted || !plain.servers[0].opportunistic {
		t.Errorf("default link %+v", plain)
	}
	if vpn.defaultRoute || !slices.Equal(vpn.domains, []string{otherZone}) || !vpn.servers[0].encrypted || vpn.servers[0].opportunistic {
		t.Errorf("link of a zone %+v", vpn)
	}
}
