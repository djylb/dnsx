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
	ctx := t.Context()
	f := new(fakeResolved)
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
		want := []Overlap{{otherZone, "peer", otherZone}, {"zone", "vpn", "zone"}}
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
