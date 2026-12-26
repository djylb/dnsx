//go:build linux

package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"testing"
)

type fakeConf struct {
	step      func()
	foreign   netip.Addr
	entry     string
	installed bool
}

func (f *fakeConf) run(_ context.Context, _ io.Reader, args ...string) ([]byte, error) {
	switch args[0] {
	case "-h":
		return []byte("-x exclusive"), nil
	case "-i":
		return []byte(f.entry), nil
	case "-x":
		f.step()
		f.entry = args[2]
		f.step()
		f.installed = true
	case "-l":
		if len(args) > 1 {
			return []byte("nameserver " + netip.IPv6Loopback().String()), nil
		}
		return fmt.Appendf(nil, "# resolv.conf from b.lease\nnameserver %s\n# resolv.conf from %s\nnameserver %s\n", f.foreign, f.entry, netip.IPv6Loopback()), nil
	case "-d":
		f.entry = ""
		f.step()
		f.installed = false
	case "-u":
		f.installed = false
	default:
		return nil, io.ErrUnexpectedEOF
	}
	f.step()
	return nil, nil
}

func TestResolvconfRootStops(t *testing.T) {
	t.Parallel()
	checkStops(t, func(step func()) (func(), func()) {
		dir := intents(t.TempDir())
		f := fakeConf{step: step, foreign: dnsLinkAddress(1)}
		driver := func() *resolvconfDNS {
			return &resolvconfDNS{pending: dir, entry: resolvEntryPrefix + ownTag, run: f.run, read: func() ([]netip.Addr, error) { return []netip.Addr{netip.IPv6Loopback()}, nil }}
		}
		return func() {
				s := testSystem(driver())
				registerRoot(t, s)
				q, err := NewQuery(Question{Name: otherZone, Type: TypeAAAA})
				if err != nil {
					t.Fatal(err)
				}
				first := upstream{addr: netip.AddrPortFrom(f.foreign, dnsPort), link: "b"}
				checkDials(t, s, q, first)
				f.foreign = dnsLinkAddress(2)
				checkDials(t, s, q, first, upstream{addr: netip.AddrPortFrom(f.foreign, dnsPort), link: "b"})
				if err := s.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			}, func() {
				f.foreign = dnsLinkAddress(3)
				if err := testSystem(driver()).Sweep(t.Context()); err != nil || f.installed || f.entry != "" || f.foreign != dnsLinkAddress(3) {
					t.Fatal(f, err)
				}
			}
	})
}

func TestResolvconfRootRequiresExclusive(t *testing.T) {
	t.Parallel()
	r := newResolvconf(SystemConfig{}, "")
	r.run = func(_ context.Context, _ io.Reader, args ...string) ([]byte, error) {
		if args[0] != "-h" {
			t.Fatal(args)
		}
		return []byte("-a -d"), nil
	}
	ctx := t.Context()
	s := testSystem(&linuxFallback{available: []systemDriver{r}})
	if _, err := s.Open(ctx, netip.IPv6Loopback()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(ctx, InstallOptions{Suffixes: []string{".", otherZone}}); s.SupportsRoot() || !errors.Is(err, ErrRootUnsupported) {
		t.Fatal(err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
}
