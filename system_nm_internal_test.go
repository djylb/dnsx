package dnsx

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestNetworkManagerInstall(t *testing.T) {
	t.Parallel()
	d := networkManagerDNS{uuid: ownTag, link: "dx" + ownTag, addr: dnsLinkAddress(1)}
	var links []dnsLink
	d.listLinks = func() ([]dnsLink, error) { return links, nil }
	var writes []string
	d.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "-g" {
			return []byte(d.uuid), nil
		}
		writes = append(writes, strings.Join(args[:2], " "))
		if args[0] == "connection" {
			links = []dnsLink{{d.link, dummyKind, "", []netip.Addr{d.addr}, 1}}
		}
		return nil, nil
	}
	check := func(want ...string) {
		t.Helper()
		writes = nil
		_, err := d.Install(t.Context(), []string{otherZone})
		if err != nil || !slices.Equal(writes, want) {
			t.Fatalf("writes=%v err=%v", writes, err)
		}
	}
	const modify = "device modify"
	check("connection up", modify)
	check(modify)
	links[0].addrs = nil
	check("connection up", modify)
	links[0].kind = "foreign"
	writes = nil
	if _, err := d.Install(t.Context(), nil); err == nil || len(writes) > 0 {
		t.Fatalf("foreign link writes=%v err=%v", writes, err)
	}
}

type fakeNM struct {
	step       func()
	uuid, name string
	links      []dnsLink
	modify     []string
}

func (f *fakeNM) run(_ context.Context, args ...string) ([]byte, error) {
	switch strings.Join(args[:2], " ") {
	case "connection add":
		f.step()
		f.uuid = args[slices.Index(args, "connection.uuid")+1]
	case "connection up":
		f.links = []dnsLink{{name: f.name, index: 1, kind: dummyKind, addrs: []netip.Addr{dnsLinkAddress(1)}}}
	case "-g GENERAL.CON-UUID":
		return []byte(f.uuid), nil
	case "-g GENERAL.TYPE,GENERAL.CON-UUID":
		return []byte(dummyKind + "\n" + f.uuid), nil
	case "-g connection.id,connection.type,connection.interface-name":
		return f.profile()
	case "device modify":
		f.modify = args
	case "device delete":
		f.links = nil
	case "connection delete":
		f.uuid = ""
	default:
		return nil, io.ErrUnexpectedEOF
	}
	f.step()
	return nil, nil
}

func TestNMRootStops(t *testing.T) {
	t.Parallel()
	checkStops(t, func(step func()) (func(), func()) {
		f := fakeNM{name: "dx" + deadTag, step: step}
		dir := intents(t.TempDir())
		driver := func() *networkManagerDNS {
			return &networkManagerDNS{pending: dir, link: f.name, addr: dnsLinkAddress(1), run: f.run, listLinks: func() ([]dnsLink, error) { return f.links, nil }}
		}
		return func() {
				s := testSystem(driver())
				registerRoot(t, s)
				if !slices.Contains(f.modify, "~.,~zone") || !slices.Contains(f.modify, "ipv4.dns-priority") {
					t.Fatal(f.modify)
				}
				if err := s.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			}, func() {
				d := driver()
				d.link = "dx" + ownTag
				if err := testSystem(d).Sweep(t.Context()); err != nil || f.uuid != "" || len(f.links) != 0 {
					t.Fatal(f, err)
				}
			}
	})
}

func TestNMUpstreams(t *testing.T) {
	t.Parallel()
	d := networkManagerDNS{link: "dx" + ownTag}
	d.run = func(context.Context, ...string) ([]byte, error) {
		return fmt.Appendf(nil, "GENERAL.DEVICE:%s\nIP4.DNS[1]:%s\nGENERAL.DEVICE:b\nIP4.DOMAIN[1]:~%s\nIP4.DNS[1]:%s\n", d.link, dnsLinkAddress(1), otherZone, dnsLinkAddress(2)), nil
	}
	routes, err := d.routes(t.Context())
	if err != nil || len(routes) != 1 || routes[0].match(otherZone) < 1 || routes[0].servers[0].link != "b" {
		t.Fatal(routes, err)
	}
}

func (f *fakeNM) profile() ([]byte, error) {
	if f.uuid == "" {
		return nil, nil
	}
	return []byte(f.name + "\ndummy\n" + f.name), nil
}
