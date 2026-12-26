package dnsx

import (
	"context"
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
