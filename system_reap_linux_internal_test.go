//go:build linux

package dnsx

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"math"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestAbstractClaim(t *testing.T) {
	t.Parallel()
	tag := instanceTag(rand.Text())
	release, err := claimTag(tag)
	if err != nil {
		t.Fatal(err)
	}
	_, err = claimTag(tag)
	release()
	if !errors.Is(err, fs.ErrExist) {
		t.Fatalf("duplicate claim = %v", err)
	}
	release, err = claimTag(tag)
	if err != nil {
		t.Fatal(err)
	}
	release()
}

func TestResolvedReap(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{liveTag: true}
	d := newLinux("test")
	d.name = "dx" + ownTag
	d.pending = intents(t.TempDir())
	ip := netip.MustParseAddr("169.254.53.60")
	local := netip.MustParseAddr("fe80::1")
	valid := []netip.Addr{ip, local}
	const name = "dx" + deadTag
	d.listLinks = func() ([]dnsLink, error) {
		return []dnsLink{
			{"dx" + ownTag, dummyKind, "", valid, 1},
			{name, dummyKind, "tunx:dummy:" + name, valid, 2},
			{"dx" + liveTag, dummyKind, "", valid, 3},
			{"dx1111111111", dummyKind, "", []netip.Addr{ip, netip.MustParseAddr("169.254.53.2")}, 4},
			{"tailscale0", "tun", "", valid, 5},
			{"docker0", "bridge", "", valid, 6},
			{"dummy0", dummyKind, "", valid, 7},
			{"dxZZ12345678", dummyKind, "", valid, 8},
			{name, "veth", "", valid, 9},
			{name, dummyKind, "tunx:dummy:dx" + ownTag, valid, 10},
			{name, dummyKind, "", []netip.Addr{ip, netip.MustParseAddr("169.254.54.1")}, 11},
			{name, dummyKind, "", []netip.Addr{ip, netip.MustParseAddr("2001:db8::1")}, 12},
			{name, dummyKind, "", []netip.Addr{local}, 13},
			{name, dummyKind, "", nil, 14},
			{name, dummyKind, "", []netip.Addr{ip, netip.MustParseAddr("::ffff:169.254.53.60")}, 15},
			{"dx123456789", dummyKind, "", valid, 16},
			{name + "0", dummyKind, "", valid, 17},
		}, nil
	}
	var removed []int32
	d.deleteLink = func(index int32) error {
		if !claims[ownTag] || index == 2 && !claims[deadTag] {
			t.Fatalf("removing %d without claim", index)
		}
		removed = append(removed, index)
		return nil
	}
	claims.sweep(t, d)
	if !slices.Equal(removed, []int32{2}) {
		t.Fatalf("removed links = %v", removed)
	}
}

func TestResolvconfReap(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{liveTag: true}
	d := newResolvconf(SystemConfig{}, "")
	d.entry = resolvEntryPrefix + ownTag
	d.pending = intents(t.TempDir())
	for _, tag := range []string{ownTag, deadTag, liveTag} {
		if err := d.pending.begin(tag, netip.IPv6Loopback().String()); err != nil {
			t.Fatal(err)
		}
	}
	var removed []string
	d.run = func(_ context.Context, _ io.Reader, args ...string) ([]byte, error) {
		switch args[0] {
		case "-i":
			return []byte("lo.dnsx" + ownTag + " lo.dnsx" + deadTag + "\nlo.dnsx" + liveTag + " eth0.dhcp lo.dnsx123 lo.dnsx" + deadTag + ".bak"), nil
		case "-l":
			if args[1] == resolvEntryPrefix+deadTag {
				return []byte("nameserver " + dnsLinkAddress(1).String()), nil
			}
			return []byte("nameserver " + netip.IPv6Loopback().String()), nil
		case "-d":
			if !claims[strings.TrimPrefix(args[1], resolvEntryPrefix)] {
				t.Fatalf("removing %v without claim", args)
			}
			removed = append(removed, args[1])
		default:
			t.Fatalf("unexpected command %v", args)
		}
		return nil, nil
	}
	claims.sweep(t, d)
	if !slices.Equal(removed, []string{"lo.dnsx" + ownTag}) {
		t.Fatalf("removed entries = %v", removed)
	}
}

const deadProfile = "dead"

func recordProfiles(t *testing.T, d *networkManagerDNS) {
	t.Helper()
	for id, tag := range map[string]string{"own": ownTag, deadProfile: deadTag, "live": liveTag, "mismatch": deadTag} {
		if err := d.pending.begin(tag, id); err != nil {
			t.Fatal(err)
		}
	}
}

func TestNetworkManagerReap(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{liveTag: true}
	d := newNetworkManager("test")
	d.link = "dx" + ownTag
	d.pending = intents(t.TempDir())
	recordProfiles(t, d)
	var removed []string
	d.run = func(_ context.Context, args ...string) ([]byte, error) {
		last := args[len(args)-1]
		switch strings.Join(args[:2], " ") {
		case "-g connection.id,connection.type,connection.interface-name":
			profiles := map[string]string{
				"own":       "dx" + ownTag + "\ndummy\ndx" + ownTag + "\n",
				deadProfile: "dx" + deadTag + "\ndummy\ndx" + deadTag + "\n",
				"mismatch":  "dx" + deadTag + "\ndummy\ndummy0\n",
			}
			if fields, ok := profiles[last]; ok {
				return []byte(fields), nil
			}
		case "-g GENERAL.TYPE,GENERAL.CON-UUID":
			if last == d.link {
				return []byte("dummy\nown\n"), nil
			}
			return []byte("dummy\nforeign\n"), nil
		case "connection delete", "device delete":
			if !claims[ownTag] || last == deadProfile && !claims[deadTag] {
				t.Fatalf("removing %v without claim", args)
			}
			removed = append(removed, strings.Join(args, " "))
			return nil, nil
		}
		t.Fatalf("unexpected nmcli %v", args)
		return nil, nil
	}
	claims.sweep(t, d)
	if !slices.Equal(removed, []string{"device delete dx" + ownTag, "connection delete uuid own", "connection delete uuid dead"}) {
		t.Fatalf("removed = %v", removed)
	}
}

func TestParseDummyLink(t *testing.T) {
	t.Parallel()
	const index = 42
	const name = "dx" + deadTag
	encode := func(value any) []byte {
		data, err := binary.Append(nil, binary.NativeEndian, value)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	attr := func(kind uint16, data []byte) []byte {
		length := len(data) + unix.SizeofRtAttr
		if length < 0 || length > math.MaxUint16 {
			return nil
		}
		b := encode(unix.RtAttr{Len: uint16(length), Type: kind})
		b = append(b, data...)
		return append(b, make([]byte, (-length)&(unix.RTA_ALIGNTO-1))...)
	}
	link := encode(unix.IfInfomsg{Index: index})
	link = append(link, attr(unix.IFLA_IFNAME, []byte(name+"\x00"))...)
	link = append(link, attr(unix.IFLA_IFALIAS, []byte("tunx:dummy:"+name+"\x00"))...)
	link = append(link, attr(unix.IFLA_LINKINFO|unix.NLA_F_NESTED, attr(unix.IFLA_INFO_KIND, []byte("dummy\x00")))...)
	links := []syscall.NetlinkMessage{{Header: syscall.NlMsghdr{Type: unix.RTM_NEWLINK}, Data: link}}
	address := func(family uint8, kind uint16, ip string) syscall.NetlinkMessage {
		data := encode(unix.IfAddrmsg{Family: family, Index: index})
		return syscall.NetlinkMessage{Header: syscall.NlMsghdr{Type: unix.RTM_NEWADDR}, Data: append(data, attr(kind, netip.MustParseAddr(ip).AsSlice())...)}
	}
	addresses := []syscall.NetlinkMessage{
		address(unix.AF_INET, unix.IFA_LOCAL, "169.254.53.60"),
		address(unix.AF_INET6, unix.IFA_ADDRESS, "fe80::1"),
	}
	got, err := parseLinks(links, addresses)
	if err != nil || len(got) != 1 || !got[0].owned() || got[0].index != index || got[0].alias != "tunx:dummy:"+name || len(got[0].addrs) != 2 {
		t.Fatalf("parsed links = %+v, err = %v", got, err)
	}
}
