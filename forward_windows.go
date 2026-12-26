package dnsx

import (
	"cmp"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

func (w *windowsDNS) forwarding() forwarding {
	return forwarding{root: true, lookup: w.lookup}
}

// adapterDNS is what one connected adapter says about name resolution.
type adapterDNS struct {
	name, suffix     string
	servers          []netip.Addr
	metric4, metric6 uint32
}

// The initial size the API documentation recommends.
const adapterBuffer = 15000

// Windows lists addresses of this prefix for an adapter without IPv6 DNS
// servers.
func unsetServers() netip.Prefix { return netip.MustParsePrefix("fec0:0:0:ffff::/64") }

// NRPT leaves the adapter DNS lists intact, so the original servers stay
// readable while the root is registered.
func adapterRoutes(context.Context) ([]dnsRoute, error) {
	first, err := readAdapters()
	if err != nil {
		return nil, err
	}
	var adapters []adapterDNS
	for a := first; a != nil; a = a.Next {
		if a.OperStatus != windows.IfOperStatusUp {
			continue
		}
		d := adapterDNS{
			name: windows.UTF16PtrToString(a.FriendlyName), suffix: windows.UTF16PtrToString(a.DnsSuffix),
			metric4: a.Ipv4Metric, metric6: a.Ipv6Metric,
		}
		for s := a.FirstDnsServerAddress; s != nil; s = s.Next {
			if server, ok := serverAddr(&s.Address); ok {
				d.servers = append(d.servers, server)
			}
		}
		adapters = append(adapters, d)
	}
	return windowsRoutes(adapters), nil
}

func readAdapters() (*windows.IpAdapterAddresses, error) {
	const flags = windows.GAA_FLAG_SKIP_UNICAST | windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST
	size := uint32(adapterBuffer)
	for {
		given := size
		buf := make([]byte, given)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])) //nolint:gosec // the API fills a buffer whose length varies
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &size)
		switch {
		case errors.Is(err, windows.ERROR_NO_DATA):
			return &windows.IpAdapterAddresses{}, nil
		case err == nil:
			return first, nil
		case !errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) || size <= given:
			return nil, fmt.Errorf("read adapter DNS: %w", err)
		}
	}
}

func serverAddr(a *windows.SocketAddress) (netip.Addr, bool) {
	if a.Sockaddr == nil {
		return netip.Addr{}, false
	}
	raw, err := a.Sockaddr.Sockaddr()
	if err != nil {
		return netip.Addr{}, false
	}
	switch s := raw.(type) {
	case *syscall.SockaddrInet4:
		return netip.AddrFrom4(s.Addr), true
	case *syscall.SockaddrInet6:
		ip := netip.AddrFrom16(s.Addr).Unmap()
		if s.ZoneId != 0 && ip.IsLinkLocalUnicast() {
			ip = ip.WithZone(strconv.FormatUint(uint64(s.ZoneId), 10))
		}
		return ip, true
	}
	return netip.Addr{}, false
}

// Each address family of an adapter has a metric of its own. The lowest
// comes first.
func windowsRoutes(adapters []adapterDNS) []dnsRoute {
	type ranked struct {
		route  dnsRoute
		metric uint32
	}
	unset := unsetServers()
	var found []ranked
	for _, a := range adapters {
		for _, v6 := range []bool{false, true} {
			route := dnsRoute{defaultRoute: true}
			if a.suffix != "" {
				route.domains = []string{normalize(a.suffix)}
			}
			for _, server := range a.servers {
				if server.Is6() == v6 && !unset.Contains(server) {
					route.servers = append(route.servers, upstream{link: a.name, addr: netip.AddrPortFrom(server, dnsPort)})
				}
			}
			metric := a.metric4
			if v6 {
				metric = a.metric6
			}
			if len(route.servers) > 0 {
				found = append(found, ranked{route: route, metric: metric})
			}
		}
	}
	slices.SortStableFunc(found, func(a, b ranked) int { return cmp.Compare(a.metric, b.metric) })
	routes := make([]dnsRoute, len(found))
	for i := range found {
		routes[i] = found[i].route
	}
	return routes
}

func bindInterface(d *net.Dialer, link string) {
	d.Control = func(network, _ string, c syscall.RawConn) error {
		iface, err := net.InterfaceByName(link)
		if err != nil {
			return fmt.Errorf("find DNS interface: %w", err)
		}
		level, index := windows.IPPROTO_IPV6, iface.Index
		if strings.HasSuffix(network, "4") {
			level = windows.IPPROTO_IP
			if index < 0 || uint64(index) > math.MaxUint32 {
				return windows.ERROR_INVALID_PARAMETER
			}
			// IP_UNICAST_IF takes the IPv4 index in network byte order.
			index = int(binary.NativeEndian.Uint32(binary.BigEndian.AppendUint32(nil, uint32(index))))
		}
		const unicastInterface = 31
		var bindErr error
		if err = c.Control(func(fd uintptr) { bindErr = windows.SetsockoptInt(windows.Handle(fd), level, unicastInterface, index) }); err != nil {
			return fmt.Errorf("control DNS socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("bind DNS socket to %s: %w", link, bindErr)
		}
		return nil
	}
}
