package dnsx

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const servicePrefix = "State:/Network/Service/dnsx-"

type dynamicStore struct {
	// changed calls back after each change of the DNS settings until ctx ends.
	changed func(ctx context.Context, changed func()) error
	run     func(context.Context, string) (string, error)
	dns     func(context.Context) (string, error)
}

func (d *resolverFiles) forwarding() forwarding {
	f := forwarding{setPort: func(port uint16) { d.port = port }}
	if d.store != nil {
		own := netip.AddrPortFrom(d.addr, d.port)
		f.root = true
		f.notify = d.store.changed
		f.lookup = func(ctx context.Context) ([]dnsRoute, error) { return d.store.routes(ctx, own) }
	}
	return f
}

func (s *dynamicStore) tags(ctx context.Context) ([]string, error) {
	out, err := s.run(ctx, "list "+servicePrefix+".*/DNS\n")
	if err != nil {
		return nil, err
	}
	var tags []string
	for row := range strings.SplitSeq(out, "\n") {
		_, key, ok := strings.Cut(row, " = "+servicePrefix)
		tag, found := strings.CutSuffix(key, "/DNS")
		if ok && found && validTag(tag) {
			tags = append(tags, tag)
		}
	}
	return tags, nil
}

func (s *dynamicStore) sweep(ctx context.Context, reap reapFunc) error {
	tags, err := s.tags(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, tag := range tags {
		if err := reap(tag, func() error { return s.update(ctx, tag, netip.AddrPort{}) }); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (s *dynamicStore) update(ctx context.Context, tag string, addr netip.AddrPort) error {
	key := servicePrefix + tag + "/DNS"
	data, err := s.run(ctx, "show "+key+"\n")
	if err != nil {
		return err
	}
	script := storeChange(data, key, tag, addr)
	if script == "" {
		return nil
	}
	output, err := s.run(ctx, script)
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "" {
		return fmt.Errorf("dynamic store: %w: %s", ErrUnavailable, output)
	}
	return nil
}

// Publish the complete dictionary, including its ownership marker, at once.
// "add" cannot overwrite another service even if it appears after the read.
// "set" replaces an entry of this instance that names another port.
func storeChange(data, key, tag string, addr netip.AddrPort) string {
	owned := strings.Contains(data, "DNSXOwner : "+tag+"\n")
	switch {
	case !addr.IsValid() && owned:
		return "remove " + key + "\n"
	case !addr.IsValid() || owned && storePort(data) == addr.Port():
		return ""
	case owned:
		return storeEntry(tag, addr) + "set " + key + "\n"
	}
	return storeEntry(tag, addr) + "add " + key + "\n"
}

func storeEntry(tag string, addr netip.AddrPort) string {
	entry := fmt.Sprintf(`d.init
d.add DNSXOwner %s
d.add ServerAddresses * %s
d.add SupplementalMatchDomains * ""
d.add SupplementalMatchOrders * # 1
d.add SearchOrder # 1
`, tag, addr.Addr())
	if addr.Port() != dnsPort {
		entry += fmt.Sprintf("d.add ServerPort # %d\n", addr.Port())
	}
	return entry
}

func storePort(entry string) uint16 {
	for line := range strings.Lines(entry) {
		if value, ok := strings.CutPrefix(strings.TrimSpace(line), "ServerPort : "); ok {
			port, _ := strconv.ParseUint(value, 10, 16)
			return uint16(port)
		}
	}
	return dnsPort
}

// peers returns the listeners of all instances that take every query. Two of
// them that forward to each other would never answer.
func (s *dynamicStore) peers(ctx context.Context, own netip.AddrPort) ([]netip.AddrPort, error) {
	listeners := []netip.AddrPort{own}
	tags, err := s.tags(ctx)
	for _, tag := range tags {
		var entry string
		if entry, err = s.run(ctx, "show "+servicePrefix+tag+"/DNS\n"); err != nil {
			break
		}
		listeners = append(listeners, netip.AddrPortFrom(resolverLoopback(), storePort(entry)))
	}
	return listeners, err
}

func (s *dynamicStore) routes(ctx context.Context, own netip.AddrPort) ([]dnsRoute, error) {
	listeners, err := s.peers(ctx, own)
	if err != nil {
		return nil, err
	}
	data, err := s.dns(ctx)
	if err != nil {
		return nil, err
	}
	// Some services appear only in the scoped view after adding the
	// supplemental default. Use those when the first view has no upstream.
	general, scoped, _ := strings.Cut(data, scopedServices)
	routes := serviceRoutes(general, listeners)
	services := serviceRoutes(scoped, listeners)
	if servers, _ := selectServers(routes, "", own, nil); len(servers) > 0 {
		for i := range services {
			services[i].defaultRoute, services[i].reserve = false, true
		}
	}
	return append(routes, services...), nil
}

// mDNSResponder keeps resolvers of its own under this key. A notice of it makes
// the system build its DNS configuration again, with the resolver files.
const rereadKey = "State:/Network/PrivateDNS"

func (s *dynamicStore) reread(ctx context.Context) error {
	output, err := s.run(ctx, "notify "+rereadKey+"\n")
	if err != nil {
		return err
	}
	if strings.TrimSpace(output) != "" {
		return fmt.Errorf("dynamic store: %w: %s", ErrUnavailable, output)
	}
	return nil
}

// listed tells which of the domains the system still asks at their listener.
func (s *dynamicStore) listed(ctx context.Context, listeners map[string]netip.AddrPort) (map[string]bool, error) {
	data, err := s.dns(ctx)
	if err != nil {
		return nil, err
	}
	found := make(map[string]bool)
	for section := range strings.SplitSeq(data, "resolver #") {
		route := serviceRoute(section)
		for _, domain := range route.domains {
			at, ok := listeners[domain]
			if ok && slices.ContainsFunc(route.servers, func(u upstream) bool { return u.listensAt(at) }) {
				found[domain] = true
			}
		}
	}
	return found, nil
}

const scopedServices = "DNS configuration (for scoped queries)"

// overlaps reports the services that take a wanted suffix as well. Those for
// every name without a domain are the default of the system, unless they are
// marked as an addition to it.
func (s *dynamicStore) overlaps(ctx context.Context, want []string, own netip.AddrPort) ([]Overlap, error) {
	if len(want) == 0 {
		return nil, nil
	}
	data, err := s.dns(ctx)
	if err != nil {
		return nil, err
	}
	var report []Overlap
	general, _, _ := strings.Cut(data, scopedServices)
	for section := range strings.SplitSeq(general, "resolver #") {
		route := serviceRoute(section)
		if len(route.servers) == 0 || route.servers[0].listensAt(own) {
			continue
		}
		domains := route.domains
		if len(domains) == 0 && strings.Contains(section, "Supplemental") {
			domains = []string{"."}
		}
		for _, domain := range domains {
			if _, found := slices.BinarySearch(want, domain); found {
				server := route.servers[0]
				report = append(report, Overlap{Suffix: domain, Other: cmp.Or(server.link, server.addr.Addr().String()), Domain: domain})
			}
		}
	}
	return report, nil
}

func serviceRoutes(data string, listeners []netip.AddrPort) []dnsRoute {
	var routes []dnsRoute
	for section := range strings.SplitSeq(data, "resolver #") {
		route := serviceRoute(section)
		route.servers = slices.DeleteFunc(route.servers, func(s upstream) bool {
			return slices.ContainsFunc(listeners, s.listensAt)
		})
		if len(route.servers) > 0 {
			routes = append(routes, route)
		}
	}
	return routes
}

func serviceRoute(section string) dnsRoute {
	var route dnsRoute
	var link string
	var port uint16
	var servers []netip.Addr
	for line := range strings.SplitSeq(section, "\n") {
		field, value, ok := strings.Cut(line, " : ")
		if !ok {
			continue
		}
		field, _, _ = strings.Cut(strings.TrimSpace(field), "[")
		value = strings.TrimSpace(value)
		switch field {
		case "domain":
			route.domains = append(route.domains, systemDomain(value))
		case "nameserver":
			if a, err := netip.ParseAddr(value); err == nil {
				servers = append(servers, a)
			}
		case "port":
			n, _ := strconv.ParseUint(value, 10, 16)
			port = uint16(n)
		case "if_index":
			_, name, _ := strings.Cut(value, "(")
			link = strings.TrimSuffix(name, ")")
		}
	}
	route.defaultRoute = len(route.domains) == 0
	for _, server := range servers {
		route.servers = append(route.servers, upstream{addr: netip.AddrPortFrom(server, port), link: link})
	}
	return route
}
