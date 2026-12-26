package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
)

const servicePrefix = "State:/Network/Service/dnsx-"

type dynamicStore struct {
	run func(context.Context, string) (string, error)
	dns func(context.Context) (string, error)
}

func (d *resolverFiles) forwarding() forwarding {
	if d.store == nil {
		return forwarding{}
	}
	return forwarding{root: true, lookup: d.store.routes}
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
		if err := reap(tag, func() error { return s.update(ctx, tag, netip.Addr{}) }); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

// Publish the complete dictionary, including its ownership marker, at once.
// "add" cannot overwrite another service even if it appears after the read.
func (s *dynamicStore) update(ctx context.Context, tag string, addr netip.Addr) error {
	key := servicePrefix + tag + "/DNS"
	data, err := s.run(ctx, "show "+key+"\n")
	if err != nil {
		return err
	}
	owned := strings.Contains(data, "DNSXOwner : "+tag+"\n")
	var script string
	switch {
	case addr.IsValid() && !owned:
		script = fmt.Sprintf(`d.init
d.add DNSXOwner %s
d.add ServerAddresses * %s
d.add SupplementalMatchDomains * ""
d.add SupplementalMatchOrders * # 1
d.add SearchOrder # 1
add %s
`, tag, addr, key)
	case !addr.IsValid() && owned:
		script = "remove " + key + "\n"
	default:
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

func (s *dynamicStore) routes(ctx context.Context) ([]dnsRoute, error) {
	data, err := s.dns(ctx)
	if err != nil {
		return nil, err
	}
	// Some services appear only in the scoped view after adding the
	// supplemental default. Use those when the first view has no upstream.
	general, scoped, _ := strings.Cut(data, "DNS configuration (for scoped queries)")
	routes := serviceRoutes(general)
	if len(selectServers(routes, "", resolverLoopback())) == 0 {
		return append(routes, serviceRoutes(scoped)...), nil
	}
	return routes, nil
}

func serviceRoutes(data string) []dnsRoute {
	var routes []dnsRoute
	for section := range strings.SplitSeq(data, "resolver #") {
		route := serviceRoute(section)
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
