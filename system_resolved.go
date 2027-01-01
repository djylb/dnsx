package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

var (
	errLinkMissing   = errors.New("dummy link or address missing after creation")
	errForeignLink   = errors.New("foreign link occupies resolver name")
	errDomainMissing = errors.New("resolved did not register routing domain")
)

type linuxDNS struct {
	pending    intents
	addAddress func(int32, netip.Addr) error
	create     func(string, netip.Prefix) (func() error, error)
	run        func(context.Context, ...string) ([]byte, error)
	listLinks  func() ([]dnsLink, error)
	deleteLink func(int32) error
	remove     func() error
	addr       netip.Addr
	name       string
	index      int32
	port       uint16
	namesPort  bool
}

const dummyKind = "dummy"

type dnsLink struct {
	name, kind, alias string
	addrs             []netip.Addr
	index             int32
}

func (l dnsLink) owned() bool {
	tag, ok := strings.CutPrefix(l.name, "dx")
	if !ok || !validTag(tag) || l.kind != dummyKind || l.alias != dummyAlias(l.name) {
		return false
	}
	return dnsAddresses(l.addrs)
}

func dnsLinkAddress(host byte) netip.Addr {
	return netip.AddrFrom4([4]byte{169, 254, 53, host})
}

func dnsAddresses(addrs []netip.Addr) bool {
	const poolBits = 24
	pool := netip.PrefixFrom(dnsLinkAddress(0), poolBits)
	for _, addr := range addrs {
		if addr.Is6() && !addr.Is4In6() && addr.IsLinkLocalUnicast() {
			continue
		}
		if !addr.Is4() || !pool.Contains(addr) {
			return false
		}
	}
	return true
}

func (l *linuxDNS) sweep(ctx context.Context, reap reapFunc) error {
	// A stop inside link creation may precede both the alias and address.
	if err := l.pending.sweep(reap, l.removePending); err != nil {
		return err
	}
	links, err := l.listLinks()
	if err != nil {
		return fmt.Errorf("list dummy links: %w", err)
	}
	var failures []error
	for _, link := range links {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if !link.owned() {
			continue
		}
		err := reap(strings.TrimPrefix(link.name, "dx"), func() error {
			return l.deleteLink(link.index)
		})
		if err != nil {
			failures = append(failures, fmt.Errorf("remove dummy link %s: %w", link.name, err))
		}
	}
	return errors.Join(failures...)
}

func (l *linuxDNS) removePending(tag, id string) error {
	links, err := l.listLinks()
	if err != nil {
		return fmt.Errorf("inspect pending link: %w", err)
	}
	for _, link := range links {
		if link.name == "dx"+tag && link.kind == dummyKind && link.alias == "" && len(link.addrs) == 0 && id == "create" {
			return l.deleteLink(link.index)
		}
	}
	return nil
}

// Open creates the link with the resolver address.
func (l *linuxDNS) Open(ctx context.Context, _ netip.Addr) (netip.Addr, error) {
	if _, err := l.run(ctx, "domain"); err != nil {
		if ctx.Err() != nil {
			return netip.Addr{}, fmt.Errorf("query resolved: %w", ctx.Err())
		}
		return netip.Addr{}, fmt.Errorf("%w: query resolved: %w", ErrNotReady, err)
	}
	version, err := l.run(ctx, "--version")
	if err != nil {
		return netip.Addr{}, fmt.Errorf("read resolved version: %w", err)
	}
	l.namesPort = resolvedVersion(string(version)) >= resolvedPortVersion
	if err := l.createLink(ctx); err != nil {
		return netip.Addr{}, err
	}
	return l.addr, nil
}

// resolvedPortVersion is the first systemd-resolved that accepts a port with
// the DNS server of a link.
const resolvedPortVersion = 246

// resolvedVersion reads the first line of "resolvectl --version", such as
// "systemd 245 (245.4-4ubuntu3)". Zero means unknown.
func resolvedVersion(out string) int {
	rest, ok := strings.CutPrefix(out, "systemd ")
	if !ok {
		return 0
	}
	end := strings.IndexFunc(rest, func(r rune) bool { return r < '0' || r > '9' })
	if end < 0 {
		end = len(rest)
	}
	version, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0
	}
	return version
}

func (l *linuxDNS) createLink(ctx context.Context) error {
	link, err := l.inspect()
	if err != nil {
		return err
	}
	if link.index != 0 {
		return fmt.Errorf("%w: %s", errForeignLink, l.name)
	}
	tag := strings.TrimPrefix(l.name, "dx")
	if err = l.pending.begin(tag, "create"); err != nil {
		return err
	}
	remove, err := l.create(l.name, netip.PrefixFrom(l.addr, ipv4Bits))
	finishErr := l.pending.done(tag, "create")
	if err != nil {
		return errors.Join(fmt.Errorf("create dummy link %s: %w", l.name, err), finishErr)
	}
	l.remove = remove
	l.index = 0
	link, err = l.inspect()
	err = errors.Join(err, finishErr)
	if err == nil && (link.index == 0 || !slices.Contains(link.addrs, l.addr)) {
		err = fmt.Errorf("%w: %s", errLinkMissing, l.name)
	}
	if err != nil {
		return errors.Join(err, l.Close(ctx))
	}
	l.index = link.index
	return nil
}

func (l *linuxDNS) inspect() (dnsLink, error) {
	links, err := l.listLinks()
	if err != nil {
		return dnsLink{}, fmt.Errorf("inspect link %s: %w", l.name, err)
	}
	for _, link := range links {
		if link.name != l.name {
			continue
		}
		if link.kind != dummyKind || link.alias != dummyAlias(l.name) || l.index != 0 && link.index != l.index {
			return dnsLink{}, fmt.Errorf("%w: %s", errForeignLink, l.name)
		}
		return link, nil
	}
	return dnsLink{}, nil
}

func (l *linuxDNS) ensureLink(ctx context.Context, active bool) error {
	link, err := l.inspect()
	if err != nil {
		return err
	}
	if link.index == 0 {
		// Release the old handle before creating a replacement.
		if err = l.Close(ctx); err != nil || !active {
			return err
		}
		return l.createLink(ctx)
	}
	if l.index == 0 || l.remove == nil {
		return fmt.Errorf("%w: %s", errForeignLink, l.name)
	}
	if active && !slices.Contains(link.addrs, l.addr) {
		if err = l.addAddress(link.index, l.addr); err != nil {
			return fmt.Errorf("restore address on %s: %w", l.name, err)
		}
	}
	return nil
}

// Install sets the link's DNS server and routing domains to suffixes
// (none: reverts the link's settings).
func (l *linuxDNS) Install(ctx context.Context, suffixes []string) ([]Overlap, error) {
	if err := ctx.Err(); err != nil {
		return nil, &systemInstallUnchangedError{err}
	}
	if err := l.ensureLink(ctx, len(suffixes) > 0); err != nil {
		return nil, &systemInstallUnchangedError{err}
	}
	if l.index == 0 {
		return nil, nil
	}
	id := strconv.Itoa(int(l.index))
	if len(suffixes) == 0 {
		return nil, l.set(ctx, "revert", id)
	}
	if err := l.set(ctx, "default-route", id, strconv.FormatBool(slices.Contains(suffixes, "."))); err != nil {
		return nil, err
	}
	if err := l.set(ctx, "dnsovertls", id, "no"); err != nil {
		return nil, err
	}
	if err := l.set(ctx, "dns", id, l.server()); err != nil {
		return nil, err
	}
	if err := l.set(ctx, append([]string{"domain", id}, routingDomains(suffixes)...)...); err != nil {
		return nil, err
	}
	out, err := l.run(ctx, "domain")
	if err != nil {
		return nil, fmt.Errorf("read resolved domains: %w", err)
	}
	return l.overlaps(string(out), suffixes)
}

func (l *linuxDNS) overlaps(out string, want []string) ([]Overlap, error) {
	owner := "Link " + strconv.Itoa(int(l.index)) + " (" + l.name
	owned := make(map[string]bool)
	var report []Overlap
	var name string
	own := false
	for row := range strings.SplitSeq(out, "\n") {
		// resolvectl wraps a long list at 80 columns. The next rows are
		// indented and have no header of their own.
		domains := row
		if !strings.HasPrefix(row, " ") {
			var header string
			header, domains, _ = strings.Cut(row, "):")
			_, name, _ = strings.Cut(header, " (")
			if !strings.HasPrefix(header, "Link ") {
				name = ""
			}
			own = header == owner
		}
		if name == "" {
			continue
		}
		for field := range strings.FieldsSeq(domains) {
			domain := systemDomain(strings.TrimPrefix(field, "~"))
			if own {
				owned[domain] = true
			} else if _, found := slices.BinarySearch(want, domain); found {
				report = append(report, Overlap{Suffix: domain, Other: name, Domain: domain})
			}
		}
	}
	for _, suffix := range want {
		if !owned[suffix] {
			return nil, fmt.Errorf("%w: %s on %s", errDomainMissing, suffix, l.name)
		}
	}
	return report, nil
}

// Close deletes the link (resolved drops its settings with it).
func (l *linuxDNS) Close(context.Context) error {
	if l.remove == nil {
		return nil
	}
	err := l.remove()
	if err == nil {
		l.remove = nil
		l.index = 0
	}
	return err
}

func (l *linuxDNS) set(ctx context.Context, args ...string) error {
	_, err := l.run(ctx, args...)
	return err
}

func dummyAlias(name string) string { return "tunx:dummy:" + name }

func routingDomains(suffixes []string) []string {
	doms := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		doms = append(doms, "~"+s)
	}
	return doms
}

func (l *linuxDNS) forwarding() forwarding {
	f := forwarding{root: true, lookup: l.routes}
	if l.namesPort {
		f.setPort = func(port uint16) { l.port = port }
	}
	return f
}

func (l *linuxDNS) server() string {
	if l.port == 0 || l.port == dnsPort {
		return l.addr.String()
	}
	return netip.AddrPortFrom(l.addr, l.port).String()
}

func (l *linuxDNS) routes(ctx context.Context) ([]dnsRoute, error) {
	data, err := l.run(ctx, "status")
	if err != nil {
		return nil, err
	}
	return resolvedRoutes(string(data), l.name), nil
}

func resolvedRoutes(status, own string) []dnsRoute {
	var routes []dnsRoute
	var fallback dnsRoute
	for section := range strings.SplitSeq(status, "\n\n") {
		header, body, _ := strings.Cut(strings.TrimSpace(section), "\n")
		link := ""
		if header != "Global" {
			_, name, ok := strings.Cut(header, " (")
			link = strings.TrimSuffix(name, ")")
			if !ok || link == own {
				continue
			}
		}
		fields := statusFields(body)
		if scopes := fields["Current Scopes"]; len(scopes) > 0 && !slices.Contains(scopes, "DNS") {
			continue
		}
		route := resolvedRoute(fields, link)
		if link == "" {
			fallback = dnsRoute{defaultRoute: true, servers: resolvedServers(fields["Fallback DNS Servers"], link, statusProtocols(fields))}
		}
		if len(route.servers) > 0 {
			routes = append(routes, route)
		}
	}
	if len(routes) == 0 {
		return []dnsRoute{fallback}
	}
	return routes
}

// Wrapped lists continue on an indented row, including IPv6 literals.
func statusFields(body string) map[string][]string {
	fields := make(map[string][]string)
	var key string
	for line := range strings.SplitSeq(body, "\n") {
		value := strings.TrimSpace(line)
		if field, rest, ok := strings.Cut(value, ": "); ok {
			key, value = field, rest
		}
		fields[key] = append(fields[key], strings.Fields(value)...)
	}
	return fields
}

// statusProtocols lists the settings in the form of current versions. Older
// ones, such as 245, write a row per setting.
func statusProtocols(fields map[string][]string) []string {
	protocols := slices.Clone(fields["Protocols"])
	if slices.Contains(fields["DefaultRoute setting"], "yes") {
		protocols = append(protocols, "+DefaultRoute")
	}
	switch tls := fields["DNSOverTLS setting"]; {
	case slices.Contains(tls, "yes"):
		protocols = append(protocols, "+DNSOverTLS")
	case slices.Contains(tls, "opportunistic"):
		protocols = append(protocols, "DNSOverTLS=opportunistic")
	}
	return protocols
}

func resolvedServers(values []string, link string, protocols []string) []upstream {
	opportunistic := slices.Contains(protocols, "DNSOverTLS=opportunistic")
	encrypted := opportunistic || slices.Contains(protocols, "+DNSOverTLS")
	var servers []upstream
	for _, value := range values {
		host, name, _ := strings.Cut(value, "#")
		addr, err := netip.ParseAddrPort(host)
		if err != nil {
			ip, parseErr := netip.ParseAddr(host)
			if parseErr != nil {
				continue
			}
			addr = netip.AddrPortFrom(ip, 0)
		}
		servers = append(servers, upstream{addr: addr, link: link, serverName: name, encrypted: encrypted, opportunistic: opportunistic})
	}
	return servers
}

func resolvedRoute(fields map[string][]string, link string) dnsRoute {
	protocols := statusProtocols(fields)
	route := dnsRoute{defaultRoute: link == "" || slices.Contains(protocols, "+DefaultRoute") || slices.Contains(fields["Default Route"], "yes")}
	route.reserve = !route.defaultRoute && !slices.ContainsFunc(fields["DNS Domain"], func(d string) bool { return strings.HasPrefix(d, "~") })
	for _, domain := range fields["DNS Domain"] {
		route.domains = append(route.domains, systemDomain(strings.TrimPrefix(domain, "~")))
	}
	route.servers = resolvedServers(fields["DNS Servers"], link, protocols)
	return route
}
