package dnsx

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

var errConnectionInUse = errors.New("connection name is already in use")

type networkManagerDNS struct {
	resolved    *linuxDNS
	pending     intents
	listLinks   func() ([]dnsLink, error)
	run         func(context.Context, ...string) ([]byte, error)
	addr        netip.Addr
	link        string
	uuid        string
	useResolved bool
}

func (d *networkManagerDNS) activate(ctx context.Context) error {
	_, err := d.run(ctx, "connection", "up", "uuid", d.uuid)
	return err
}

func (d *networkManagerDNS) inspect(ctx context.Context) (dnsLink, error) {
	links, err := d.listLinks()
	if err != nil {
		return dnsLink{}, fmt.Errorf("inspect device %s: %w", d.link, err)
	}
	for _, link := range links {
		if link.name != d.link {
			continue
		}
		if link.kind == dummyKind {
			owner, readErr := d.run(ctx, "-g", "GENERAL.CON-UUID", "device", "show", d.link)
			if readErr != nil {
				return dnsLink{}, readErr
			}
			if strings.TrimSpace(string(owner)) == d.uuid {
				return link, nil
			}
		}
		return dnsLink{}, fmt.Errorf("%w: %s", errForeignLink, d.link)
	}
	return dnsLink{}, nil
}

func (d *networkManagerDNS) Install(ctx context.Context, suffixes []string) ([]Overlap, error) {
	link, err := d.inspect(ctx)
	if err != nil {
		return nil, &systemInstallUnchangedError{err}
	}
	if len(suffixes) == 0 && link.index == 0 {
		return nil, nil
	}
	if len(suffixes) > 0 && !slices.Contains(link.addrs, d.addr) {
		if err = d.activate(ctx); err != nil {
			return nil, err
		}
		link, err = d.inspect(ctx)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(link.addrs, d.addr) {
			return nil, fmt.Errorf("%w: %s", errLinkMissing, d.link)
		}
	}
	dns := ""
	if len(suffixes) > 0 {
		dns = d.addr.String()
	}
	return nil, d.modify(ctx, dns, suffixes)
}

func (d *networkManagerDNS) modify(ctx context.Context, dns string, suffixes []string) error {
	priority := "0"
	if slices.Contains(suffixes, ".") {
		// A negative parent priority shadows more specific domains on
		// other connections. Prefer our root only among equal matches.
		priority = "1"
	}
	_, err := d.run(ctx, "device", "modify", d.link, "ipv4.dns", dns, "ipv4.dns-search", strings.Join(routingDomains(suffixes), ","), "ipv4.dns-priority", priority)
	return err
}

func (d *networkManagerDNS) forwarding() forwarding {
	if d.useResolved {
		if d.resolved == nil {
			return forwarding{}
		}
		f := d.resolved.forwarding()
		f.setPort = nil // ipv4.dns holds addresses alone
		return f
	}
	return forwarding{root: true, lookup: d.routes}
}

func (d *networkManagerDNS) routes(ctx context.Context) ([]dnsRoute, error) {
	// Read device IP configuration, independent of the local caching stub.
	data, err := d.run(ctx, "-t", "-e", "no", "-f", "GENERAL.DEVICE,IP4.DNS,IP6.DNS,IP4.DOMAIN,IP6.DOMAIN,IP4.GATEWAY,IP6.GATEWAY", "device", "show")
	if err != nil {
		return nil, err
	}
	var routes []dnsRoute
	var route *dnsRoute
	var link string
	for line := range strings.SplitSeq(string(data), "\n") {
		key, value, _ := strings.Cut(line, ":")
		key, _, _ = strings.Cut(key, "[")
		if key == "GENERAL.DEVICE" {
			link = value
			route = nil
			if link != d.link {
				routes = append(routes, dnsRoute{})
				route = &routes[len(routes)-1]
			}
			continue
		}
		if route == nil || value == "" || value == "--" {
			continue
		}
		addNMField(route, link, key, value)
	}
	for i := range routes {
		if len(routes[i].domains) == 0 {
			routes[i].defaultRoute = true
		}
	}
	return routes, nil
}

func addNMField(route *dnsRoute, link, key, value string) {
	switch key {
	case "IP4.DNS", "IP6.DNS":
		route.servers = append(route.servers, resolvedServers([]string{value}, link, nil)...)
	case "IP4.DOMAIN", "IP6.DOMAIN":
		route.domains = append(route.domains, systemDomain(strings.TrimPrefix(value, "~")))
	case "IP4.GATEWAY", "IP6.GATEWAY":
		route.defaultRoute = true
	}
}

func (d *networkManagerDNS) sweep(ctx context.Context, reap reapFunc) error {
	return d.pending.sweep(reap, func(tag, uuid string) error {
		return d.remove(ctx, "dx"+tag, uuid)
	})
}

func (d *networkManagerDNS) Open(ctx context.Context, _ netip.Addr) (netip.Addr, error) {
	links, err := d.listLinks()
	if err != nil {
		return netip.Addr{}, err
	}
	for _, link := range links {
		if link.name == d.link {
			return netip.Addr{}, fmt.Errorf("%w: %s", errForeignLink, d.link)
		}
	}
	uuid := connectionUUID()
	if err = d.pending.begin(strings.TrimPrefix(d.link, "dx"), uuid); err != nil {
		return netip.Addr{}, err
	}
	d.uuid = uuid
	_, err = d.run(ctx, "connection", "add", "save", "no", "type", dummyKind, "ifname", d.link, "con-name", d.link,
		"connection.uuid", uuid, "connection.autoconnect", "no", "ipv4.method", "manual", "ipv4.addresses", netip.PrefixFrom(d.addr, ipv4Bits).String(),
		"ipv4.never-default", "yes", "ipv6.method", "disabled")
	if err != nil {
		return netip.Addr{}, err
	}
	if err := d.activate(ctx); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		return netip.Addr{}, errors.Join(err, d.Close(cleanup))
	}
	return d.addr, nil
}

func (d *networkManagerDNS) Close(ctx context.Context) error {
	if d.uuid == "" {
		return nil
	}
	if err := d.remove(ctx, d.link, d.uuid); err != nil {
		return err
	}
	if err := d.pending.done(strings.TrimPrefix(d.link, "dx"), d.uuid); err != nil {
		return err
	}
	d.uuid = ""
	return nil
}

func nmMissing(err error) bool {
	failure, ok := errors.AsType[*exec.ExitError](err)
	return ok && failure.ExitCode() == 10
}

// Connection names are not unique. Recheck the profile under the claim
// and delete the listed UUID so a namesake cannot be removed with it.
func (d *networkManagerDNS) remove(ctx context.Context, link, id string) error {
	fields, err := d.run(ctx, "-g", "connection.id,connection.type,connection.interface-name", "connection", "show", "uuid", id)
	if nmMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSuffix(string(fields), "\n") != link+"\ndummy\n"+link {
		if link == d.link {
			return errConnectionInUse
		}
		return nil
	}
	// Keep the profile until its device is gone so Sweep can repeat either step.
	if err = d.deleteDevice(ctx, link, id); err != nil {
		return err
	}
	if _, err = d.run(ctx, "connection", "delete", "uuid", id); err != nil {
		if nmMissing(err) {
			return nil
		}
		return err
	}
	return nil
}

func (d *networkManagerDNS) deleteDevice(ctx context.Context, link, id string) error {
	device, err := d.run(ctx, "-g", "GENERAL.TYPE,GENERAL.CON-UUID", "device", "show", link)
	if nmMissing(err) {
		return nil
	}
	if err != nil || strings.TrimSpace(string(device)) != dummyKind+"\n"+id {
		return err
	}
	_, err = d.run(ctx, "device", "delete", link)
	if nmMissing(err) {
		return nil
	}
	return err
}

// Use a fresh UUID to distinguish our profile from namesakes.
func connectionUUID() string {
	var id [16]byte
	_, _ = rand.Read(id[:])
	const versionMask, variantMask = 0xf0, 0xc0
	const version4, variantRFC = 0x40, 0x80
	id[6] = id[6]&^versionMask | version4
	id[8] = id[8]&^variantMask | variantRFC
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
