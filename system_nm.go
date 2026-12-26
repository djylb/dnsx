package dnsx

import (
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

type networkManagerDNS struct {
	listLinks func() ([]dnsLink, error)
	run       func(context.Context, ...string) ([]byte, error)
	addr      netip.Addr
	link      string
	uuid      string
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
	_, err = d.run(ctx, "device", "modify", d.link, "ipv4.dns", dns, "ipv4.dns-search", strings.Join(routingDomains(suffixes), ","))
	return nil, err
}
