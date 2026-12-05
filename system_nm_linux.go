package dnsx

import (
	"context"
	"errors"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
)

var errConnectionInUse = errors.New("connection name is already in use")

type networkManagerDNS struct {
	addr netip.Addr
	link string
	open bool
}

func newNetworkManager(instance string) *networkManagerDNS {
	d := newLinux(instance)
	return &networkManagerDNS{link: d.name, addr: d.addr}
}

func (d *networkManagerDNS) Sweep(ctx context.Context) error { return d.remove(ctx) }

func (d *networkManagerDNS) Open(ctx context.Context, _ netip.Addr) (netip.Addr, error) {
	_, err := command(ctx, nil, "nmcli", "connection", "add", "save", "no", "type", "dummy", "ifname", d.link, "con-name", d.link,
		"connection.autoconnect", "no", "ipv4.method", "manual", "ipv4.addresses", netip.PrefixFrom(d.addr, ipv4Bits).String(),
		"ipv4.never-default", "yes", "ipv6.method", "disabled")
	if err != nil {
		return netip.Addr{}, err
	}
	d.open = true
	if _, err := command(ctx, nil, "nmcli", "connection", "up", "id", d.link); err != nil {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		return netip.Addr{}, errors.Join(err, d.Close(cleanup))
	}
	return d.addr, nil
}

func (d *networkManagerDNS) Install(ctx context.Context, suffixes []string) error {
	dns := ""
	doms := slices.Clone(suffixes)
	if len(doms) > 0 {
		dns = d.addr.String()
		for i := range doms {
			doms[i] = "~" + doms[i]
		}
	}
	_, err := command(ctx, nil, "nmcli", "device", "modify", d.link, "ipv4.dns", dns, "ipv4.dns-search", strings.Join(doms, ","))
	return err
}

func (d *networkManagerDNS) Close(ctx context.Context) error {
	if !d.open {
		return nil
	}
	if err := d.remove(ctx); err != nil {
		return err
	}
	d.open = false
	return nil
}

func (d *networkManagerDNS) remove(ctx context.Context) error {
	fields, err := command(ctx, nil, "nmcli", "-t", "-g", "connection.type,connection.interface-name", "connection", "show", "id", d.link)
	if failure, ok := errors.AsType[*exec.ExitError](err); ok && failure.ExitCode() == 10 {
		return nil
	}
	if err != nil {
		return err
	}
	s := strings.Fields(string(fields))
	if !slices.Contains(s, "dummy") || !slices.Contains(s, d.link) {
		return errConnectionInUse
	}
	if _, err = command(ctx, nil, "nmcli", "connection", "delete", "id", d.link); err != nil {
		return err
	}
	_, err = command(ctx, nil, "nmcli", "device", "delete", d.link)
	if failure, ok := errors.AsType[*exec.ExitError](err); ok && failure.ExitCode() == 10 {
		return nil
	}
	return err
}
