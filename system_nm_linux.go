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
	run  func(context.Context, ...string) ([]byte, error)
	addr netip.Addr
	link string
	open bool
}

func newNetworkManager(instance string) *networkManagerDNS {
	d := newLinux(instance)
	return &networkManagerDNS{link: d.name, addr: d.addr, run: func(ctx context.Context, args ...string) ([]byte, error) {
		return command(ctx, nil, "nmcli", args...)
	}}
}

func (d *networkManagerDNS) sweep(ctx context.Context, reap reapFunc) error {
	out, err := d.run(ctx, "-t", "-f", "NAME,TYPE,UUID", "connection", "show")
	if err != nil {
		return err
	}
	var failures []error
	for row := range strings.SplitSeq(string(out), "\n") {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		fields := strings.Split(row, ":")
		if len(fields) != 3 || fields[1] != dummyKind || fields[2] == "" {
			continue
		}
		tag, ok := strings.CutPrefix(fields[0], "dx")
		if !ok {
			continue
		}
		err := reap(tag, func() error {
			return d.remove(ctx, fields[0], "uuid", fields[2])
		})
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (d *networkManagerDNS) Open(ctx context.Context, _ netip.Addr) (netip.Addr, error) {
	_, err := d.run(ctx, "connection", "add", "save", "no", "type", dummyKind, "ifname", d.link, "con-name", d.link,
		"connection.autoconnect", "no", "ipv4.method", "manual", "ipv4.addresses", netip.PrefixFrom(d.addr, ipv4Bits).String(),
		"ipv4.never-default", "yes", "ipv6.method", "disabled")
	if err != nil {
		return netip.Addr{}, err
	}
	d.open = true
	if _, err := d.run(ctx, "connection", "up", "id", d.link); err != nil {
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
	_, err := d.run(ctx, "device", "modify", d.link, "ipv4.dns", dns, "ipv4.dns-search", strings.Join(doms, ","))
	return err
}

func (d *networkManagerDNS) Close(ctx context.Context) error {
	if !d.open {
		return nil
	}
	if err := d.remove(ctx, d.link, "id", d.link); err != nil {
		return err
	}
	d.open = false
	return nil
}

func nmMissing(err error) bool {
	failure, ok := errors.AsType[*exec.ExitError](err)
	return ok && failure.ExitCode() == 10
}

// Connection names are not unique. Recheck the profile under the claim
// and delete the listed UUID so a namesake cannot be removed with it.
func (d *networkManagerDNS) remove(ctx context.Context, link, selector, id string) error {
	fields, err := d.run(ctx, "-g", "connection.id,connection.type,connection.interface-name", "connection", "show", selector, id)
	if nmMissing(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if strings.TrimSuffix(string(fields), "\n") != link+"\ndummy\n"+link {
		if selector == "id" || link == d.link {
			return errConnectionInUse
		}
		return nil
	}
	if _, err = d.run(ctx, "connection", "delete", selector, id); err != nil {
		if nmMissing(err) {
			return nil
		}
		return err
	}
	return d.deleteDevice(ctx, link)
}

func (d *networkManagerDNS) deleteDevice(ctx context.Context, link string) error {
	device, err := d.run(ctx, "-g", "GENERAL.TYPE", "device", "show", link)
	if nmMissing(err) {
		return nil
	}
	if err != nil || strings.TrimSpace(string(device)) != dummyKind {
		return err
	}
	_, err = d.run(ctx, "device", "delete", link)
	if nmMissing(err) {
		return nil
	}
	return err
}
