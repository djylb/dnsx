package dnsx

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"
)

var errConnectionInUse = errors.New("connection name is already in use")

func newNetworkManager(instance string) *networkManagerDNS {
	d := newLinux(instance)
	return &networkManagerDNS{listLinks: listDNSLinks, link: d.name, addr: d.addr, run: func(ctx context.Context, args ...string) ([]byte, error) {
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
			return d.remove(ctx, fields[0], fields[2], true)
		})
		if err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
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
	_, err = d.run(ctx, "connection", "add", "save", "no", "type", dummyKind, "ifname", d.link, "con-name", d.link,
		"connection.uuid", uuid, "connection.autoconnect", "no", "ipv4.method", "manual", "ipv4.addresses", netip.PrefixFrom(d.addr, ipv4Bits).String(),
		"ipv4.never-default", "yes", "ipv6.method", "disabled")
	if err != nil {
		return netip.Addr{}, err
	}
	d.uuid = uuid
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
	link, err := d.inspect(ctx)
	if err != nil && !errors.Is(err, errForeignLink) {
		return err
	}
	if err := d.remove(ctx, d.link, d.uuid, link.index != 0); err != nil {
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
func (d *networkManagerDNS) remove(ctx context.Context, link, id string, removeDevice bool) error {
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
	if _, err = d.run(ctx, "connection", "delete", "uuid", id); err != nil {
		if nmMissing(err) {
			return nil
		}
		return err
	}
	if !removeDevice {
		return nil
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

// Use a fresh UUID to distinguish our profile from namesakes.
func connectionUUID() string {
	var id [16]byte
	rand.Read(id[:])
	const versionMask, variantMask = 0xf0, 0xc0
	const version4, variantRFC = 0x40, 0x80
	id[6] = id[6]&^versionMask | version4
	id[8] = id[8]&^variantMask | variantRFC
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}
