//go:build linux

package dnsx

import (
	"context"
	"errors"
	"fmt"

	"net/netip"
	"os"
	"os/exec"
	"strings"

	"github.com/djylb/tunx/routedrv"
)

type linuxDNS struct {
	name   string
	addr   netip.Addr
	remove func() error
}

func newSystemDNS(instance string) (SystemDNS, error) {
	if why := resolvedHere("/proc"); why != "" {
		return nil, fmt.Errorf("%w: %s", ErrUnavailable, why)
	}
	if !routedrv.CanManageLinks() {
		return nil, fmt.Errorf("%w: no CAP_NET_ADMIN", ErrUnavailable)
	}
	if _, err := exec.LookPath("resolvectl"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return newLinux(instance), nil
}

func newLinux(instance string) *linuxDNS {
	tag, h := instanceTag(instance)
	return &linuxDNS{name: "dx" + tag, addr: netip.AddrFrom4([4]byte{169, 254, 53, 1 + h%254})}
}

// resolvedComm is systemd-resolved's process name as /proc/<pid>/comm
// shows it (cut to 15 bytes).
const resolvedComm = "systemd-resolve"

// resolvedHere returns why systemd-resolved cannot take this process's
// links, or "" when it runs in this process's network namespace. resolved
// takes per-link settings by ifindex over the system bus and looks the
// index up in its own namespace: from another namespace (a container or
// netns sharing the host's /run) the settings would land on whatever host
// link has that index. proc is the procfs root.
func resolvedHere(proc string) string {
	self, err := os.Readlink(proc + "/self/ns/net")
	if err != nil {
		return "network namespace unknown: " + err.Error()
	}
	ents, err := os.ReadDir(proc)
	if err != nil {
		return "systemd-resolved not found: " + err.Error()
	}
	found := false
	for _, e := range ents {
		if n := e.Name(); n[0] < '0' || n[0] > '9' {
			continue
		}
		comm, err := os.ReadFile(proc + "/" + e.Name() + "/comm")
		if err != nil || strings.TrimSpace(string(comm)) != resolvedComm {
			continue
		}
		found = true
		ns, err := os.Readlink(proc + "/" + e.Name() + "/ns/net")
		if err != nil {
			return "network namespace of systemd-resolved unknown: " + err.Error()
		}
		if ns == self {
			return ""
		}
	}
	if found {
		return "systemd-resolved runs in another network namespace"
	}
	return "systemd-resolved is not running here"
}

// Sweep deletes the link a previous run of this instance left.
func (l *linuxDNS) Sweep(context.Context) error {
	return routedrv.RemoveDummy(l.name)
}

// Open creates the link with the resolver address.
func (l *linuxDNS) Open(context.Context, netip.Addr) (netip.Addr, error) {
	remove, err := routedrv.OpenDummy(l.name, netip.PrefixFrom(l.addr, 32))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("dummy link %s: %w", l.name, err)
	}
	l.remove = remove
	return l.addr, nil
}

// Install sets the link's DNS server and routing domains to suffixes
// (none: reverts the link's settings).
func (l *linuxDNS) Install(ctx context.Context, suffixes []string) error {
	if len(suffixes) == 0 {
		return resolvectl(ctx, "revert", l.name)
	}
	if err := resolvectl(ctx, "default-route", l.name, "false"); err != nil {
		return err
	}
	if err := resolvectl(ctx, "dns", l.name, l.addr.String()); err != nil {
		return err
	}
	doms := make([]string, 0, len(suffixes))
	for _, s := range suffixes {
		doms = append(doms, "~"+s)
	}
	return resolvectl(ctx, append([]string{"domain", l.name}, doms...)...)
}

// Close deletes the link (resolved drops its settings with it).
func (l *linuxDNS) Close(context.Context) error {
	if l.remove == nil {
		return nil
	}
	err := l.remove()
	if err == nil {
		l.remove = nil
	}
	return err
}

func resolvectl(ctx context.Context, args ...string) error {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "resolvectl", args...).CombinedOutput()
	if err != nil {
		return errors.New("resolvectl " + strings.Join(args, " ") + ": " + strings.TrimSpace(string(out)) + ": " + err.Error())
	}
	return nil
}
