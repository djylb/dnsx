//go:build linux

package dnsx

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/djylb/tunx/routedrv"
)

func newSystemDNS(c SystemConfig) (*System, error) {
	available, probeErr := scopedBackends(c.Instance, canUseResolved(), canUseNM())
	if c.AllowResolvconf {
		if path := resolvconfBackend(); path != "" {
			available = append(available, newResolvconf(c, path))
		}
	}
	switch len(available) {
	case 0:
		return nil, probeErr
	case 1:
		return &System{driver: available[0]}, nil
	default:
		return &System{driver: &linuxFallback{available: available}}, nil
	}
}

func scopedBackends(instance string, resolvedInstalled, nmInstalled bool) ([]systemDriver, error) {
	var available []systemDriver

	if !resolvedInstalled && !nmInstalled {
		return nil, fmt.Errorf("%w: no usable Linux resolver tools", ErrUnavailable)
	}
	why := resolvedHere("/proc")
	if resolvedInstalled && why == "" && usesResolved() {
		available = append(available, newLinux(instance))
	}
	if nmInstalled {
		if d := probeNetworkManager(instance, why == ""); d != nil {
			available = append(available, d)
		}
	}
	if len(available) > 0 {
		return available, nil
	}
	if why == "" {
		why = "no active supported Linux resolver backend"
	}
	return nil, fmt.Errorf("%w: %s", ErrNotReady, why)
}

func canUseResolved() bool { return hasCommand("resolvectl") && routedrv.CanManageLinks() }
func canUseNM() bool       { return hasCommand("nmcli") && hasCommand("busctl") }

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func probeNetworkManager(instance string, localResolved bool) *networkManagerDNS {
	if inNamespace("/proc", "NetworkManager") != "" {
		return nil
	}
	mode, err := command(context.Background(), nil, "busctl", "get-property", "org.freedesktop.NetworkManager",
		"/org/freedesktop/NetworkManager/DnsManager", "org.freedesktop.NetworkManager.DnsManager", "Mode")
	if err != nil {
		return nil
	}
	d := newNetworkManager(instance)
	switch strings.TrimSpace(string(mode)) {
	case `s "dnsmasq"`:
		return d
	case `s "systemd-resolved"`:
		d.useResolved = true
		if localResolved && hasCommand("resolvectl") {
			d.resolved = newLinux(instance)
		}
		return d
	default:
		return nil
	}
}

func resolvconfBackend() string {
	path, err := exec.LookPath("resolvconf")
	if err != nil {
		return ""
	}
	implementation, err := filepath.EvalSymlinks(path)
	if err != nil || filepath.Base(implementation) == "resolvectl" || !ownsResolvConf() {
		return ""
	}
	return path
}

func usesResolved() bool {
	servers, err := readNameservers()
	if err != nil {
		return false
	}
	return slices.Contains(servers, netip.AddrFrom4([4]byte{127, 0, 0, 53})) ||
		slices.Contains(servers, netip.AddrFrom4([4]byte{127, 0, 0, 54}))
}

type linuxFallback struct {
	active    systemDriver
	available []systemDriver
}

func (f *linuxFallback) sweep(ctx context.Context, reap reapFunc) error {
	errs := make([]error, 0, len(f.available))
	for _, d := range f.available {
		errs = append(errs, d.sweep(ctx, reap))
	}
	return errors.Join(errs...)
}

func (f *linuxFallback) Open(ctx context.Context, loopback netip.Addr) (netip.Addr, error) {
	var errs []error
	for _, d := range f.available {
		a, err := d.Open(ctx, loopback)
		if err == nil {
			f.active = d
			return a, nil
		}
		errs = append(errs, err)
		if err := closeSystem(ctx, d); err != nil {
			// Keep the driver reachable so Close can retry a partial Open.
			f.active = d
			return netip.Addr{}, errors.Join(append(errs, err)...)
		}
	}
	return netip.Addr{}, errors.Join(errs...)
}

func (f *linuxFallback) Install(ctx context.Context, suffixes []string) ([]Overlap, error) {
	active := f.active
	if active == nil {
		return nil, ErrClosed
	}
	report, err := active.Install(ctx, suffixes)
	if err != nil {
		return nil, fmt.Errorf("install Linux resolver rules: %w", err)
	}
	return report, nil
}

func (f *linuxFallback) Close(ctx context.Context) error {
	active := f.active
	if active == nil {
		return nil
	}
	if err := active.Close(ctx); err != nil {
		return fmt.Errorf("close Linux resolver backend: %w", err)
	}
	f.active = nil
	return nil
}

func (f *linuxFallback) forwarding() forwarding {
	return f.active.forwarding()
}

func linuxIntents(kind string) intents {
	ns, _ := os.Readlink("/proc/self/ns/net")
	return intents(filepath.Join("/run/dnsx", ns, kind))
}

func newLinux(instance string) *linuxDNS {
	digest := sha256.Sum256([]byte(instance))
	tag, h := tagFromDigest(digest), digest[5]
	return &linuxDNS{
		listLinks:  listDNSLinks,
		pending:    linuxIntents("links"),
		addAddress: addDNSAddress,
		create:     routedrv.OpenDummy,
		run:        resolvectl,
		deleteLink: deleteDNSLink,
		name:       "dx" + tag,
		addr:       dnsLinkAddress(1 + h%254),
	}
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
func resolvedHere(proc string) string { return inNamespace(proc, resolvedComm) }

func inNamespace(proc, process string) string {
	name := process
	if process == resolvedComm {
		name = "systemd-resolved"
	}
	self, err := os.Readlink(filepath.Join(proc, "self/ns/net"))
	if err != nil {
		return "network namespace unknown: " + err.Error()
	}
	root, err := os.OpenRoot(proc)
	if err != nil {
		return name + " not found: " + err.Error()
	}
	defer func() { _ = root.Close() }()
	return processNamespace(root, proc, process, name, self)
}

func processNamespace(root *os.Root, proc, process, name, self string) string {
	ents, err := os.ReadDir(proc)
	if err != nil {
		return name + " not found: " + err.Error()
	}
	found := false
	for _, e := range ents {
		if n := e.Name(); n[0] < '0' || n[0] > '9' {
			continue
		}
		comm, err := root.ReadFile(filepath.Join(e.Name(), "comm"))
		if err != nil || strings.TrimSpace(string(comm)) != process {
			continue
		}
		found = true
		ns, err := os.Readlink(proc + "/" + e.Name() + "/ns/net")
		if err != nil {
			return "network namespace of " + name + " unknown: " + err.Error()
		}
		if ns == self {
			return ""
		}
	}
	if found {
		return name + " runs in another network namespace"
	}
	return name + " is not running here"
}

func resolvectl(ctx context.Context, args ...string) ([]byte, error) {
	return command(ctx, nil, "resolvectl", args...)
}

func command(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	if name == "resolvectl" || name == "nmcli" {
		cmd.Env = append(cmd.Environ(), "LC_ALL=C", "SYSTEMD_COLORS=0")
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %s: %w", name, strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return out, nil
}
