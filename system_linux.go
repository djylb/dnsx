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
	"sync"

	"github.com/djylb/tunx/routedrv"
)

type linuxDNS struct {
	listLinks  func() ([]dnsLink, error)
	deleteLink func(int32) error
	remove     func() error
	addr       netip.Addr
	name       string
}

func newSystemDNS(c SystemConfig) (*System, error) {
	var available []systemDriver
	why := resolvedHere("/proc")
	if resolvedAvailable(why) {
		available = append(available, newLinux(c.Instance))
	}
	if networkManagerAvailable(context.Background()) {
		available = append(available, newNetworkManager(c.Instance))
	}
	if c.AllowResolvconf {
		if path := resolvconfBackend(); path != "" {
			available = append(available, newResolvconf(c, path))
		}
	}
	switch len(available) {
	case 0:
		if why != "" {
			return nil, fmt.Errorf("%w: %s", ErrUnavailable, why)
		}
		return nil, fmt.Errorf("%w: no active supported Linux resolver backend", ErrUnavailable)
	case 1:
		return &System{driver: available[0]}, nil
	default:
		return &System{driver: &linuxFallback{available: available}}, nil
	}
}

func resolvedAvailable(why string) bool {
	if why != "" || !routedrv.CanManageLinks() || !usesResolved() {
		return false
	}
	_, err := exec.LookPath("resolvectl")
	return err == nil
}

func networkManagerAvailable(ctx context.Context) bool {
	if inNamespace("/proc", "NetworkManager") != "" {
		return false
	}
	mode, err := command(ctx, nil, "busctl", "get-property", "org.freedesktop.NetworkManager",
		"/org/freedesktop/NetworkManager/DnsManager", "org.freedesktop.NetworkManager.DnsManager", "Mode")
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(mode)) {
	case `s "dnsmasq"`, `s "systemd-resolved"`:
		_, err = exec.LookPath("nmcli")
		return err == nil
	default:
		return false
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
	mu        sync.RWMutex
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
			f.mu.Lock()
			f.active = d
			f.mu.Unlock()
			return a, nil
		}
		errs = append(errs, err)
		if err := closeSystem(ctx, d); err != nil {
			// Keep the driver reachable so Close can retry a partial Open.
			f.mu.Lock()
			f.active = d
			f.mu.Unlock()
			return netip.Addr{}, errors.Join(append(errs, err)...)
		}
	}
	return netip.Addr{}, errors.Join(errs...)
}

func (f *linuxFallback) Install(ctx context.Context, suffixes []string) error {
	f.mu.RLock()
	active := f.active
	f.mu.RUnlock()
	if active == nil {
		return ErrClosed
	}
	if err := active.Install(ctx, suffixes); err != nil {
		return fmt.Errorf("install Linux resolver rules: %w", err)
	}
	return nil
}

func (f *linuxFallback) Close(ctx context.Context) error {
	f.mu.RLock()
	active := f.active
	f.mu.RUnlock()
	if active == nil {
		return nil
	}
	if err := active.Close(ctx); err != nil {
		return fmt.Errorf("close Linux resolver backend: %w", err)
	}
	f.mu.Lock()
	f.active = nil
	f.mu.Unlock()
	return nil
}

func (f *linuxFallback) Forward(ctx context.Context, q []byte) ([]byte, bool) {
	f.mu.RLock()
	owner, ok := f.active.(SystemForwarder)
	f.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return owner.Forward(ctx, q)
}

func newLinux(instance string) *linuxDNS {
	digest := sha256.Sum256([]byte(instance))
	tag, h := tagFromDigest(digest), digest[5]
	return &linuxDNS{
		listLinks:  listDNSLinks,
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

func (l *linuxDNS) sweep(ctx context.Context, reap reapFunc) error {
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

// Open creates the link with the resolver address.
func (l *linuxDNS) Open(context.Context, netip.Addr) (netip.Addr, error) {
	remove, err := routedrv.OpenDummy(l.name, netip.PrefixFrom(l.addr, ipv4Bits))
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
	_, err := command(ctx, nil, "resolvectl", args...)
	return err
}

func command(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = stdin
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("%s %s: %s: %w", name, strings.Join(args, " "), strings.TrimSpace(string(out)), err)
	}
	return out, nil
}
