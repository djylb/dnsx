//go:build linux

package dnsx

import (
	"context"
	"fmt"
	"net/netip"
)

const ResolvedComm = resolvedComm

func ResolvedHere(proc string) string { return resolvedHere(proc) }

func ReadNameservers() ([]netip.Addr, error) { return readNameservers() }

type LinuxTestDriver struct{ *linuxDNS }

func NewLinuxTestDriver(instance string) LinuxTestDriver {
	d := newLinux(instance)
	// The native link test runs without a resolver.
	d.run = func(context.Context, ...string) ([]byte, error) { return nil, nil }
	return LinuxTestDriver{d}
}

func (l LinuxTestDriver) Sweep(ctx context.Context) error {
	s := System{driver: l.linuxDNS, tag: l.name[2:], claim: claimTag}
	return s.Sweep(ctx)
}

func (l LinuxTestDriver) Name() string { return l.name }

func LinuxLinkInfo(instance string) (string, netip.Addr, bool) {
	l := newLinux(instance)
	return l.name, l.addr, l.remove != nil
}

func LinuxBackendName(system *System) string {
	switch system.driver.(type) {
	case *linuxDNS:
		return "resolved"
	case *networkManagerDNS:
		return "nm"
	case *resolvFile:
		return "file"
	case *resolvconfDNS:
		return "resolvconf"
	default:
		return fmt.Sprintf("%T", system.driver)
	}
}

// AbandonSystem drops the process claim without running driver cleanup.
func AbandonSystem(s *System) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.release()
	s.release = nil
	s.addr = netip.Addr{}
}
