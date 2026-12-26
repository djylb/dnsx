package dnsx

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

func newSystemDNS(c SystemConfig) (*System, error) {
	tag := instanceTag(c.Instance)
	d := newResolverFiles("/etc/resolver", resolverMarker+tag)
	if _, err := exec.LookPath("scutil"); err == nil {
		d.store = &dynamicStore{
			run: scutil,
			dns: func(ctx context.Context) (string, error) { return scutil(ctx, "") },
		}
	}
	return &System{driver: d}, nil
}

func scutil(ctx context.Context, in string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	var cmd *exec.Cmd
	if in == "" {
		cmd = exec.CommandContext(ctx, "scutil", "--dns")
	} else {
		cmd = exec.CommandContext(ctx, "scutil")
		cmd.Stdin = strings.NewReader(in)
	}
	data, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("scutil: %s: %w", data, err)
	}
	return string(data), nil
}

func bindInterface(d *net.Dialer, link string) {
	d.Control = func(network, _ string, c syscall.RawConn) error {
		iface, err := net.InterfaceByName(link)
		if err != nil {
			return fmt.Errorf("find DNS interface: %w", err)
		}
		level, option := unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF
		if strings.HasSuffix(network, "4") {
			level, option = unix.IPPROTO_IP, unix.IP_BOUND_IF
		}
		var bindErr error
		if err = c.Control(func(fd uintptr) { bindErr = unix.SetsockoptInt(int(fd), level, option, iface.Index) }); err != nil {
			return fmt.Errorf("control DNS socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("bind DNS socket to %s: %w", link, bindErr)
		}
		return nil
	}
}
