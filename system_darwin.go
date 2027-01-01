package dnsx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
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

			changed: watchStore,
		}
	}
	return &System{driver: d}, nil
}

// watchStore follows the store through a child that ends with its input, so
// also with this process.
func watchStore(ctx context.Context, changed func()) error {
	cmd := exec.CommandContext(ctx, "scutil")
	in, err := cmd.StdinPipe()
	if err != nil {
		return fmt.Errorf("watch DNS settings: %w", err)
	}
	defer func() { _ = in.Close() }()
	out, err := cmd.StdoutPipe()
	if err != nil {
		return fmt.Errorf("watch DNS settings: %w", err)
	}
	if err = cmd.Start(); err != nil {
		return fmt.Errorf("watch DNS settings: %w", err)
	}
	_, err = io.WriteString(in, "n.add State:/Network/Global/DNS\nn.add State:/Network/Service/[^/]+/DNS pattern\nn.add Setup:/Network/Service/[^/]+/DNS pattern\nn.watch\n")
	rows := bufio.NewScanner(out)
	for err == nil && rows.Scan() {
		changed()
	}
	if err = errors.Join(err, rows.Err(), cmd.Wait()); err != nil {
		return fmt.Errorf("watch DNS settings: %w", err)
	}
	return io.ErrUnexpectedEOF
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
