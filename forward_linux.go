package dnsx

import (
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func bindInterface(d *net.Dialer, link string) {
	d.Control = func(_, _ string, c syscall.RawConn) error {
		var bindErr error
		err := c.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), link) })
		if err != nil {
			return fmt.Errorf("control DNS socket: %w", err)
		}
		if bindErr != nil {
			return fmt.Errorf("bind DNS socket to %s: %w", link, bindErr)
		}
		return nil
	}
}
