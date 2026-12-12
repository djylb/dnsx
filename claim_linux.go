package dnsx

import (
	"errors"
	"fmt"
	"io/fs"

	"golang.org/x/sys/unix"
)

func claimTag(tag string) (func(), error) {
	fd, err := unix.Socket(unix.AF_UNIX, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open claim socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrUnix{Name: "@dnsx/" + tag}); err != nil {
		_ = unix.Close(fd)
		if errors.Is(err, unix.EADDRINUSE) {
			return nil, fs.ErrExist
		}
		return nil, fmt.Errorf("bind claim socket: %w", err)
	}
	return func() { _ = unix.Close(fd) }, nil
}
