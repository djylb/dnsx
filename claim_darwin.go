package dnsx

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"golang.org/x/sys/unix"
)

func claimTag(tag string) (func(), error) {
	const dir = "/var/run/dnsx"
	const lockMode = 0o600
	if err := makeSystemDir(dir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("open claim directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	f, err := root.OpenFile(tag+".lock", os.O_CREATE|os.O_RDWR|unix.O_NOFOLLOW, lockMode)
	if err != nil {
		return nil, fmt.Errorf("open claim file: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, fs.ErrExist
		}
		return nil, fmt.Errorf("lock claim file: %w", err)
	}
	// Keep the inode in place so concurrent claimants lock the same file.
	return func() { _ = f.Close() }, nil
}
