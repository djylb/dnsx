package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// resolverFiles implements platforms that read per-suffix resolver files.
type resolverFiles struct {
	dir  string
	mark string
	addr netip.Addr
}

func (d *resolverFiles) Open(_ context.Context, _ netip.Addr) (netip.Addr, error) {
	if err := os.MkdirAll(d.dir, 0o755); err != nil {
		return netip.Addr{}, err
	}
	// This address is configured by the OS without adding interface aliases.
	d.addr = netip.AddrFrom4([4]byte{127, 0, 0, 1})
	return d.addr, nil
}

func (d *resolverFiles) Install(ctx context.Context, suffixes []string) error {
	for _, suffix := range suffixes {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !validName(suffix) {
			return &FieldError{Field: "suffixes", Err: errors.New("invalid DNS suffix")}
		}
		if err := d.ensure(suffix); err != nil {
			return err
		}
	}
	return d.removeExcept(ctx, suffixes)
}

func (d *resolverFiles) ensure(suffix string) error {
	path := filepath.Join(d.dir, suffix)
	owned, err := d.owned(path)
	if err == nil {
		if owned {
			return nil
		}
		return fmt.Errorf("resolver file for %s is owned by another process", suffix)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(d.dir, ".dnsx-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = tmp.Chmod(0o644)
	if err != nil {
		return errors.Join(err, tmp.Close())
	}
	_, err = fmt.Fprintf(tmp, "%snameserver %s\n", d.mark, d.addr)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	// Linking the completed file publishes atomically without overwriting.
	return os.Link(tmp.Name(), path)
}

func (d *resolverFiles) owned(path string) (bool, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return false, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4096 {
		return false, nil
	}
	b, err := os.ReadFile(path)
	return strings.HasPrefix(string(b), d.mark), err
}

func (d *resolverFiles) Sweep(ctx context.Context) error { return d.removeExcept(ctx, nil) }
func (d *resolverFiles) Close(ctx context.Context) error { return d.Sweep(ctx) }

func (d *resolverFiles) removeExcept(ctx context.Context, suffixes []string) error {
	files, err := os.ReadDir(d.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var failures []error
	for _, file := range files {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		name := file.Name()
		if slices.Contains(suffixes, name) {
			continue
		}
		path := filepath.Join(d.dir, name)
		owned, err := d.owned(path)
		if err == nil && owned {
			err = os.Remove(path)
		}
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}
