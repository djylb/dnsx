package dnsx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

const resolverFileMode = 0o644
const resolverMarker = "# dnsx:"

// resolverFiles implements platforms that read per-suffix resolver files.
type resolverFiles struct {
	store  *dynamicStore
	list   func(string) ([]os.DirEntry, error)
	remove func(string) error
	addr   netip.Addr
	dir    string
	mark   string
}

func newResolverFiles(dir, mark string) *resolverFiles {
	return &resolverFiles{dir: dir, mark: mark, list: os.ReadDir, remove: os.Remove}
}

// resolverDirMode matches the system resolver directory: readable by all.
const resolverDirMode = 0o755

func makeSystemDir(dir string) error {
	if err := os.MkdirAll(dir, resolverDirMode); err != nil {
		return fmt.Errorf("create %s: %w", dir, err)
	}
	return nil
}

func resolverLoopback() netip.Addr { return netip.AddrFrom4([4]byte{127, 0, 0, 1}) }

func (d *resolverFiles) Open(_ context.Context, _ netip.Addr) (netip.Addr, error) {
	if err := makeSystemDir(d.dir); err != nil {
		return netip.Addr{}, fmt.Errorf("create resolver directory: %w", err)
	}
	// This address is configured by the OS without adding interface aliases.
	d.addr = resolverLoopback()
	return d.addr, nil
}

func (d *resolverFiles) Install(ctx context.Context, suffixes []string) ([]Overlap, error) {
	var root netip.Addr
	for _, suffix := range suffixes {
		if suffix == "." && d.store != nil {
			root = d.addr
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("install resolver files: %w", err)
		}
		if !validName(suffix) {
			return nil, &FieldError{Field: "Suffixes", Err: errDNSSuffix}
		}
		if err := d.ensure(suffix); err != nil {
			return nil, err
		}
	}
	if d.store != nil {
		if err := d.store.update(ctx, strings.TrimPrefix(d.mark, resolverMarker), root); err != nil {
			return nil, err
		}
	}
	return nil, d.removeExcept(ctx, suffixes, nil)
}

func (d *resolverFiles) ensure(suffix string) error {
	path := filepath.Join(d.dir, suffix)
	mark, err := d.marker(suffix)
	if err == nil {
		if mark == d.mark {
			return nil
		}
		return fmt.Errorf("resolver file for %s %w", suffix, errResolverFileOwned)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(d.dir, ".dnsx-")
	if err != nil {
		return fmt.Errorf("create resolver file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = tmp.Chmod(resolverFileMode)
	if err != nil {
		return errors.Join(err, tmp.Close())
	}
	_, err = fmt.Fprintf(tmp, "%s\nnameserver %s\n", d.mark, d.addr)
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	// Linking the completed file publishes atomically without overwriting.
	if err := os.Link(tmp.Name(), path); err != nil {
		return fmt.Errorf("publish resolver file: %w", err)
	}
	return nil
}

func (d *resolverFiles) marker(name string) (string, error) {
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return "", fmt.Errorf("open resolver directory: %w", err)
	}
	defer func() { _ = root.Close() }()
	info, err := root.Lstat(name)
	if err != nil {
		return "", fmt.Errorf("inspect resolver file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return "", nil
	}
	f, err := root.Open(name)
	if err != nil {
		return "", fmt.Errorf("open resolver file: %w", err)
	}
	defer func() { _ = f.Close() }()
	line, err := bufio.NewReader(f).ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		return "", nil
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read resolver marker: %w", err)
	}
	return strings.TrimSuffix(string(line), "\n"), nil
}

func (d *resolverFiles) sweep(ctx context.Context, reap reapFunc) error {
	var err error
	if d.store != nil {
		err = d.store.sweep(ctx, reap)
	}
	return errors.Join(err, d.removeExcept(ctx, nil, reap))
}

func (d *resolverFiles) Close(ctx context.Context) error {
	_, err := d.Install(ctx, nil)
	return err
}

func (d *resolverFiles) removeExcept(ctx context.Context, suffixes []string, reap reapFunc) error {
	files, err := d.list(d.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("list resolver files: %w", err)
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
		err := d.removeFile(name, reap)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func (d *resolverFiles) removeFile(name string, reap reapFunc) error {
	mark, err := d.marker(name)
	if err != nil {
		return err
	}
	path := filepath.Join(d.dir, name)
	if mark == d.mark {
		return d.remove(path)
	}
	tag, ok := strings.CutPrefix(mark, resolverMarker)
	if !ok || reap == nil {
		return nil
	}
	return reap(tag, func() error {
		// A different instance may have republished the suffix while
		// we acquired the claim.
		current, readErr := d.marker(name)
		if readErr != nil || current != mark {
			return readErr
		}
		return d.remove(path)
	})
}
