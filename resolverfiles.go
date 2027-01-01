package dnsx

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

const resolverFileMode = 0o644
const resolverMarker = "# dnsx:"

// serverField names a server in resolver files and in the lists of the system.
const serverField = "nameserver"

// resolverFiles implements platforms that read per-suffix resolver files.
type resolverFiles struct {
	store  *dynamicStore
	gone   map[string]netip.AddrPort // removed, not yet confirmed by the system
	list   func(string) ([]os.DirEntry, error)
	remove func(string) error
	addr   netip.Addr
	dir    string
	mark   string
	port   uint16
	stale  bool // the system has not been told of the last change
}

func newResolverFiles(dir, mark string) *resolverFiles {
	return &resolverFiles{dir: dir, mark: mark, port: dnsPort, list: os.ReadDir, remove: os.Remove}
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
	report, err := d.installFiles(ctx, suffixes)
	if err != nil {
		return nil, err
	}
	if d.store != nil {
		own, root := netip.AddrPortFrom(d.addr, d.port), netip.AddrPort{}
		if slices.Contains(suffixes, ".") {
			root = own
		}
		if err = d.store.update(ctx, strings.TrimPrefix(d.mark, resolverMarker), root); err != nil {
			return nil, err
		}
		var services []Overlap
		if services, err = d.store.overlaps(ctx, suffixes, own); err != nil {
			return nil, err
		}
		report = append(report, services...)
	}
	err = d.removeExcept(ctx, suffixes, nil)
	// The system follows the directory too, but with a delay.
	_ = d.reread(ctx)
	return report, err
}

func (d *resolverFiles) installFiles(ctx context.Context, suffixes []string) ([]Overlap, error) {
	var report []Overlap
	for _, suffix := range suffixes {
		if suffix == "." && d.store != nil {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("install resolver files: %w", err)
		}
		if !validName(suffix) {
			return nil, &FieldError{Field: "Suffixes", Err: errDNSSuffix}
		}
		free, err := d.ensure(suffix)
		if err != nil {
			return nil, err
		}
		if !free {
			// The others work without it.
			report = append(report, Overlap{Suffix: suffix, Other: filepath.Join(d.dir, suffix), Domain: suffix, Held: true})
		}
	}
	return report, nil
}

func (d *resolverFiles) content() string {
	s := fmt.Sprintf("%s\nnameserver %s\n", d.mark, d.addr)
	if d.port != dnsPort {
		s += fmt.Sprintf("port %d\n", d.port)
	}
	return s
}

// ensure reports false for a suffix with a file of another program.
func (d *resolverFiles) ensure(suffix string) (bool, error) {
	mark, err := d.marker(suffix)
	if errors.Is(err, fs.ErrNotExist) {
		// Linking the completed file publishes atomically without overwriting.
		err = d.publish(suffix, os.Link)
		return !errors.Is(err, fs.ErrExist), ignoreExist(err)
	}
	if err != nil || mark != d.mark {
		return false, err
	}
	b, err := fs.ReadFile(os.DirFS(d.dir), suffix)
	if err != nil {
		return false, fmt.Errorf("read resolver file: %w", err)
	}
	if string(b) == d.content() {
		return true, nil
	}
	// The instance's own file names another listener.
	return true, d.publish(suffix, os.Rename)
}

// ignoreExist passes over a file that another program made just before.
func ignoreExist(err error) error {
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	return err
}

func (d *resolverFiles) publish(suffix string, move func(from, to string) error) error {
	tmp, err := os.CreateTemp(d.dir, ".dnsx-")
	if err != nil {
		return fmt.Errorf("create resolver file: %w", err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	err = tmp.Chmod(resolverFileMode)
	if err != nil {
		return errors.Join(err, tmp.Close())
	}
	_, err = tmp.WriteString(d.content())
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := move(tmp.Name(), filepath.Join(d.dir, suffix)); err != nil {
		return fmt.Errorf("publish resolver file: %w", err)
	}
	d.stale = true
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
	return errors.Join(err, d.removeExcept(ctx, nil, reap), d.confirmRemoval(ctx))
}

func (d *resolverFiles) Close(ctx context.Context) error {
	_, err := d.Install(ctx, nil)
	return errors.Join(err, d.confirmRemoval(ctx))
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
	if mark == d.mark {
		return d.drop(name)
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
		return d.drop(name)
	})
}

func (d *resolverFiles) drop(name string) error {
	entry, err := fs.ReadFile(os.DirFS(d.dir), name)
	if err != nil {
		return fmt.Errorf("read resolver file: %w", err)
	}
	if err := d.remove(filepath.Join(d.dir, name)); err != nil {
		return err
	}
	d.stale = true
	if at := namedListener(string(entry)); at.IsValid() {
		if d.gone == nil {
			d.gone = make(map[string]netip.AddrPort)
		}
		d.gone[name] = at
	}
	return nil
}

// namedListener returns the address that a resolver file names.
func namedListener(entry string) netip.AddrPort {
	var addr netip.Addr
	port := uint16(dnsPort)
	for line := range strings.Lines(entry) {
		field, value, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch field {
		case serverField:
			addr, _ = netip.ParseAddr(value)
		case "port":
			if n, err := strconv.ParseUint(value, 10, 16); err == nil {
				port = uint16(n)
			}
		}
	}
	return netip.AddrPortFrom(addr, port)
}

// reread has the system read the directory now.
func (d *resolverFiles) reread(ctx context.Context) error {
	if d.store == nil || !d.stale {
		return nil
	}
	err := d.store.reread(ctx)
	d.stale = err != nil
	return err
}

const (
	removalWait = 3 * time.Second
	removalStep = 50 * time.Millisecond
)

// confirmRemoval returns once the system does not ask the listeners of
// removed files anymore. A file of the same name that appeared since then
// has its own owner.
func (d *resolverFiles) confirmRemoval(ctx context.Context) error {
	if d.store == nil || len(d.gone) == 0 {
		return nil
	}
	told := d.reread(ctx)
	ctx, cancel := context.WithTimeout(ctx, removalWait)
	defer cancel()
	for {
		listed, err := d.store.listed(ctx, d.gone)
		if err != nil {
			return errors.Join(told, err)
		}
		maps.DeleteFunc(d.gone, func(name string, _ netip.AddrPort) bool {
			_, statErr := os.Lstat(filepath.Join(d.dir, name))
			return statErr == nil || !listed[name]
		})
		if len(d.gone) == 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			names := slices.Sorted(maps.Keys(d.gone))
			return errors.Join(told, fmt.Errorf("%w: the system still uses removed resolver files: %s", ErrUnavailable, strings.Join(names, ", ")))
		case <-time.After(removalStep):
		}
	}
}
