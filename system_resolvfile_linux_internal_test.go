//go:build linux

package dnsx

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
	"golang.org/x/sys/unix"
)

type fileFixture struct {
	proc   fs.FS
	clock  *timeshim.Fake
	claims fakeClaims
	path   string
}

func newFileFixture(t *testing.T, original string) fileFixture {
	t.Helper()
	f := fileFixture{clock: new(timeshim.Fake), claims: fakeClaims{}, path: filepath.Join(t.TempDir(), "resolv.conf")}
	f.write(t, original)
	return f
}

func (f fileFixture) write(t *testing.T, text string) {
	t.Helper()
	if err := os.WriteFile(f.path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (f fileFixture) read(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(f.path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (f fileFixture) system(tag string) *System {
	d := &resolvFile{path: f.path, proc: f.proc, ns: "local", tag: tag, clock: f.clock}
	s := &System{driver: d, tag: tag, clock: f.clock, claim: f.claims.claim}
	d.reap = s.reap
	return s
}

func (f fileFixture) start(t *testing.T, tag string, addr netip.Addr) *System {
	t.Helper()
	s := f.system(tag)
	ctx := t.Context()
	if _, err := s.Open(ctx, addr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(context.WithoutCancel(ctx)); err != nil {
			t.Error(err)
		}
	})
	if _, err := s.Install(ctx, InstallOptions{Suffixes: []string{otherZone}}); err != nil {
		t.Fatal(err)
	}
	return s
}

func (f fileFixture) tick() {
	f.clock.Advance(routeLifetime)
	synctest.Wait()
}

func TestResolverFileLink(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		const opts = "search example\noptions\tndots:2  rotate timeout:1 # rotate"
		var original strings.Builder
		servers := make([]netip.Addr, 0, 4)
		for i := range 4 {
			ip := netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(i + 1)})
			servers = append(servers, ip)
			original.WriteString(serverLine(ip))
		}
		original.WriteString(opts)
		f := newFileFixture(t, original.String())
		target := f.path
		f.path = target + ".link"
		if err := os.Symlink(filepath.Base(target), f.path); err != nil {
			t.Fatal(err)
		}
		before, err := os.Stat(target)
		if err != nil {
			t.Fatal(err)
		}
		lo := resolverLoopback()
		s := f.start(t, ownTag, lo)
		got := f.read(t)
		if !slices.Equal(nameservers(got), append([]netip.Addr{lo}, servers...)) || !strings.Contains(got, "search example\noptions\tndots:2") || strings.Contains(got, "  rotate timeout") {
			t.Fatal(got)
		}
		q, _ := forwardMessages(t)
		checkDials(t, s, q, serverRoute(servers, "").servers...)
		if _, err = s.Install(t.Context(), InstallOptions{}); err != nil || f.read(t) != original.String() {
			t.Fatal(err, f.read(t))
		}
		checkFileLink(t, f.path, target, before)
	})
}

func checkFileLink(t *testing.T, path, target string, before fs.FileInfo) {
	t.Helper()
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("file replaced", err)
	}
	if link, linkErr := os.Readlink(path); linkErr != nil || link != filepath.Base(target) {
		t.Fatal("link replaced", linkErr)
	}
}

func TestResolverFileRewrite(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFileFixture(t, serverLine(dnsLinkAddress(1)))
		s := f.start(t, ownTag, resolverLoopback())
		newServer := dnsLinkAddress(2)
		next := serverLine(newServer) + "options rotate\n"
		f.write(t, next)
		f.tick()
		if !strings.HasPrefix(f.read(t), serverLine(resolverLoopback())) {
			t.Fatal(f.read(t))
		}
		q, _ := forwardMessages(t)
		checkDials(t, s, q, serverRoute([]netip.Addr{newServer}, "").servers...)
		f.write(t, next)
		f.tick()
		select {
		case <-s.ResolvConf():
		default:
			t.Fatal("no notification")
		}
		_, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{otherZone}})
		if !errors.Is(err, ErrResolvConfConflict) || !errors.Is(err, fs.ErrExist) {
			t.Fatal(err)
		}
		if err = s.Close(t.Context()); err != nil || f.read(t) != next {
			t.Fatal(err, f.read(t))
		}
	})
}

// fileConflict plays another writer of the resolver file.
type fileConflict struct {
	file         fileFixture
	system       *System
	foreign, own string
}

func (c *fileConflict) held(t *testing.T) bool {
	t.Helper()
	return strings.HasPrefix(c.file.read(t), c.own)
}

func (c *fileConflict) signaled() bool {
	select {
	case <-c.system.ResolvConf():
		return true
	default:
		return false
	}
}

// lose takes the file, or the repair after a pause, away.
func (c *fileConflict) lose(t *testing.T) {
	t.Helper()
	c.file.write(t, c.foreign)
	c.file.tick()
	if c.held(t) || !c.signaled() {
		t.Fatal("conflict not reported", c.file.read(t))
	}
}

// pause checks that the file stays alone for all of d, whoever asks.
func (c *fileConflict) pause(t *testing.T, d time.Duration) {
	t.Helper()
	for range d/routeLifetime - 1 {
		c.file.tick()
		if c.held(t) || c.signaled() {
			t.Fatal("repaired or reported during the pause")
		}
	}
	if err := c.install(t); !errors.Is(err, ErrResolvConfConflict) {
		t.Fatal(err)
	}
	c.file.tick()
	if !c.held(t) || !c.signaled() {
		t.Fatal("not repaired after the pause", c.file.read(t))
	}
}

func (c *fileConflict) install(t *testing.T) error {
	t.Helper()
	_, err := c.system.Install(t.Context(), InstallOptions{Suffixes: []string{otherZone}})
	return err
}

func TestResolverFileConflictExpires(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFileFixture(t, serverLine(dnsLinkAddress(1)))
		c := fileConflict{f, f.start(t, ownTag, resolverLoopback()), serverLine(dnsLinkAddress(2)), serverLine(resolverLoopback())}
		f.write(t, c.foreign)
		f.tick()
		for d := conflictPause; d < 2*conflictPauseMax; d *= 2 {
			c.lose(t)
			c.pause(t, min(d, conflictPauseMax))
		}
		c.lose(t)
		c.pause(t, conflictPauseMax)
		// The caller sees the repair, and the file is still watched.
		if err := c.install(t); err != nil {
			t.Fatal(err)
		}
		// Peace for as long as the last pause starts over.
		f.clock.Advance(conflictPauseMax)
		synctest.Wait()
		f.write(t, c.foreign)
		f.tick()
		if !c.held(t) {
			t.Fatal("no longer watched")
		}
		c.lose(t)
		c.pause(t, conflictPause)
	})
}

func TestResolverFileRestore(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		f := newFileFixture(t, serverLine(dnsLinkAddress(1)))
		s := f.start(t, ownTag, resolverLoopback())
		next := serverLine(dnsLinkAddress(3)) + "options rotate"
		f.write(t, next)
		f.tick()
		if err := s.Close(t.Context()); err != nil || f.read(t) != next {
			t.Fatal(err, f.read(t))
		}
		s = f.start(t, ownTag, resolverLoopback())
		foreign := serverLine(dnsLinkAddress(4))
		f.write(t, foreign)
		if err := s.Close(t.Context()); err != nil || f.read(t) != foreign {
			t.Fatal(err, f.read(t))
		}
	})
}

func TestResolverFileClaims(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		ctx := t.Context()
		original := serverLine(dnsLinkAddress(1)) + "options rotate\n"
		f := newFileFixture(t, original)
		second := f.start(t, liveTag, netip.IPv6Loopback())
		first := f.start(t, ownTag, resolverLoopback())
		q, _ := forwardMessages(t)
		checkDials(t, first, q, serverRoute([]netip.Addr{netip.IPv6Loopback()}, "").servers...)
		checkDials(t, second, q, serverRoute([]netip.Addr{dnsLinkAddress(1)}, "").servers...)
		before := f.read(t)
		if !strings.HasPrefix(before, serverLine(resolverLoopback())) || len(nameservers(before)) != 2 {
			t.Fatal(before)
		}
		if err := f.system(deadTag).Sweep(ctx); err != nil || f.read(t) != before {
			t.Fatal(err)
		}
		if err := first.Close(ctx); err != nil || !strings.HasPrefix(f.read(t), serverLine(netip.IPv6Loopback())) {
			t.Fatal(err, f.read(t))
		}
		abandonFile(t, second)
		if err := f.system(deadTag).Sweep(ctx); err != nil || f.read(t) != original {
			t.Fatal(err, f.read(t))
		}
	})
}

func TestResolverFileStaleNamespace(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		original := serverLine(dnsLinkAddress(1)) + "options  rotate"
		old := resolverText{original: original, listeners: []fileListener{{netip.IPv6Loopback(), ownTag}}}
		stale := old.render("net:[1]")
		f := newFileFixture(t, stale)
		f.proc = fstest.MapFS{
			"1/ns/net": {Mode: fs.ModeSymlink, Data: []byte("local")},
			"2":        {Mode: fs.ModeDir}, // Exited during the scan.
		}
		f.claims[ownTag] = true
		if err := f.system(deadTag).Sweep(t.Context()); err != nil || f.read(t) != original {
			t.Fatal(err, f.read(t))
		}
		delete(f.claims, ownTag)
		f.write(t, stale)
		s := f.start(t, ownTag, resolverLoopback())
		if got := splitResolver(f.read(t)); got.ns != "local" || !slices.Equal(got.listeners, []fileListener{{resolverLoopback(), ownTag}}) {
			t.Fatal(f.read(t))
		}
		if err := s.Close(t.Context()); err != nil || f.read(t) != original {
			t.Fatal(err, f.read(t))
		}
	})
}

type inaccessibleProc struct{ fstest.MapFS }

func (inaccessibleProc) ReadLink(string) (string, error) { return "", fs.ErrPermission }

func TestResolverFileBusyNamespace(t *testing.T) {
	t.Parallel()
	old := resolverText{original: serverLine(dnsLinkAddress(1)), listeners: []fileListener{{netip.IPv6Loopback(), ownTag}}}
	before := old.render("net:[1]")
	visible := fstest.MapFS{"1/ns/net": {Mode: fs.ModeSymlink, Data: []byte("net:[1]")}}
	for _, proc := range []fs.FS{visible, inaccessibleProc{visible}} {
		f := newFileFixture(t, before)
		f.proc = proc
		s := f.system(ownTag)
		ctx := t.Context()
		if err := s.Sweep(ctx); !errors.Is(err, ErrResolvConfConflict) || f.read(t) != before {
			t.Fatal(err, f.read(t))
		}
		if _, err := s.Open(ctx, resolverLoopback()); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Install(ctx, InstallOptions{Suffixes: []string{otherZone}}); !errors.Is(err, ErrResolvConfConflict) {
			t.Fatal(err)
		}
		if err := s.Close(ctx); err != nil || f.read(t) != before {
			t.Fatal(err, f.read(t))
		}
	}
}

func abandonFile(t *testing.T, s *System) {
	t.Helper()
	d, ok := s.driver.(*resolvFile)
	if !ok {
		t.Fatal("unexpected backend")
	}
	close(d.stop)
	<-d.done
	AbandonSystem(s)
}

func TestResolverFileSelection(t *testing.T) {
	t.Parallel()
	stub := netip.AddrFrom4([4]byte{127, 0, 0, 53})
	for _, tc := range []struct {
		primary netip.Addr
		mode    string
		scoped  bool
	}{
		{stub, `s "systemd-resolved"`, true},
		{dnsLinkAddress(1), `s "systemd-resolved"`, false},
		{resolverLoopback(), `s "dnsmasq"`, true},
		{dnsLinkAddress(1), `s "default"`, false},
		{dnsLinkAddress(1), `s "dnsmasq"`, false},
	} {
		d := managedResolver(t.Name(), tc.mode, false, tc.primary)
		if (d != nil) != tc.scoped {
			t.Fatal(tc.mode, tc.scoped)
		}
	}
}

// A sealed file denies writes even to a privileged test process.
func TestResolverFileImmutable(t *testing.T) {
	t.Parallel()
	fd, err := unix.MemfdCreate("resolv.conf", unix.MFD_ALLOW_SEALING|unix.MFD_CLOEXEC)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = unix.Close(fd) }()
	f := fileFixture{path: "/proc/self/fd/" + strconv.Itoa(fd), clock: new(timeshim.Fake), claims: fakeClaims{}}
	original := serverLine(dnsLinkAddress(1))
	f.write(t, original)
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, unix.F_SEAL_WRITE); err != nil {
		t.Fatal(err)
	}
	s := f.system(ownTag)
	ctx := t.Context()
	if _, err = s.Open(ctx, resolverLoopback()); err != nil {
		t.Fatal(err)
	}
	if _, err = s.Install(ctx, InstallOptions{Suffixes: []string{otherZone}}); !errors.Is(err, fs.ErrPermission) {
		t.Fatal(err)
	}
	if err = s.Close(ctx); err != nil || f.read(t) != original {
		t.Fatal(err)
	}
}
