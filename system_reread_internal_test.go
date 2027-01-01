package dnsx

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// lazySystem reads the resolver files only when it is told to, and after a
// while.
type lazySystem struct {
	due   time.Time
	dir   string
	view  string
	deaf  bool
	told  int
	delay time.Duration
}

func (l *lazySystem) run(_ context.Context, in string) (string, error) {
	if strings.HasPrefix(in, "notify ") {
		l.told++
		if !l.deaf {
			l.due = time.Now().Add(l.delay)
		}
	}
	return "", nil
}

func (l *lazySystem) dns(context.Context) (string, error) {
	if l.due.IsZero() || time.Now().Before(l.due) {
		return l.view, nil
	}
	l.due, l.view = time.Time{}, l.read()
	return l.view, nil
}

func (l *lazySystem) read() string {
	files, _ := os.ReadDir(l.dir)
	var b strings.Builder
	for i, f := range files {
		entry, _ := os.ReadFile(filepath.Join(l.dir, f.Name()))
		at := namedListener(string(entry))
		_, _ = fmt.Fprintf(&b, "resolver #%d\n  domain   : %s\n  nameserver[0] : %s\n  port     : %d\n", i+1, f.Name(), at.Addr(), at.Port())
	}
	return b.String()
}

func (l *lazySystem) driver() *resolverFiles {
	d := newResolverFiles(l.dir, resolverMarker+ownTag)
	d.store = &dynamicStore{run: l.run, dns: l.dns}
	return d
}

func lazyFiles(t *testing.T) *lazySystem {
	t.Helper()
	return &lazySystem{dir: t.TempDir(), delay: 400 * time.Millisecond}
}

func installLazy(t *testing.T, l *lazySystem) *System {
	t.Helper()
	s := testSystem(l.driver())
	if _, err := s.Open(t.Context(), resolverLoopback()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"one.test", "two.test"}, Port: 5300}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(l.delay)
	if view, _ := l.dns(t.Context()); !strings.Contains(view, "one.test") || l.told != 1 {
		t.Fatalf("not told of the files, %d: %s", l.told, view)
	}
	return s
}

// Close returns only when the system has forgotten the suffixes.
func TestCloseConfirmsRemoval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := lazyFiles(t)
		s := installLazy(t, l)
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
		if l.view != "" {
			t.Fatalf("still in use: %s", l.view)
		}
	})
}

// A system that does not read the files again leaves the listener in charge.
func TestCloseReportsStaleSystem(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := lazyFiles(t)
		s := installLazy(t, l)
		l.deaf = true
		if err := s.Close(t.Context()); !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "one.test, two.test") {
			t.Fatal(err)
		}
		l.view = ""
		if err := s.Close(t.Context()); err != nil {
			t.Fatal(err)
		}
	})
}

// What a killed instance left is gone from the system after Sweep as well,
// whatever its port was.
func TestSweepConfirmsRemoval(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		l := lazyFiles(t)
		left := resolverMarker + deadTag + "\nnameserver 127.0.0.1\nport 5399\n"
		if err := os.WriteFile(filepath.Join(l.dir, "left.test"), []byte(left), 0o600); err != nil {
			t.Fatal(err)
		}
		l.view = l.read()
		s := &System{tag: ownTag, driver: l.driver(), claim: func(string) (func(), error) { return func() {}, nil }}
		if err := s.Sweep(t.Context()); err != nil {
			t.Fatal(err)
		}
		if l.view != "" {
			t.Fatalf("still in use: %s", l.view)
		}
	})
}
