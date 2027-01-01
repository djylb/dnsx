package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

// A suffix that another program has does not hold back the others, and is
// reported however that program registered it.
func TestStoreConflicts(t *testing.T) {
	t.Parallel()
	const held, shared, free = "held.test", "shared.test", "free.test"
	dir := t.TempDir()
	foreign := []byte("nameserver 192.0.2.1\n")
	if err := os.WriteFile(filepath.Join(dir, held), foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	d := newResolverFiles(dir, resolverMarker+ownTag)
	services := fmt.Sprintf(`DNS configuration

resolver #1
  nameserver[0] : 192.0.2.2
  if_index : 9 (vpn9)
  flags    : Supplemental, Request A records

resolver #2
  nameserver[0] : 192.0.2.3
  flags    : Request A records

resolver #3
  domain   : %s.
  nameserver[0] : 192.0.2.2
  if_index : 9 (vpn9)

resolver #4
  domain   : %s
  nameserver[0] : 127.0.0.1
  port     : 5300

resolver #5
  domain   : %s
  options  : mdns

%s

resolver #1
  domain   : %s
  nameserver[0] : 192.0.2.4
`, shared, free, free, scopedServices, free)
	d.store = &dynamicStore{run: func(context.Context, string) (string, error) { return "", nil }, dns: func(context.Context) (string, error) { return services, nil }}
	s := testSystem(d)
	if _, err := s.Open(t.Context(), resolverLoopback()); err != nil {
		t.Fatal(err)
	}
	got, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{held, shared, free, "."}, Port: 5300})
	want := []Overlap{
		{Suffix: ".", Other: "vpn9", Domain: "."},
		{Suffix: held, Other: filepath.Join(dir, held), Domain: held, Held: true},
		{Suffix: shared, Other: "vpn9", Domain: shared},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("%+v, %v", got, err)
	}
	expectFiles(t, dir, map[string]string{held: string(foreign), shared: d.content(), free: d.content()})
	services = ""
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	expectFiles(t, dir, map[string]string{held: string(foreign)})
}

func expectFiles(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	got := make(map[string]string)
	files, err := os.ReadDir(dir)
	for _, f := range files {
		b, readErr := fs.ReadFile(os.DirFS(dir), f.Name())
		got[f.Name()], err = string(b), errors.Join(err, readErr)
	}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("%q, %v", got, err)
	}
}

type notifyDriver struct {
	routeDriver
	notify func(context.Context, func()) error
}

func (d notifyDriver) forwarding() forwarding {
	return forwarding{root: true, lookup: d.lookup, notify: d.notify}
}

// notified is a system that reports its changes.
type notified struct {
	*System
	report chan struct{}
	broken chan struct{}
	server atomic.Pointer[upstream]
	looks  atomic.Int32
}

func (n *notified) routes(context.Context) ([]dnsRoute, error) {
	n.looks.Add(1)
	return defaultRoutes(*n.server.Load()), nil
}

func (n *notified) notify(ctx context.Context, changed func()) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-n.broken:
			return io.ErrUnexpectedEOF
		case <-n.report:
			changed()
		}
	}
}

// use is the server from now on.
func (n *notified) use(server upstream) { n.server.Store(&server) }

func (n *notified) expect(t *testing.T, server upstream, looks int32) {
	t.Helper()
	before := n.looks.Load() // the call may start another
	snap, err := n.active.Load().snapshot(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := snap.routes[0].servers[0]; got != server || before != looks {
		t.Fatalf("%v after %d looks", got, before)
	}
	synctest.Wait()
}

// A change of the system counts at once, without a query before. When the
// reports end, the age of the routes does again.
func TestForwardFollowsChanges(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		first, second, third := forwardServer(2), forwardServer(3), forwardServer(4)
		n := &notified{report: make(chan struct{}), broken: make(chan struct{})}
		n.use(first)
		n.System = testSystem(notifyDriver{routeDriver{new(fakeResolved).driver(t), n.routes}, n.notify})
		n.clock = timeshim.Real
		registerRoot(t, n.System)
		defer func() {
			if err := n.Close(context.WithoutCancel(t.Context())); err != nil {
				t.Error(err)
			}
		}()
		time.Sleep(time.Second)
		n.expect(t, first, 2) // at Install, and for what changed before the reports
		n.use(second)
		for range 5 {
			n.report <- struct{}{}
		}
		time.Sleep(time.Second)
		n.expect(t, second, 3)
		time.Sleep(followedLifetime / 2)
		n.expect(t, second, 3)
		close(n.broken)
		n.use(third)
		time.Sleep(failureMemory + time.Second)
		n.looks.Store(0)
		n.expect(t, third, 0) // each new attempt to follow looks
		time.Sleep(routeLifetime)
		n.use(first)
		n.expect(t, third, 0) // old, but it starts a look
		n.expect(t, first, 1)
	})
}
