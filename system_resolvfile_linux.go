package dnsx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/djylb/timeshim"
	"golang.org/x/sys/unix"
)

// After losing a repair at once, leave the file to the other writer for a
// while: a burst of changes when the network switches ends by itself. Each
// further loss doubles the pause.
const (
	conflictPause    = 30 * time.Second
	conflictPauseMax = 10 * time.Minute
)

// The ownership record travels with the file. The original is the remaining
// text, including comments, whitespace and any edits made while we were up.
// A new file from a network manager therefore never inherits an old backup.
type resolvFile struct {
	clock                timeshim.Clock
	proc                 fs.FS
	reap                 reapFunc
	cache                *routeCache
	changes              chan struct{}
	stop, done           chan struct{}
	addr                 netip.Addr
	lastRepair           time.Time
	resume               time.Time // end of the latest pause
	path, ns, tag        string
	pause                time.Duration
	mu                   sync.Mutex
	conflict, registered bool
}

func newResolvFile(c SystemConfig, reap reapFunc) (*resolvFile, error) {
	ns, err := os.Readlink("/proc/self/ns/net")
	if err != nil {
		return nil, fmt.Errorf("identify resolver namespace: %w", err)
	}
	if _, err = os.Stat(resolvConfPath); err != nil {
		return nil, fmt.Errorf("locate resolv.conf: %w", err)
	}
	return &resolvFile{path: resolvConfPath, proc: os.DirFS("/proc"), ns: ns, tag: instanceTag(c.Instance), clock: timeshim.Or(c.Clock), reap: reap}, nil
}

func (d *resolvFile) Open(_ context.Context, addr netip.Addr) (netip.Addr, error) {
	d.addr = addr.Unmap().WithZone("")
	d.changes = make(chan struct{}, 1)
	return d.addr, nil
}

func (d *resolvFile) forwarding() forwarding {
	return forwarding{global: true, root: true, changes: d.changes, watch: func(c *routeCache) { d.cache = c }}
}

func (d *resolvFile) sweep(_ context.Context, reap reapFunc) error {
	return d.update(false, reap)
}

func (d *resolvFile) Install(ctx context.Context, suffixes []string) ([]Overlap, error) {
	if len(suffixes) == 0 {
		return nil, d.Close(ctx)
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if err := d.update(true, d.keepOwn); err != nil {
		return nil, &systemInstallUnchangedError{err}
	}
	d.registered = true
	if d.stop == nil {
		d.stop, d.done = make(chan struct{}), make(chan struct{})
		go d.monitor(timeshim.NewTicker(d.clock, routeLifetime))
	}
	return nil, nil
}

// Checking the path also catches a replaced link target and a rewritten
// bind mount. Report a conflict once, and its end.
func (d *resolvFile) monitor(t *timeshim.Ticker) {
	defer close(d.done)
	defer t.Stop()
	for {
		select {
		case <-d.stop:
			return
		case <-t.C:
			d.mu.Lock()
			before := d.conflict
			err := d.update(true, d.keepOwn)
			waiting := before && d.conflict
			d.mu.Unlock()
			if !waiting && (before || err != nil) {
				select {
				case d.changes <- struct{}{}:
				default:
				}
			}
		}
	}
}

func (d *resolvFile) Close(context.Context) error {
	if !d.registered {
		return nil
	}
	if d.stop != nil {
		close(d.stop)
		<-d.done
		d.stop = nil
	}
	d.conflict, d.pause = false, 0
	d.lastRepair = time.Time{}
	err := d.update(false, func(tag string, remove func() error) error {
		if tag == d.tag {
			return remove()
		}
		return nil
	})
	d.registered = err != nil
	return err
}

type fileListener struct {
	addr netip.Addr
	tag  string
}

type resolverText struct {
	original, ns string
	listeners    []fileListener
}

func serverLine(addr netip.Addr) string { return "nameserver " + addr.String() + "\n" }

func splitResolver(text string) resolverText {
	raw := resolverText{original: text}
	line, rest, _ := strings.Cut(text, "\n")
	header, body, found := strings.Cut(rest, "\n")
	owners, marked := strings.CutPrefix(header, resolverMarker)
	if !found || !marked {
		return raw
	}
	namespace, entries, _ := strings.Cut(owners, " ")
	var listeners []fileListener
	for entry := range strings.FieldsSeq(entries) {
		tag, value, _ := strings.Cut(entry, "=")
		addr, err := netip.ParseAddr(value)
		if !validTag(tag) || err != nil || !addr.IsLoopback() {
			return raw
		}
		listeners = append(listeners, fileListener{addr, tag})
	}
	if len(listeners) == 0 || serverLine(listeners[0].addr) != line+"\n" {
		return raw
	}
	return resolverText{original: rotation(body, true), ns: namespace, listeners: listeners}
}

func (r *resolverText) render(ns string) string {
	if len(r.listeners) == 0 {
		return r.original
	}
	var b strings.Builder
	b.WriteString(serverLine(r.listeners[0].addr))
	b.WriteString(resolverMarker + ns)
	for _, l := range r.listeners {
		b.WriteString(" " + l.tag + "=" + l.addr.String())
	}
	b.WriteByte('\n')
	b.WriteString(rotation(r.original, false))
	return b.String()
}

// Escape only option tokens. Unknown options are ignored, so the position
// of rotate and all spacing survive a crash without a separate state file.
func rotation(text string, restore bool) string {
	const escape = "dnsx-"
	var b strings.Builder
	for line := range strings.SplitAfterSeq(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) > 1 && fields[0] == "options" {
			for _, word := range fields {
				if strings.HasPrefix(word, "#") || strings.HasPrefix(word, ";") {
					break
				}
				i := strings.Index(line, word)
				b.WriteString(line[:i])
				line = line[i+len(word):]
				if restore {
					word = strings.TrimPrefix(word, escape)
				} else if word == "rotate" || strings.HasPrefix(word, escape) {
					word = escape + word
				}
				b.WriteString(word)
			}
		}
		b.WriteString(line)
	}
	return b.String()
}

// Listeners decline down a fixed order. Only the last goes to the original
// servers. The order prevents cycles even across concurrent membership changes.
// Only one slot in the system server list is used regardless of instance count.
func (r *resolverText) routes(tag string) []dnsRoute {
	for _, l := range r.listeners {
		if l.tag > tag {
			return []dnsRoute{serverRoute([]netip.Addr{l.addr}, "")}
		}
	}
	return []dnsRoute{serverRoute(nameservers(r.original), "")}
}

// A resolver file can outlive its network namespace. A process that exited
// during the scan is gone, but a permission error can hide a live owner.
func namespaceInUse(proc fs.FS, ns string) bool {
	entries, err := fs.ReadDir(proc, ".")
	if err != nil {
		return true
	}
	for _, e := range entries {
		pid := e.Name()
		if pid[0] < '0' || pid[0] > '9' {
			continue
		}
		current, err := fs.ReadLink(proc, pid+"/ns/net")
		if current == ns || errors.Is(err, fs.ErrPermission) {
			return true
		}
	}
	return false
}

func (d *resolvFile) prune(r *resolverText, reap reapFunc) error {
	if len(r.listeners) != 0 && r.ns != d.ns {
		if namespaceInUse(d.proc, r.ns) {
			return ErrResolvConfConflict
		}
		// Claims in this namespace cannot keep old listeners alive.
		r.listeners = nil
		return nil
	}
	keep := r.listeners[:0]
	for _, l := range r.listeners {
		live := true
		if err := reap(l.tag, func() error { live = false; return nil }); err != nil {
			return err
		}
		if live {
			keep = append(keep, l)
		}
	}
	r.listeners = keep
	return nil
}

func (d *resolvFile) reconcile(r *resolverText) error {
	ours := fileListener{d.addr, d.tag}
	if slices.Contains(r.listeners, ours) {
		return nil
	}
	if d.registered {
		now := d.clock.Now()
		if !d.lastRepair.IsZero() && now.Sub(d.lastRepair) <= 2*routeLifetime {
			d.giveWay(now)
			return ErrResolvConfConflict
		}
	}
	r.listeners = append(r.listeners, ours)
	slices.SortFunc(r.listeners, func(a, b fileListener) int { return strings.Compare(a.tag, b.tag) })
	return nil
}

// giveWay starts a pause. Keeping the file for as long as the last pause
// starts over with a short one.
func (d *resolvFile) giveWay(now time.Time) {
	if d.pause == 0 || now.Sub(d.resume) > d.pause {
		d.pause = conflictPause
	} else {
		d.pause = min(d.pause+d.pause, conflictPauseMax)
	}
	d.conflict, d.resume = true, now.Add(d.pause)
}

func (d *resolvFile) keepOwn(tag string, remove func() error) error {
	if tag == d.tag {
		return nil
	}
	return d.reap(tag, remove)
}

func (d *resolvFile) update(install bool, reap reapFunc) error {
	if d.conflict {
		if d.clock.Now().Before(d.resume) {
			return ErrResolvConfConflict
		}
		d.conflict = false
	}
	f, err := os.Open(d.path)
	if err != nil {
		if !install && errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read resolv.conf: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err = unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil {
		return fmt.Errorf("lock resolv.conf: %w", err)
	}
	b, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("read resolv.conf: %w", err)
	}
	return d.edit(f, b, install, reap)
}

func (d *resolvFile) edit(f *os.File, b []byte, install bool, reap reapFunc) error {
	r := splitResolver(string(b))
	// Closing only withdraws our own registration.
	if !install && d.registered && r.ns != d.ns {
		return nil
	}
	if err := d.prune(&r, reap); err != nil {
		return err
	}
	previous := len(r.listeners)
	if install {
		if err := d.reconcile(&r); err != nil {
			return err
		}
		d.cache.mu.Lock()
		d.cache.publish(r.routes(d.tag))
		d.cache.mu.Unlock()
	}
	return d.publish(f, b, &r, previous)
}

func (d *resolvFile) publish(f *os.File, b []byte, r *resolverText, previous int) error {
	next := r.render(d.ns)
	if string(b) == next {
		return nil
	}
	err := writeResolver(f, b, next)
	if err == nil && d.registered && previous < len(r.listeners) {
		d.lastRepair = d.clock.Now()
	}
	return err
}

// Keep the inode, mode, owner and symlink intact. A bind mount cannot be
// renamed over. Never truncate before the replacement has been written.
func writeResolver(read *os.File, before []byte, next string) error {
	f, err := os.OpenFile(read.Name(), os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("write resolv.conf: %w", err)
	}
	defer func() { _ = f.Close() }()
	a, err := read.Stat()
	if err != nil {
		return fmt.Errorf("inspect resolv.conf: %w", err)
	}
	b, err := f.Stat()
	if err != nil {
		return fmt.Errorf("inspect current resolv.conf: %w", err)
	}
	current, err := io.ReadAll(f)
	if err != nil {
		return fmt.Errorf("read current resolv.conf: %w", err)
	}
	if !os.SameFile(a, b) || !bytes.Equal(current, before) {
		return ErrResolvConfConflict
	}
	if _, err = f.WriteAt([]byte(next), 0); err != nil {
		return fmt.Errorf("write resolv.conf: %w", err)
	}
	if len(next) < len(before) {
		if err = f.Truncate(int64(len(next))); err != nil {
			return fmt.Errorf("shorten resolv.conf: %w", err)
		}
	}
	return nil
}
