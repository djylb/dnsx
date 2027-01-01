package dnsx

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
)

// Other programs also forward the names they do not know. Where one asks the
// system, its query comes back here and nobody answers. A question that comes
// back looks like a second program asking the same, so it only raises the
// suspicion. Random names settle it: nobody but the server repeats them.

// ErrForwardLoop reports that the upstreams for a name only ask back.
var ErrForwardLoop = errors.New("dnsx: the upstream resolvers forward to this one")

const (
	// loopSuspicion is how many open copies of a question to one server start
	// a probe at once. With fewer it starts when the answer takes loopPatience,
	// or when the server fails.
	loopSuspicion = 4
	loopPatience  = upstreamTimeout / 8
	// maxCopies bounds them. Further ones wait for their turn.
	maxCopies = 32
	// A server found in a loop is left out this long, then twice as long if it
	// still is. A change of the servers or their domains ends that.
	loopPause    = 30 * time.Second
	maxLoopPause = 10 * time.Minute
	// probeDepth is how many of the last labels of a name get a probe of their
	// own, to find out how much a server sends back.
	probeDepth = 4
)

// ForwardLoop is an upstream that [System.Forward] leaves out because it
// sends the names under Suffix back. Suffix "." stands for all names.
type ForwardLoop struct {
	Server netip.AddrPort // Port zero is the default port.
	Link   string
	Suffix string
}

// Loops returns the upstreams left out now.
func (s *System) Loops() []ForwardLoop {
	f := s.active.Load()
	if !f.live() {
		return nil
	}
	f.mu.Lock()
	snap := f.latest
	f.mu.Unlock()
	if snap == nil {
		return nil
	}
	return snap.order.loops.report()
}

type loopKey struct {
	suffix string
	server upstream
}

type loopBlock struct {
	until time.Time
	pause time.Duration
}

type openKey struct {
	name   string
	server upstream
	qtype  Type
}

// openQuestion counts the copies of one question that a server has now.
type openQuestion struct {
	turns    chan struct{}
	cancels  map[*context.CancelCauseFunc]struct{}
	patience timeshim.Timer // from the second copy on
}

// loopGuard is the memory about one set of servers.
type loopGuard struct {
	clock   timeshim.Clock
	blocks  map[loopKey]loopBlock
	open    map[openKey]*openQuestion
	probes  map[string]func()      // by name: the probe came back
	settled map[upstream]time.Time // no probe before; zero while one runs
	mu      sync.Mutex
}

func newLoopGuard(clock timeshim.Clock) *loopGuard {
	return &loopGuard{
		clock: clock, blocks: make(map[loopKey]loopBlock), open: make(map[openKey]*openQuestion),
		probes: make(map[string]func()), settled: make(map[upstream]time.Time),
	}
}

func under(name, suffix string) bool {
	return suffix == "." || name == suffix || strings.HasSuffix(name, "."+suffix)
}

func (g *loopGuard) report() []ForwardLoop {
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []ForwardLoop
	for k, b := range g.blocks {
		if g.clock.Now().Before(b.until) {
			out = append(out, ForwardLoop{Server: k.server.addr, Link: k.server.link, Suffix: k.suffix})
		}
	}
	slices.SortFunc(out, func(a, b ForwardLoop) int {
		return strings.Compare(a.Suffix+" "+a.Server.String()+a.Link, b.Suffix+" "+b.Server.String()+b.Link)
	})
	return out
}

func (g *loopGuard) blocked(server upstream, name string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k, b := range g.blocks {
		if k.server == server && under(name, k.suffix) && g.clock.Now().Before(b.until) {
			return true
		}
	}
	return false
}

// returned takes a probe that came back.
func (g *loopGuard) returned(name string) bool {
	seen := g.forget(name)
	if seen == nil {
		return false
	}
	seen()
	return true
}

// enter registers a question before it goes to the server, which may take
// until copies before it are done. The context ends early when the server
// turns out to ask back. The function returned ends the question and reports
// whether copies of it came meanwhile.
func (g *loopGuard) enter(ctx context.Context, k openKey, suspect func()) (context.Context, func() bool) {
	ctx, cancel := context.WithCancelCause(ctx)
	q, users := g.join(k, &cancel, suspect)
	if users == loopSuspicion {
		suspect()
	}
	turn := false
	select {
	case q.turns <- struct{}{}:
		turn = true
	case <-ctx.Done():
	}
	return ctx, func() bool {
		if turn {
			<-q.turns
		}
		cancel(nil)
		return g.leave(k, q, &cancel)
	}
}

func (g *loopGuard) join(k openKey, cancel *context.CancelCauseFunc, suspect func()) (*openQuestion, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	q := g.open[k]
	if q == nil {
		q = &openQuestion{turns: make(chan struct{}, maxCopies), cancels: make(map[*context.CancelCauseFunc]struct{})}
		g.open[k] = q
	}
	q.cancels[cancel] = struct{}{}
	if len(q.cancels) > 1 && q.patience == nil {
		q.patience = g.clock.AfterFunc(loopPatience, suspect)
	}
	return q, len(q.cancels)
}

func (g *loopGuard) leave(k openKey, q *openQuestion, cancel *context.CancelCauseFunc) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(q.cancels, cancel)
	if len(q.cancels) == 0 {
		delete(g.open, k)
		if q.patience != nil {
			q.patience.Stop()
		}
	}
	return q.patience != nil
}

// answered forgets a pause that ended, once the server does answer.
func (g *loopGuard) answered(server upstream, name string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for k := range g.blocks {
		if k.server == server && under(name, k.suffix) {
			delete(g.blocks, k)
		}
	}
}

func (g *loopGuard) block(server upstream, suffix string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := loopKey{suffix, server}
	last := g.blocks[k].pause
	pause := min(max(loopPause, last+last), maxLoopPause)
	g.blocks[k] = loopBlock{g.clock.Now().Add(pause), pause}
	for o, q := range g.open {
		if o.server == server && under(o.name, suffix) {
			for cancel := range q.cancels {
				(*cancel)(ErrForwardLoop)
			}
		}
	}
}

// claim allows one probe of a server at a time, and after a clean one none
// for a while: a server that is only slow or gone needs no more.
func (g *loopGuard) claim(server upstream) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	until, known := g.settled[server]
	if known && (until.IsZero() || g.clock.Now().Before(until)) {
		return false
	}
	g.settled[server] = time.Time{}
	return true
}

func (g *loopGuard) settle(server upstream, looped bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if looped {
		delete(g.settled, server)
		return
	}
	g.settled[server] = g.clock.Now().Add(loopPause)
}

// probeSuffixes lists the name and its parents up to the root.
func probeSuffixes(name string) []string {
	labels := strings.Split(name, ".")
	suffixes := []string{name}
	for i := max(1, len(labels)-probeDepth); i < len(labels); i++ {
		suffixes = append(suffixes, strings.Join(labels[i:], "."))
	}
	return append(suffixes, ".")
}

// probeName makes a name that nobody asked before. It is an ordinary one:
// resolvers answer the reserved names themselves.
func probeName(suffix string) string {
	if suffix == "." {
		suffix = strings.ToLower(rand.Text())
	}
	return strings.ToLower(rand.Text()) + "." + suffix
}

// probe asks the server for random names and blocks it for the widest suffix
// from which all of them came back.
func (g *loopGuard) probe(ctx context.Context, server upstream, name string, dial upstreamDial) {
	ctx, cancel := timeshim.WithTimeout(ctx, g.clock, upstreamTimeout)
	defer cancel()
	suffixes := probeSuffixes(name)
	var missing sync.WaitGroup
	back := make([]atomic.Bool, len(suffixes))
	var asked []string
	var answers sync.WaitGroup
	for i, suffix := range suffixes {
		target := probeName(suffix)
		q, err := NewQuery(Question{Name: target, Type: TypeA})
		if err != nil {
			continue // too long a name
		}
		missing.Add(1)
		asked = append(asked, target)
		g.expect(target, func() {
			back[i].Store(true)
			missing.Done()
		})
		answers.Go(func() { _, _ = server.exchange(ctx, g.clock, dial, q) })
	}
	// When all came back there is nothing to wait for.
	go func() {
		missing.Wait()
		cancel()
	}()
	answers.Wait()
	for _, target := range asked {
		if g.forget(target) != nil {
			missing.Done()
		}
	}
	widest := ""
	for i, suffix := range suffixes {
		if !back[i].Load() {
			break
		}
		widest = suffix
	}
	if widest != "" {
		g.block(server, widest)
	}
	g.settle(server, widest != "")
}

func (g *loopGuard) expect(name string, seen func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.probes[name] = seen
}

func (g *loopGuard) forget(name string) func() {
	g.mu.Lock()
	defer g.mu.Unlock()
	seen := g.probes[name]
	delete(g.probes, name)
	return seen
}

func loopError(name string) error { return fmt.Errorf("forward %s: %w", name, ErrForwardLoop) }
