package dnsx

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/djylb/timeshim"
)

const (
	commandTimeout = 10 * time.Second
	dnsPort        = 53
)

// ErrUnavailable reports a missing platform DNS facility.
var ErrUnavailable = errors.New("dnsx: system DNS unavailable")

// ErrUnsupportedOS reports a platform or release without DNS support.
var ErrUnsupportedOS = fmt.Errorf("%w: unsupported OS release", ErrUnavailable)

// ErrNotReady reports a backend that may become available later, such as a
// Linux resolver service that has not started. Try again after a while.
var ErrNotReady = fmt.Errorf("%w: backend not ready", ErrUnavailable)

// ErrRootUnsupported indicates that the open backend cannot register ".".
var ErrRootUnsupported = errors.New("dnsx: root registration unsupported")

// ErrNoUpstream indicates that no original resolver serves this question.
var ErrNoUpstream = errors.New("dnsx: no upstream resolver")

// ErrResolvConfConflict means another writer keeps replacing the file or
// the same file is already in use in a different network namespace.
var ErrResolvConfConflict = fmt.Errorf("dnsx: resolv.conf managed by another writer: %w", fs.ErrExist)

// ErrOpen reports an operation that requires a closed system DNS adapter.
var ErrOpen = errors.New("dnsx: system DNS already open")

// SystemDNS installs system resolver rules for one instance. The caller
// serializes lifecycle operations and uses a bounded context for each one.
//
// Call Sweep, Open, start a listener on the address from Open, Install, and at
// the end Close before the listener stops. ListenLocal calls Open and starts
// the listener.
type SystemDNS interface {
	SystemForwarder
	// SupportsRoot reports the capability of the backend selected by Open.
	SupportsRoot() bool
	// SupportsPort reports whether the rules of the backend selected by Open
	// can name a port other than 53.
	SupportsPort() bool
	// Sweep removes stale registrations, including those of other dead
	// instances. Call it before Open.
	Sweep(ctx context.Context) error
	// Open claims the instance until Close and returns the address to bind.
	// The returned address may differ from the supplied loopback. The port is
	// 53, or any other where SupportsPort then says yes.
	Open(ctx context.Context, addr netip.Addr) (netip.Addr, error)
	// Install replaces the entire suffix list after the listener is serving.
	// An empty list withdraws the registration. On failure an adapter should
	// restore the previous registration and report any restoration error.
	Install(ctx context.Context, opts InstallOptions) ([]Overlap, error)
	// Close withdraws registrations and releases adapter resources. It is
	// idempotent and may be retried after an error, including after failed Open.
	Close(ctx context.Context) error
}

// Overlap reports a competing registration for a requested suffix: another link
// with the domain on Linux, on Windows an NRPT rule for the same or a more
// specific name, and on macOS a service with the domain or the resolver file of
// another program. The rules are installed all the same, except when Held.
type Overlap struct {
	Suffix string // Normalized requested suffix.
	Other  string // Link name, server, NRPT rule name or path of the file.
	Domain string // Competing suffix.
	// Held: the suffix stays with the other program and is not installed.
	Held bool
}

// InstallOptions describes the listener and suffixes to register.
type InstallOptions struct {
	// Suffixes may include "." for names without a more specific system rule.
	// Declined queries then go through SystemForwarder. Whether names of a
	// single label arrive depends on the system: systemd-resolved keeps them
	// by default, and Windows and macOS usually try their search domains
	// first.
	//
	// With systemd-resolved, other links that serve "." may receive queries
	// too. On Windows, more specific rules win and group policy can disable
	// local rules. resolvconf supports "." only with exclusive interfaces.
	Suffixes []string
	// Port is the bound DNS port. Zero means 53. Another one requires
	// SupportsPort.
	Port uint16
	// Forward keeps SystemForwarder available without "." as well, for queries
	// that reach the program another way. It has no effect where the system
	// does not support ".".
	Forward bool
}

// SystemForwarder handles declined queries during global registration, or as
// InstallOptions.Forward asks.
// Forward may run concurrently. It returns nil, nil when inactive, which
// starts shortly after a registration ends, and ErrNoUpstream when the
// original resolver set is empty. ListenLocal translates forwarding errors
// into SERVFAIL.
//
// System reads the original resolvers when Install begins and again when the
// system reports a change, or else in the background once the list is two
// seconds old and a query comes. It asks one server at a time and prefers those
// that answered. If all fail, it reads the list again and repeats the query
// once if the servers changed.
//
// A server that forwards to this listener is left out for the names it sends
// back, as [System.Loops] reports. If there is no other server for them, the
// query fails at once with ErrForwardLoop.
type SystemForwarder interface {
	Forward(ctx context.Context, message []byte) ([]byte, error)
}

// SystemConfig identifies the OS resolver rules belonging to an instance.
type SystemConfig struct {
	// Clock drives upstream refresh and request timeouts. Nil uses real time.
	Clock timeshim.Clock
	// OnDial opens an upstream socket on the original network path. The last
	// argument is the interface name, empty for unscoped and loopback servers.
	OnDial   func(ctx context.Context, network, address, link string) (net.Conn, error)
	Instance string
	// AllowResolvconf permits machine-wide forwarding on Linux. After
	// scoped adapters, try resolvconf, then a directly read resolv.conf.
	// All declined queries go to the original servers. Use the same
	// option for Sweep after an unclean shutdown.
	AllowResolvconf bool
}

// System is the operating system's resolver adapter. Create it with [NewSystemDNS].
type System struct {
	driver  systemDriver
	clock   timeshim.Clock
	dial    upstreamDial
	active  atomic.Pointer[routeCache]
	tag     string
	claim   func(string) (func(), error)
	release func()
	addr    netip.Addr
	current []string
	port    uint16 // of current
	mu      sync.Mutex
}

// systemDriver takes validated, normalized registrations.
type systemDriver interface {
	forwarding() forwarding
	sweep(ctx context.Context, reap reapFunc) error
	Open(ctx context.Context, addr netip.Addr) (netip.Addr, error)
	Install(ctx context.Context, suffixes []string) ([]Overlap, error)
	Close(ctx context.Context) error
}

// systemInstallUnchangedError marks a driver rejection before any system writes.
type systemInstallUnchangedError struct{ error }

func (e *systemInstallUnchangedError) Unwrap() error { return e.error }

// NewSystemDNS creates an adapter for the system resolver.
func NewSystemDNS(c SystemConfig) (*System, error) {
	if c.Instance == "" {
		return nil, &FieldError{Field: "Instance", Err: errEmpty}
	}
	s, err := newSystemDNS(c)
	if err != nil {
		return nil, err
	}
	s.tag = instanceTag(c.Instance)
	s.claim = claimTag
	s.clock = c.Clock
	s.dial = c.OnDial
	return s, nil
}

func instanceTag(instance string) string {
	return tagFromDigest(sha256.Sum256([]byte(instance)))
}

func tagFromDigest(h [sha256.Size]byte) string {
	return hex.EncodeToString(h[:5])
}

type reapFunc func(tag string, remove func() error) error

func validTag(tag string) bool {
	return len(tag) == 10 && strings.Trim(tag, "0123456789abcdef") == ""
}

// reap keeps the claim through removal so Open cannot race cleanup.
func (s *System) reap(tag string, remove func() error) error {
	if !validTag(tag) {
		return nil
	}
	if tag == s.tag {
		return remove()
	}
	release, err := s.claim(tag)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("claim %s: %w", tag, err)
	}
	defer release()
	return remove()
}

// Sweep removes stale registrations for this and other dead instances.
func (s *System) Sweep(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.release != nil {
		return ErrOpen
	}
	release, err := s.claim(s.tag)
	if err != nil {
		return wrapSystemError(fmt.Errorf("claim %s: %w", s.tag, err))
	}
	defer release()
	return wrapSystemError(s.driver.sweep(ctx, s.reap))
}

// Open claims the instance until Close and returns the required bind address.
// If another owner holds the claim, the error wraps fs.ErrExist. The system
// releases the claim when the process exits.
func (s *System) Open(ctx context.Context, addr netip.Addr) (netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.release != nil {
		return netip.Addr{}, ErrOpen
	}
	if !addr.IsLoopback() {
		return netip.Addr{}, &FieldError{Field: "Address", Err: errLoopback}
	}
	release, err := s.claim(s.tag)
	if err != nil {
		return netip.Addr{}, wrapSystemError(fmt.Errorf("claim %s: %w", s.tag, err))
	}
	s.release = release
	a, err := s.driver.Open(ctx, addr)
	if err != nil {
		// Keep ownership if a partial Open still needs a Close retry.
		cleanupErr := closeSystem(ctx, s.driver)
		if cleanupErr == nil {
			s.release()
			s.release = nil
		}
		return netip.Addr{}, wrapSystemError(errors.Join(err, cleanupErr))
	}
	s.addr = a
	return a, nil
}

// ResolvConf returns a notification channel when Open selected direct
// file management, nil otherwise. On notification, repeat Install to
// obtain the current error. Ordinary upstream changes are automatic.
func (s *System) ResolvConf() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.addr.IsValid() {
		return nil
	}
	return s.driver.forwarding().changes
}

// SupportsRoot reports whether the opened backend can register ".".
func (s *System) SupportsRoot() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr.IsValid() && s.driver.forwarding().root
}

// SupportsPort reports whether the rules of the opened backend can name a port
// other than 53: resolver files and the dynamic store on macOS, and
// systemd-resolved since version 246. Other Linux backends and Windows name an
// address alone.
func (s *System) SupportsPort() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr.IsValid() && s.driver.forwarding().setPort != nil
}

func systemDomain(name string) string {
	if name == "." {
		return name
	}
	return normalize(name)
}

// Install replaces the suffix registrations and returns known overlaps.
// Overlaps are advisory and do not trigger rollback.
func (s *System) Install(ctx context.Context, opts InstallOptions) ([]Overlap, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.addr.IsValid() {
		return nil, ErrClosed
	}
	var invalid Errors
	port := cmp.Or(opts.Port, dnsPort)
	if port != dnsPort && s.driver.forwarding().setPort == nil {
		invalid = append(invalid, &FieldError{Field: "Port", Err: errSystemPort})
	}
	want := make([]string, 0, len(opts.Suffixes))
	for i, suffix := range opts.Suffixes {
		if suffix == "." {
			want = append(want, suffix)
			continue
		}
		suffix = normalize(suffix)
		if !validName(suffix) {
			invalid = append(invalid, &FieldError{Field: fmt.Sprintf("Suffixes[%d]", i), Err: errDNSSuffix})
			continue
		}
		want = append(want, suffix)
	}
	if len(invalid) != 0 {
		return nil, invalid
	}
	slices.Sort(want)
	want = slices.Compact(want)
	return s.install(ctx, want, port, opts.Forward)
}

func (s *System) usePort(port uint16) {
	if f := s.driver.forwarding(); f.setPort != nil {
		f.setPort(port)
	}
}

func (s *System) install(ctx context.Context, want []string, port uint16, forward bool) ([]Overlap, error) {
	s.usePort(port)
	f := s.driver.forwarding()
	root := slices.Contains(want, ".")
	if root && !f.root {
		s.usePort(cmp.Or(s.port, dnsPort))
		return nil, ErrRootUnsupported
	}
	enable := f.enabled(root, want) || forward && f.root
	wasActive := s.active.Load().live()
	if enable {
		s.startForwarding(ctx, f, port)
	}
	report, err := s.driver.Install(ctx, want)
	if err != nil {
		restoreErr := s.rollback(ctx, err)
		if restoreErr == nil && !wasActive {
			s.stopForwarding()
		}
		return nil, wrapSystemError(errors.Join(err, restoreErr))
	}
	if !enable {
		s.stopForwarding()
	}
	s.current, s.port = want, port
	return sortedOverlaps(report), nil
}

func sortedOverlaps(report []Overlap) []Overlap {
	slices.SortFunc(report, func(a, b Overlap) int {
		return cmp.Or(strings.Compare(a.Suffix, b.Suffix), strings.Compare(a.Other, b.Other), strings.Compare(a.Domain, b.Domain))
	})
	return slices.Compact(report)
}

func (s *System) rollback(ctx context.Context, err error) error {
	s.usePort(cmp.Or(s.port, dnsPort))
	if _, unchanged := errors.AsType[*systemInstallUnchangedError](err); unchanged {
		return nil
	}
	restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	defer cancel()
	_, restoreErr := s.driver.Install(restore, s.current)
	if restoreErr != nil {
		return fmt.Errorf("restore registration: %w", restoreErr)
	}
	return nil
}

// A query can arrive as soon as the first rule is published.
func (s *System) startForwarding(ctx context.Context, f forwarding, port uint16) {
	old := s.active.Load()
	if old.live() && s.port == port {
		return
	}
	s.active.Store(s.prepareRoutes(ctx, f, port))
	if old.live() {
		old.close()
	}
}

func (s *System) stopForwarding() {
	if c := s.active.Load(); c.live() {
		c.close()
	}
}

// Close releases registrations and resources. It does nothing if already closed.
// On error, registrations may still be active. Keep the listener running and retry Close.
func (s *System) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.release == nil {
		return nil
	}
	// The registration may still be live until a later Close succeeds.
	if err := s.driver.Close(ctx); err != nil {
		return wrapSystemError(err)
	}
	s.stopForwarding()
	s.release()
	s.release = nil
	s.current, s.port = nil, 0
	s.addr = netip.Addr{}
	return nil
}

func wrapSystemError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("dnsx: system DNS: %w", err)
}
