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
	"time"
)

const (
	commandTimeout = 10 * time.Second
	dnsPort        = 53
)

// ErrUnavailable reports a missing platform DNS facility.
var ErrUnavailable = errors.New("dnsx: system DNS unavailable")

// ErrUnsupportedOS reports a platform or release without DNS support.
var ErrUnsupportedOS = fmt.Errorf("%w: unsupported OS release", ErrUnavailable)

// ErrNotReady reports a backend that may become available later.
var ErrNotReady = fmt.Errorf("%w: backend not ready", ErrUnavailable)

// ErrOpen reports an operation that requires a closed system DNS adapter.
var ErrOpen = errors.New("dnsx: system DNS already open")

// SystemDNS installs system resolver rules for one instance. The caller
// serializes lifecycle operations and uses a bounded context for each one.
type SystemDNS interface {
	// Sweep removes stale registrations, including those of other dead
	// instances. Call it before Open.
	Sweep(ctx context.Context) error
	// Open claims the instance until Close and returns the address to bind on
	// port 53. The returned address may differ from the supplied loopback.
	Open(ctx context.Context, addr netip.Addr) (netip.Addr, error)
	// Install replaces the entire suffix list after the listener is serving.
	// An empty list withdraws the registration. On failure an adapter should
	// restore the previous registration and report any restoration error.
	Install(ctx context.Context, opts InstallOptions) ([]Overlap, error)
	// Close withdraws registrations and releases adapter resources. It is
	// idempotent and may be retried after an error, including after failed Open.
	Close(ctx context.Context) error
}

// Overlap reports a competing registration for a requested suffix.
type Overlap struct {
	Suffix string // Normalized requested suffix.
	Other  string // Link name or NRPT rule name.
	Domain string // Competing suffix.
}

// InstallOptions describes the listener and suffixes to register.
type InstallOptions struct {
	Suffixes []string
	// Port is the bound DNS port. Zero means 53. System adapters require 53.
	Port uint16
}

// SystemForwarder is an optional capability for global system DNS adapters.
// ListenLocal calls Forward when OnQuery declines a message. It may call
// Forward concurrently for UDP and TCP. Forward must honor cancellation.
// Return false to decline forwarding. A forwarding failure may be expressed
// as a DNS SERVFAIL response. Wrappers around a global adapter must expose
// this capability to keep upstream resolution working.
type SystemForwarder interface {
	Forward(ctx context.Context, message []byte) ([]byte, bool)
}

// SystemConfig identifies the OS resolver rules belonging to an instance.
type SystemConfig struct {
	// OnDial opens an upstream socket on the original network path. It has
	// the same signature as net.Dialer.DialContext.
	OnDial   func(context.Context, string, string) (net.Conn, error)
	Instance string
	// AllowResolvconf enables an exclusive, machine-wide DNS registration on
	// Linux when scoped backends are unavailable. After an unclean shutdown,
	// run Sweep before relying on system DNS.
	AllowResolvconf bool
}

// System is the operating system's resolver adapter.
type System struct {
	driver  systemDriver
	tag     string
	claim   func(string) (func(), error)
	release func()
	addr    netip.Addr
	current []string
	mu      sync.Mutex
}

// systemDriver takes validated, normalized registrations on port 53.
type systemDriver interface {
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
// If another owner holds the claim, the error wraps fs.ErrExist.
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

// Install replaces the suffix registrations and returns known overlaps.
// Overlaps are advisory and do not trigger rollback.
func (s *System) Install(ctx context.Context, opts InstallOptions) ([]Overlap, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.addr.IsValid() {
		return nil, ErrClosed
	}
	var invalid Errors
	if e := systemPortError(opts.Port); e != nil {
		invalid = append(invalid, e)
	}
	want := make([]string, 0, len(opts.Suffixes))
	for i, suffix := range opts.Suffixes {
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
	report, err := s.driver.Install(ctx, want)
	if err != nil {
		if _, unchanged := errors.AsType[*systemInstallUnchangedError](err); unchanged {
			return nil, wrapSystemError(err)
		}
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		_, restoreErr := s.driver.Install(restore, s.current)
		return nil, wrapSystemError(errors.Join(err, restoreErr))
	}
	s.current = want
	slices.SortFunc(report, func(a, b Overlap) int {
		return cmp.Or(strings.Compare(a.Suffix, b.Suffix), strings.Compare(a.Other, b.Other), strings.Compare(a.Domain, b.Domain))
	})
	return slices.Compact(report), nil
}

// Close releases registrations and resources, and can be retried on error.
func (s *System) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.release == nil {
		return nil
	}
	if err := s.driver.Close(ctx); err != nil {
		return wrapSystemError(err)
	}
	s.release()
	s.release = nil
	s.current = nil
	s.addr = netip.Addr{}
	return nil
}

func wrapSystemError(err error) error {
	if err == nil {
		return nil
	}
	return fmt.Errorf("dnsx: system DNS: %w", err)
}

// Forward handles a query through the original upstream resolvers when
// the active backend replaces the system resolver globally.
func (s *System) Forward(ctx context.Context, message []byte) ([]byte, bool) {
	f, ok := s.driver.(SystemForwarder)
	if !ok {
		return nil, false
	}
	return f.Forward(ctx, message)
}

func systemPortError(port uint16) *FieldError {
	if port != 0 && port != dnsPort {
		return &FieldError{Field: "Port", Err: errSystemPort}
	}
	return nil
}
