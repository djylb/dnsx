package dnsx

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const commandTimeout = 10 * time.Second

// ErrUnavailable reports a missing platform DNS facility.
var ErrUnavailable = errors.New("dnsx: system DNS unavailable")

// ErrOpen reports an operation that requires a closed system DNS adapter.
var ErrOpen = errors.New("dnsx: system DNS already open")

// SystemDNS installs system resolver rules for one instance. The caller
// serializes lifecycle operations and holds exclusive ownership of the instance
// from Sweep through Close. Use a bounded context for each operation.
type SystemDNS interface {
	// Sweep removes this instance's stale registrations. Call it before Open.
	Sweep(context.Context) error
	// Open prepares the adapter and returns the address the caller must bind on
	// port 53. The returned address may differ from the supplied loopback.
	Open(context.Context, netip.Addr) (netip.Addr, error)
	// Install replaces the entire suffix list after the listener is serving.
	// An empty list withdraws the registration. On failure an adapter should
	// restore the previous registration and report any restoration error.
	Install(context.Context, InstallOptions) error
	// Close withdraws registrations and releases adapter resources. It is
	// idempotent and may be retried after an error, including after failed Open.
	Close(context.Context) error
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
	Forward(context.Context, []byte) ([]byte, bool)
}

// SystemConfig identifies the OS resolver rules belonging to an instance.
type SystemConfig struct {
	// OnDial opens an upstream socket on the original network path. It has
	// the same signature as net.Dialer.DialContext.
	OnDial   func(context.Context, string, string) (net.Conn, error)
	Instance string
	// AllowResolvconf enables an exclusive, machine-wide DNS registration on
	// Linux when scoped backends are unavailable. After an unclean shutdown,
	// run Sweep with the same instance before relying on system DNS.
	AllowResolvconf bool
}

// System is the operating system's resolver adapter.
type System struct {
	driver  systemDriver
	current []string
	addr    netip.Addr
	mu      sync.Mutex
}

// systemDriver takes validated, normalized registrations on port 53.
type systemDriver interface {
	Sweep(context.Context) error
	Open(context.Context, netip.Addr) (netip.Addr, error)
	Install(context.Context, []string) error
	Close(context.Context) error
}

// systemInstallUnchanged marks a driver rejection before any system writes.
type systemInstallUnchanged struct{ error }

func (e *systemInstallUnchanged) Unwrap() error { return e.error }

// NewSystemDNS creates an adapter for the system resolver.
func NewSystemDNS(c SystemConfig) (*System, error) {
	if c.Instance == "" {
		return nil, &FieldError{Field: "Instance", Err: errors.New("must be nonempty")}
	}
	driver, err := newSystemDNS(c)
	if err != nil {
		return nil, err
	}
	return &System{driver: driver}, nil
}

func instanceTag(instance string) (string, byte) {
	h := sha256.Sum256([]byte(instance))
	return hex.EncodeToString(h[:5]), h[5]
}

// Sweep removes stale registrations while the adapter is closed.
func (s *System) Sweep(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr.IsValid() {
		return ErrOpen
	}
	return wrapSystemError(s.driver.Sweep(ctx))
}

// Open prepares the adapter and returns the required bind address.
func (s *System) Open(ctx context.Context, addr netip.Addr) (netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr.IsValid() {
		return netip.Addr{}, ErrOpen
	}
	if !addr.IsLoopback() {
		return netip.Addr{}, &FieldError{Field: "Address", Err: errors.New("must be loopback")}
	}
	a, err := s.driver.Open(ctx, addr)
	if err == nil {
		s.addr = a
	}
	return a, wrapSystemError(err)
}

// Install replaces the suffix registrations.
func (s *System) Install(ctx context.Context, opts InstallOptions) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.addr.IsValid() {
		return ErrClosed
	}
	var invalid Errors
	if e := systemPortError(opts.Port); e != nil {
		invalid = append(invalid, e)
	}
	want := make([]string, 0, len(opts.Suffixes))
	for i, suffix := range opts.Suffixes {
		suffix = normalize(suffix)
		if !validName(suffix) {
			invalid = append(invalid, &FieldError{Field: fmt.Sprintf("Suffixes[%d]", i), Err: errors.New("invalid DNS suffix")})
			continue
		}
		want = append(want, suffix)
	}
	if len(invalid) != 0 {
		return invalid
	}
	slices.Sort(want)
	want = slices.Compact(want)
	if err := s.driver.Install(ctx, want); err != nil {
		var unchanged *systemInstallUnchanged
		if errors.As(err, &unchanged) {
			return wrapSystemError(err)
		}
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		return wrapSystemError(errors.Join(err, s.driver.Install(restore, s.current)))
	}
	s.current = want
	return nil
}

// Close releases registrations and resources, and can be retried on error.
func (s *System) Close(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.driver.Close(ctx); err != nil {
		return wrapSystemError(err)
	}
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
	if port != 0 && port != 53 {
		return &FieldError{Field: "Port", Err: errors.New("system DNS requires port 53")}
	}
	return nil
}
