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

// SystemDNS installs scoped system resolver rules. Sweep may be called
// when the caller has exclusive ownership of the instance identity.
type SystemDNS interface {
	Sweep(context.Context) error
	Open(context.Context, netip.Addr) (netip.Addr, error)
	Install(context.Context, []string) error
	Close(context.Context) error
}

// SystemConfig identifies the OS resolver rules belonging to an instance.
type SystemConfig struct {
	// OnDial opens an upstream socket for a global resolver backend.
	// Its caller can bind the socket to the original physical path.
	OnDial   func(context.Context, string, string) (net.Conn, error)
	Instance string
}

// NewSystemDNS creates an adapter for the host resolver.
func NewSystemDNS(c SystemConfig) (SystemDNS, error) {
	if c.Instance == "" {
		return nil, &FieldError{Field: "instance", Err: errors.New("must be nonempty")}
	}
	driver, err := newSystemDNS(c)
	if err != nil {
		return nil, err
	}
	return &systemDNS{driver: driver}, nil
}

func instanceTag(instance string) (string, byte) {
	h := sha256.Sum256([]byte(instance))
	return hex.EncodeToString(h[:5]), h[5]
}

type systemDNS struct {
	driver  SystemDNS
	current []string
	addr    netip.Addr
	mu      sync.Mutex
}

func (s *systemDNS) Sweep(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr.IsValid() {
		return fmt.Errorf("dnsx: cannot sweep an open adapter")
	}
	return wrapSystemError(s.driver.Sweep(ctx))
}

func (s *systemDNS) Open(ctx context.Context, addr netip.Addr) (netip.Addr, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.addr.IsValid() {
		return netip.Addr{}, fmt.Errorf("dnsx: system DNS is already open")
	}
	if !addr.IsLoopback() {
		return netip.Addr{}, &FieldError{Field: "address", Err: errors.New("must be loopback")}
	}
	a, err := s.driver.Open(ctx, addr)
	if err == nil {
		s.addr = a
	}
	return a, wrapSystemError(err)
}

func (s *systemDNS) Install(ctx context.Context, suffixes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.addr.IsValid() {
		return fmt.Errorf("dnsx: system DNS is closed")
	}
	want := make([]string, 0, len(suffixes))
	for _, suffix := range suffixes {
		suffix = normalize(suffix)
		if !validName(suffix) {
			return &FieldError{Field: "suffixes", Err: errors.New("invalid DNS suffix")}
		}
		want = append(want, suffix)
	}
	slices.Sort(want)
	want = slices.Compact(want)
	if err := s.driver.Install(ctx, want); err != nil {
		restore, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
		defer cancel()
		return wrapSystemError(errors.Join(err, s.driver.Install(restore, s.current)))
	}
	s.current = want
	return nil
}

func (s *systemDNS) Close(ctx context.Context) error {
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

// Lookup handles the original resolvers when the platform has only a
// global DNS registration facility. Scoped backends return no match.
func (s *systemDNS) lookup(ctx context.Context, message []byte) ([]byte, bool) {
	f, ok := s.driver.(interface {
		lookup(context.Context, []byte) ([]byte, bool)
	})
	if !ok {
		return nil, false
	}
	return f.lookup(ctx, message)
}
