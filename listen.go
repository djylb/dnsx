package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
)

// ErrAddressInUse identifies a busy address from an injected listener.
var ErrAddressInUse = errors.New("dnsx: address in use")

// ErrFixedLoopbackInUse reports a conflict on the fixed macOS resolver address.
var ErrFixedLoopbackInUse = errors.New("dnsx: fixed loopback address in use by another listener")

// ListenConfig configures the address and socket selection for a local resolver.
type ListenConfig[K loopbackKey] struct {
	Scope   *lifecycle.Scope
	Clock   timeshim.Clock
	OnQuery Handler
	// OnTCPQuery optionally supplies a handler per TCP connection, as in ServerConfig.
	OnTCPQuery func(net.Conn) Handler
	OnListen   func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error)
	Loopbacks  *Loopbacks[K]
	System     SystemDNS
	Fallback   netip.Addr
	// SystemPorts replaces Port while a System that can name a port is open;
	// one that cannot is then served on 53.
	// They are tried in order until one is free. Use it to leave port 53 of
	// the adapter's address to other programs.
	SystemPorts []uint16
	Idle        time.Duration
	// MaxInflight bounds concurrent UDP queries. Zero uses 64.
	MaxInflight int
	// Attempts bounds retries for busy loopbacks. Zero uses eight.
	Attempts int
	// Port is the local listener port. Zero uses 53. With a System that cannot
	// name another port, ListenLocal reports a FieldError.
	Port uint16
	// FallbackOnBindError enables a local-only retry when the system
	// adapter's address differs from the candidate and could not be bound.
	FallbackOnBindError bool
}

// Listener describes the running resolver and the system adapter in use.
type Listener struct {
	Server      *Server
	System      SystemDNS
	SystemError error
	Addr        netip.AddrPort
}

// ListenLocal opens system DNS or falls back to a local resolver. When an
// adapter opens successfully its caller owns Install and Close. Sweep the
// adapter before calling ListenLocal. With a SystemForwarder, OnQuery must
// answer every private query, including negative answers, and decline only
// queries that may be forwarded to upstream resolvers.
func ListenLocal[K loopbackKey](c ListenConfig[K]) (Listener, error) {
	if invalid := validateListen(c); len(invalid) != 0 {
		return Listener{}, invalid
	}
	c = withListenDefaults(c)
	var out Listener
	var busy []netip.Addr
	var failure error
	ctx := c.Scope.Context()
	defer func() { c.Loopbacks.ReconsiderBusy(busy) }()
	for range c.Attempts {
		if err := ctx.Err(); err != nil {
			return out, fmt.Errorf("dnsx: %w", err)
		}
		lo := c.Fallback
		if !lo.IsValid() {
			var err error
			lo, err = c.Loopbacks.Resolver()
			if err != nil {
				return out, errors.Join(failure, err)
			}
		}
		var done bool
		done, failure = bindLocal(ctx, &c, lo, &out)
		if done {
			return out, failure
		}
		if c.Fallback.IsValid() || !busyAddress(failure) {
			return out, failure
		}
		busy = append(busy, lo)
		c.Loopbacks.Busy(lo)
	}
	// Reserve the next candidate before making busy addresses eligible again.
	_, _ = c.Loopbacks.Resolver()
	return out, failure
}

func withListenDefaults[K loopbackKey](c ListenConfig[K]) ListenConfig[K] {
	if c.Attempts == 0 {
		c.Attempts = 8
	}
	if c.Port == 0 {
		c.Port = dnsPort
	}
	return c
}

func validateListen[K loopbackKey](c ListenConfig[K]) Errors {
	var invalid Errors
	if c.Scope == nil {
		invalid = append(invalid, required("Scope"))
	}
	if c.OnQuery == nil {
		invalid = append(invalid, required("OnQuery"))
	}
	if c.OnListen == nil {
		invalid = append(invalid, required("OnListen"))
	}
	if c.Loopbacks == nil {
		invalid = append(invalid, required("Loopbacks"))
	}
	if c.Attempts < 0 {
		invalid = append(invalid, &FieldError{Field: "Attempts", Err: errNegative})
	}
	if c.Fallback.IsValid() && !c.Fallback.IsLoopback() {
		invalid = append(invalid, &FieldError{Field: "Fallback", Err: errLoopback})
	}
	invalid = append(invalid, serverLimits(c.Idle, c.MaxInflight)...)
	if slices.Contains(c.SystemPorts, 0) {
		invalid = append(invalid, &FieldError{Field: "SystemPorts", Err: errEmpty})
	}
	return invalid
}

func busyAddress(err error) bool { return errors.Is(err, ErrAddressInUse) || isAddressInUse(err) }

func bindLocal[K loopbackKey](ctx context.Context, c *ListenConfig[K], lo netip.Addr, out *Listener) (bool, error) {
	addr := lo
	if c.System != nil {
		a, err := c.System.Open(ctx, lo)
		if err != nil {
			cleanupErr := closeSystem(ctx, c.System)
			out.SystemError = errors.Join(err, cleanupErr)
			if cleanupErr != nil {
				return true, out.SystemError
			}
			c.System = nil
		} else {
			addr = a
		}
	}
	ports, err := systemPorts(c)
	if err != nil {
		return true, errors.Join(err, closeSystem(ctx, c.System))
	}
	if err = startFirst(ctx, c, addr, ports, out); err == nil {
		return true, nil
	}
	cleanupErr := closeSystem(ctx, c.System)
	failure := errors.Join(err, cleanupErr)
	if cleanupErr != nil {
		return true, failure
	}
	if addr != lo {
		if !c.FallbackOnBindError {
			return true, failure
		}
		out.SystemError = failure
		c.System = nil
		if err = startFirst(ctx, c, lo, []uint16{c.Port}, out); err == nil {
			return true, nil
		}
		failure = err
	}
	return errors.Is(failure, ErrFixedLoopbackInUse), failure
}

// startFirst serves on the first port that is free.
func startFirst[K loopbackKey](ctx context.Context, c *ListenConfig[K], addr netip.Addr, ports []uint16, out *Listener) error {
	var err error
	for _, port := range ports {
		ap := netip.AddrPortFrom(addr, port)
		var server *Server
		if server, err = startLocal(ctx, *c, ap); err == nil {
			out.Server, out.System, out.Addr = server, c.System, ap
			return nil
		}
		if !busyAddress(err) {
			break
		}
	}
	return err
}

func systemPorts[K loopbackKey](c *ListenConfig[K]) ([]uint16, error) {
	switch {
	case c.System == nil || c.Port == dnsPort && len(c.SystemPorts) == 0:
	case c.System.SupportsPort():
		if len(c.SystemPorts) > 0 {
			return c.SystemPorts, nil
		}
	case len(c.SystemPorts) > 0:
		return []uint16{dnsPort}, nil
	case c.Port != dnsPort:
		return nil, Errors{&FieldError{Field: "Port", Err: errSystemPort}}
	}
	return []uint16{c.Port}, nil
}

func listenError(adapter SystemDNS, err error) error {
	if system, ok := adapter.(*System); ok && busyAddress(err) {
		if _, fixed := system.driver.(*resolverFiles); fixed {
			err = fmt.Errorf("%w: %w", ErrFixedLoopbackInUse, err)
		}
	}
	return err
}

func startLocal[K loopbackKey](ctx context.Context, c ListenConfig[K], ap netip.AddrPort) (*Server, error) {
	pc, ln, err := c.OnListen(ctx, ap)
	if err != nil {
		closeSockets(pc, ln)
		return nil, fmt.Errorf("dnsx: listen %s: %w", ap, listenError(c.System, err))
	}
	return start(ServerConfig{
		Scope: c.Scope, Clock: c.Clock, UDP: pc, TCP: ln, Addr: ap.Addr(),
		OnQuery: c.OnQuery, OnTCPQuery: c.OnTCPQuery, Idle: c.Idle, MaxInflight: c.MaxInflight,
	}, c.System)
}

func closeSystem(ctx context.Context, system interface {
	Close(ctx context.Context) error
}) error {
	if system == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	defer cancel()
	if err := system.Close(ctx); err != nil {
		return fmt.Errorf("close system DNS: %w", err)
	}
	return nil
}
