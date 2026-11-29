package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
)

// ErrAddressInUse identifies a busy address from an injected listener.
var ErrAddressInUse = errors.New("dnsx: address in use")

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
	Idle       time.Duration
	// MaxInflight bounds concurrent UDP queries. Zero uses 64.
	MaxInflight int
	// Attempts bounds retries for busy loopbacks. Zero uses eight.
	Attempts int
	// Port is the local listener port. Zero uses 53. System DNS requires 53.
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
		invalid = append(invalid, &FieldError{Field: "Attempts", Err: errors.New("must be nonnegative")})
	}
	if c.Fallback.IsValid() && !c.Fallback.IsLoopback() {
		invalid = append(invalid, &FieldError{Field: "Fallback", Err: errors.New("must be loopback")})
	}
	invalid = append(invalid, serverLimits(c.Idle, c.MaxInflight)...)
	if c.System != nil {
		if e := systemPortError(c.Port); e != nil {
			invalid = append(invalid, e)
		}
	}
	if len(invalid) != 0 {
		return Listener{}, invalid
	}
	if c.Attempts == 0 {
		c.Attempts = 8
	}
	if c.Port == 0 {
		c.Port = 53
	}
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
		addr := lo
		if c.System != nil {
			a, err := c.System.Open(ctx, lo)
			if err != nil {
				cleanupErr := closeSystem(ctx, c.System)
				out.SystemError = errors.Join(err, cleanupErr)
				if cleanupErr != nil {
					return out, out.SystemError
				}
				c.System = nil
			} else {
				addr = a
			}
		}
		ap := netip.AddrPortFrom(addr, c.Port)
		server, err := startLocal(ctx, c, ap)
		if err == nil {
			out.Server, out.System, out.Addr = server, c.System, ap
			return out, nil
		}
		cleanupErr := closeSystem(ctx, c.System)
		failure = errors.Join(err, cleanupErr)
		if cleanupErr != nil {
			return out, failure
		}
		if addr != lo {
			if !c.FallbackOnBindError {
				return out, failure
			}
			out.SystemError = failure
			c.System = nil
			ap = netip.AddrPortFrom(lo, c.Port)
			server, err = startLocal(ctx, c, ap)
			if err == nil {
				out.Server, out.Addr = server, ap
				return out, nil
			}
			failure = err
		}
		if c.Fallback.IsValid() || !errors.Is(failure, ErrAddressInUse) && !isAddressInUse(failure) {
			return out, failure
		}
		busy = append(busy, lo)
		c.Loopbacks.Busy(lo)
	}
	// Reserve the next candidate before making busy addresses eligible again.
	_, _ = c.Loopbacks.Resolver()
	return out, failure
}

func startLocal[K loopbackKey](ctx context.Context, c ListenConfig[K], ap netip.AddrPort) (*Server, error) {
	pc, ln, err := c.OnListen(ctx, ap)
	if err != nil {
		closeSockets(pc, ln)
		return nil, fmt.Errorf("dnsx: listen %s: %w", ap, err)
	}
	forward, _ := c.System.(SystemForwarder)
	return start(ServerConfig{
		Scope: c.Scope, Clock: c.Clock, UDP: pc, TCP: ln, Addr: ap.Addr(),
		OnQuery: c.OnQuery, OnTCPQuery: c.OnTCPQuery, Idle: c.Idle, MaxInflight: c.MaxInflight,
	}, forward)
}

func closeSystem(ctx context.Context, system interface{ Close(context.Context) error }) error {
	if system == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	defer cancel()
	return system.Close(ctx)
}
