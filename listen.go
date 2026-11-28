package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
)

// ErrAddressInUse identifies a busy address from an injected listener.
var ErrAddressInUse = errors.New("dnsx: address in use")

// ListenConfig configures the address and socket selection for a local resolver.
type ListenConfig struct {
	ServerConfig
	Loopbacks *Loopbacks
	System    SystemDNS
	OnListen  func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error)
	Fallback  netip.Addr
	// Attempts bounds retries when candidate loopback addresses are busy.
	Attempts int
	// FallbackOnBindError enables a local-only fallback when the platform's
	// address could not be bound.
	Port                uint16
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
// adapter opens successfully its caller owns Install and Close.
func ListenLocal(c ListenConfig) (Listener, error) {
	if c.Scope == nil || c.OnQuery == nil || c.OnListen == nil || c.Loopbacks == nil {
		return Listener{}, &FieldError{Field: "listener", Err: errors.New("scope, query handler, listen callback and loopback pool required")}
	}
	if c.Attempts < 0 {
		return Listener{}, &FieldError{Field: "attempts", Err: errors.New("must be nonnegative")}
	}
	if c.Fallback.IsValid() && !c.Fallback.IsLoopback() {
		return Listener{}, &FieldError{Field: "fallback", Err: errors.New("must be loopback")}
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
				out.SystemError = errors.Join(err, closeSystem(ctx, c.System))
				c.System = nil
			} else {
				addr = a
			}
		}
		ap := netip.AddrPortFrom(addr, c.Port)
		server, err := startLocal(c, ctx, ap)
		if err == nil {
			out.Server, out.System, out.Addr = server, c.System, ap
			return out, nil
		}
		cleanupErr := closeSystem(ctx, c.System)
		failure = errors.Join(err, cleanupErr)
		if addr != lo {
			if !c.FallbackOnBindError || cleanupErr != nil {
				return out, failure
			}
			out.SystemError = failure
			c.System = nil
			ap = netip.AddrPortFrom(lo, c.Port)
			server, err = startLocal(c, ctx, ap)
			if err == nil {
				out.Server, out.Addr = server, ap
				return out, nil
			}
			failure = err
		}
		if !errors.Is(failure, ErrAddressInUse) && !errors.Is(failure, syscall.EADDRINUSE) || c.Fallback.IsValid() {
			return out, failure
		}
		busy = append(busy, lo)
		c.Loopbacks.Busy(lo)
	}
	// Reserve the next candidate before making busy addresses eligible again.
	_, _ = c.Loopbacks.Resolver()
	return out, failure
}

func startLocal(c ListenConfig, ctx context.Context, ap netip.AddrPort) (*Server, error) {
	pc, ln, err := c.OnListen(ctx, ap)
	if err != nil {
		return nil, fmt.Errorf("dnsx: listen %s: %w", ap, err)
	}
	c.UDP, c.TCP, c.Addr = pc, ln, ap.Addr()
	if system, ok := c.System.(*systemDNS); ok {
		original := c.OnQuery
		c.OnQuery = func(q []byte) ([]byte, bool) {
			if answer, ok := original(q); ok {
				return answer, true
			}
			return system.lookup(ctx, q)
		}
	}
	return Start(c.ServerConfig)
}

func closeSystem(ctx context.Context, system SystemDNS) error {
	if system == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), commandTimeout)
	defer cancel()
	return system.Close(ctx)
}
