package dnsx

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/lifecycle"
)

type unavailableSystem struct {
	closed bool
}

func (*unavailableSystem) Sweep(context.Context) error { return nil }
func (*unavailableSystem) Open(context.Context, netip.Addr) (netip.Addr, error) {
	return netip.Addr{}, ErrUnavailable
}
func (*unavailableSystem) Install(context.Context, InstallOptions) error { return ErrUnavailable }
func (s *unavailableSystem) Close(context.Context) error                 { s.closed = true; return nil }

func TestLocalFallbackServesUDPAndTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	ip := netip.MustParseAddr("127.0.0.1")
	pool, err := NewLoopbacks(LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	sys := new(unavailableSystem)
	var udp, tcp string
	result, err := ListenLocal(ListenConfig[netip.Addr]{
		Scope: sc, OnQuery: func(b []byte) ([]byte, bool) {
			q, code, ok := ParseQuery(b)
			return Reply(q, code, []Record{{Name: q.Name, Type: TypeA, TTL: time.Minute, Data: ip.AsSlice()}}), ok
		},
		Loopbacks: pool, System: sys, Fallback: ip,
		OnListen: func(ctx context.Context, _ netip.AddrPort) (net.PacketConn, net.Listener, error) {
			var lc net.ListenConfig
			pc, err := lc.ListenPacket(ctx, "udp", "127.0.0.1:0")
			if err != nil {
				return nil, nil, err
			}
			ln, err := lc.Listen(ctx, "tcp", "127.0.0.1:0")
			if err != nil {
				return nil, nil, errors.Join(err, pc.Close())
			}
			udp, tcp = pc.LocalAddr().String(), ln.Addr().String()
			return pc, ln, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sys.closed || result.System != nil || !errors.Is(result.SystemError, ErrUnavailable) || result.Addr.Addr() != ip {
		t.Fatalf("fallback %+v, closed=%v", result, sys.closed)
	}
	q := wireQuery(t, "host.test", TypeA)
	for _, tc := range []struct{ network, addr string }{{"udp", udp}, {"tcp", tcp}} {
		t.Run(tc.network, func(t *testing.T) {
			var d net.Dialer
			c, err := d.DialContext(ctx, tc.network, tc.addr)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = c.Close() })
			deadline, _ := ctx.Deadline()
			if err := c.SetDeadline(deadline); err != nil {
				t.Fatal(err)
			}
			payload := q
			if tc.network == "tcp" {
				payload = append(binary.BigEndian.AppendUint16(nil, uint16(len(q))), q...)
			}
			if _, err := c.Write(payload); err != nil {
				t.Fatal(err)
			}
			b := make([]byte, 512)
			var n int
			if tc.network == "tcp" {
				if _, err := io.ReadFull(c, b[:2]); err != nil {
					t.Fatal(err)
				}
				length := binary.BigEndian.Uint16(b)
				if int(length) > len(b) {
					t.Fatal("oversized TCP answer")
				}
				n, err = io.ReadFull(c, b[:length])
			} else {
				n, err = c.Read(b)
			}
			if err != nil || n < HeaderLen || binary.BigEndian.Uint16(b[6:]) != 1 {
				t.Fatalf("reply %x %v", b[:n], err)
			}
		})
	}
	if err := result.Server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-result.Server.Done():
	default:
		t.Fatal("listener remained open")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", tcp)
	if err == nil {
		_ = c.Close()
		t.Fatal("TCP listener remained open")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Logf("closed TCP listener reported %v", err)
	}
}

type forwardingSystem struct {
	opened    netip.Addr
	installed []string
	started   chan struct{}
	finish    chan struct{}
}

func (*forwardingSystem) Sweep(context.Context) error { return nil }

func (s *forwardingSystem) Open(context.Context, netip.Addr) (netip.Addr, error) {
	return s.opened, nil
}

func (s *forwardingSystem) Install(_ context.Context, opts InstallOptions) error {
	s.installed = opts.Suffixes
	return nil
}

func (*forwardingSystem) Close(context.Context) error { return nil }

func (s *forwardingSystem) Forward(ctx context.Context, msg []byte) ([]byte, bool) {
	q, code, ok := ParseQuery(msg)
	if !ok {
		return nil, false
	}
	if q.Name == "slow.test" {
		close(s.started)
		select {
		case <-ctx.Done():
			close(s.finish)
			return nil, false
		case <-s.finish:
		}
	}
	return Reply(q, code, nil), true
}

func TestListenLocalConcurrentSystemForwarding(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()
	pool, err := NewLoopbacks(LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	sys := &forwardingSystem{opened: loopback, started: make(chan struct{}), finish: make(chan struct{})}
	var listener net.PacketConn
	cfg := ListenConfig[netip.Addr]{
		Scope: scope, OnQuery: new(Resolver).Handle, Loopbacks: pool, System: sys, MaxInflight: 2,
		OnListen: func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
			if ap != netip.AddrPortFrom(loopback, 53) {
				t.Fatalf("bind address = %s", ap)
			}
			var err error
			listener, err = (&net.ListenConfig{}).ListenPacket(ctx, "udp4", "127.0.0.1:0")
			return listener, nil, err
		},
	}
	r, err := ListenLocal(cfg)
	if err != nil || r.System != sys {
		t.Fatalf("listen: %+v, %v", r, err)
	}
	if err := r.System.Install(ctx, InstallOptions{Suffixes: []string{"local.test"}, Port: r.Addr.Port()}); err != nil {
		t.Fatal(err)
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "udp4", listener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(wireQuery(t, "slow.test", TypeA)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sys.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	q := wireQuery(t, "fast.test", TypeA)
	binary.BigEndian.PutUint16(q, 42)
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil || n < HeaderLen || binary.BigEndian.Uint16(b) != 42 || RCode(b[3]&15) != RCodeOK {
		t.Fatalf("fast reply: %x, %v", b[:n], err)
	}
	if err := r.System.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := r.Server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sys.finish:
	default:
		t.Fatal("shutdown did not cancel forwarding")
	}
}

func TestStartOwnsSocketsOnValidationFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(ctx, "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	ln, err := lc.Listen(ctx, "tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	_, err = Start(ServerConfig{UDP: pc, TCP: ln, Idle: -1})
	var fields Errors
	if !errors.As(err, &fields) || !errors.Is(err, ErrInvalid) || len(fields) != 4 {
		t.Fatalf("validation: %v", err)
	}
	deadline, _ := ctx.Deadline()
	if err := pc.SetReadDeadline(deadline); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("UDP remained open: %v", err)
	}
	if err := ln.(*net.TCPListener).SetDeadline(deadline); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("TCP remained open: %v", err)
	}
}

func TestSystemDNSRequiresPort53(t *testing.T) {
	sys := &System{driver: &resolverFiles{dir: t.TempDir()}}
	opts := InstallOptions{Port: 8053, Suffixes: []string{"ok.test", "bad..name"}}
	if err := sys.Install(t.Context(), opts); !errors.Is(err, ErrClosed) {
		t.Fatalf("install while closed: %v", err)
	}
	lo := netip.MustParseAddr("127.0.0.1")
	if _, err := sys.Open(t.Context(), lo); err != nil {
		t.Fatal(err)
	}
	if err := sys.Sweep(t.Context()); !errors.Is(err, ErrOpen) {
		t.Fatalf("sweep while open: %v", err)
	}
	var fields Errors
	err := sys.Install(t.Context(), opts)
	if !errors.As(err, &fields) || len(fields) != 2 || fields[0].Field != "Port" {
		t.Fatalf("install validation: %v", err)
	}
	scope := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { scope.Close(nil); <-scope.Finished() })
	lbs, err := NewLoopbacks(LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ListenLocal(ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: lbs, System: sys, Port: opts.Port,
		OnQuery: new(Resolver).Handle,
		OnListen: func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error) {
			t.Fatal("attempt to bind unsupported system port")
			return nil, nil, ErrAddressInUse
		},
	})
	if !errors.As(err, &fields) || len(fields) != 1 || fields[0].Field != "Port" {
		t.Fatalf("listen validation: %v", err)
	}
	if err := sys.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestListenLocalReportsBusyAddress(t *testing.T) {
	scope := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { scope.Close(nil); <-scope.Finished() })
	pool, err := NewLoopbacks(LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = ListenLocal(ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: pool, Fallback: netip.MustParseAddr("127.0.0.1"),
		OnQuery: new(Resolver).Handle,
		OnListen: func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error) {
			return nil, nil, ErrAddressInUse
		},
	})
	if !errors.Is(err, ErrAddressInUse) {
		t.Fatalf("busy address: %v", err)
	}
}
