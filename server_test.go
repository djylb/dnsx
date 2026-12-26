package dnsx_test

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
)

const (
	testTCP              = "tcp"
	testEphemeralAddress = "127.0.0.1:0"
)

type unavailableSystem struct {
	closed bool
}

func (*unavailableSystem) SupportsRoot() bool                              { return false }
func (*unavailableSystem) Forward(context.Context, []byte) ([]byte, error) { return nil, nil }
func (*unavailableSystem) Sweep(context.Context) error                     { return nil }
func (*unavailableSystem) Open(context.Context, netip.Addr) (netip.Addr, error) {
	return netip.Addr{}, dnsx.ErrUnavailable
}
func (*unavailableSystem) Install(context.Context, dnsx.InstallOptions) ([]dnsx.Overlap, error) {
	return nil, dnsx.ErrUnavailable
}
func (s *unavailableSystem) Close(context.Context) error { s.closed = true; return nil }

func TestLocalFallbackServesUDPAndTCP(t *testing.T) {
	t.Parallel()
	for _, network := range []string{"udp", testTCP} {
		t.Run(network, func(t *testing.T) {
			t.Parallel()
			checkLocalFallback(t, network)
		})
	}
}

func checkLocalFallback(t *testing.T, network string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	ip := netip.MustParseAddr("127.0.0.1")
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	sys := new(unavailableSystem)
	var udp, tcp string
	result, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: sc, OnQuery: func(b []byte) ([]byte, bool) {
			q, code, ok := dnsx.ParseQuery(b)
			return dnsx.Reply(q, code, []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, TTL: time.Minute, Data: ip.AsSlice()}}), ok
		},
		Loopbacks: pool, System: sys, Fallback: ip,
		OnListen: func(ctx context.Context, _ netip.AddrPort) (net.PacketConn, net.Listener, error) {
			pc, ln, bindErr := listenTestSockets(ctx, testEphemeralAddress, testEphemeralAddress)
			if bindErr != nil {
				return nil, nil, bindErr
			}
			udp, tcp = pc.LocalAddr().String(), ln.Addr().String()
			return pc, ln, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !sys.closed || result.System != nil || !errors.Is(result.SystemError, dnsx.ErrUnavailable) || result.Addr.Addr() != ip {
		t.Fatalf("fallback %+v, closed=%v", result, sys.closed)
	}
	address := udp
	if network == testTCP {
		address = tcp
	}
	checkSocketReply(ctx, t, network, address, wireQuery(t, "host.test", dnsx.TypeA))
	checkFallbackClosed(ctx, t, result.Server, tcp)
}

func listenTestSockets(ctx context.Context, udpAddress, tcpAddress string) (net.PacketConn, net.Listener, error) {
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", udpAddress)
	if err != nil {
		return nil, nil, fmt.Errorf("listen UDP: %w", err)
	}
	ln, err := lc.Listen(ctx, testTCP, tcpAddress)
	if err != nil {
		return nil, nil, errors.Join(err, pc.Close())
	}
	return pc, ln, nil
}

func checkSocketReply(ctx context.Context, t *testing.T, network, addr string, query []byte) {
	t.Helper()
	c := dialTestSocket(ctx, t, network, addr)
	defer func() { _ = c.Close() }()
	payload := query
	if network == testTCP {
		payload = append(binary.BigEndian.AppendUint16(nil, uint16(len(query)&math.MaxUint16)), query...)
	}
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 512)
	n, err := readTestReply(c, network, b)
	if err != nil || n < dnsx.HeaderLen || binary.BigEndian.Uint16(b[6:]) != 1 {
		t.Fatalf("reply %x %v", b[:n], err)
	}
}

var errTestAnswerTooLarge = errors.New("oversized TCP answer")

func readTestReply(c net.Conn, network string, b []byte) (int, error) {
	if network != testTCP {
		n, err := c.Read(b)
		if err != nil {
			return n, fmt.Errorf("read UDP reply: %w", err)
		}
		return n, nil
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return 0, fmt.Errorf("read TCP length: %w", err)
	}
	length := binary.BigEndian.Uint16(b)
	if int(length) > len(b) {
		return 0, errTestAnswerTooLarge
	}
	n, err := io.ReadFull(c, b[:length])
	if err != nil {
		return n, fmt.Errorf("read TCP reply: %w", err)
	}
	return n, nil
}

func dialTestSocket(ctx context.Context, t *testing.T, network, address string) net.Conn {
	t.Helper()
	c, err := (&net.Dialer{}).DialContext(ctx, network, address)
	if err != nil {
		t.Fatal(err)
	}
	deadline, _ := ctx.Deadline()
	if deadlineErr := c.SetDeadline(deadline); deadlineErr != nil {
		_ = c.Close()
		t.Fatal(deadlineErr)
	}
	return c
}

func checkFallbackClosed(ctx context.Context, t *testing.T, server *dnsx.Server, tcp string) {
	t.Helper()

	if err := server.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-server.Done():
	default:
		t.Fatal("listener remained open")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, testTCP, tcp)
	if err == nil {
		_ = c.Close()
		t.Fatal("TCP listener remained open")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Logf("closed TCP listener reported %v", err)
	}
}

type forwardingSystem struct {
	started   chan struct{}
	finish    chan struct{}
	opened    netip.Addr
	installed []string
}

func (*forwardingSystem) SupportsRoot() bool          { return true }
func (*forwardingSystem) Sweep(context.Context) error { return nil }

func (s *forwardingSystem) Open(context.Context, netip.Addr) (netip.Addr, error) {
	return s.opened, nil
}

func (s *forwardingSystem) Install(_ context.Context, opts dnsx.InstallOptions) ([]dnsx.Overlap, error) {
	s.installed = opts.Suffixes
	return nil, nil
}

func (*forwardingSystem) Close(context.Context) error { return nil }

func (s *forwardingSystem) Forward(ctx context.Context, msg []byte) ([]byte, error) {
	q, code, ok := dnsx.ParseQuery(msg)
	if !ok {
		return nil, nil
	}
	if q.Name == "slow.test" {
		close(s.started)
		select {
		case <-ctx.Done():
			close(s.finish)
			return nil, nil
		case <-s.finish:
		}
	}
	return dnsx.Reply(q, code, nil), nil
}

func TestListenLocalConcurrentSystemForwarding(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	loopback := netip.MustParseAddr("127.0.0.1")
	sys := &forwardingSystem{opened: loopback, started: make(chan struct{}), finish: make(chan struct{})}
	var listener net.PacketConn
	cfg := dnsx.ListenConfig[netip.Addr]{
		Scope: scope, OnQuery: new(dnsx.Resolver).Handle, Loopbacks: pool, System: sys, MaxInflight: 2,
		OnListen: func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
			if ap != netip.AddrPortFrom(loopback, 53) {
				t.Fatalf("bind address = %s", ap)
			}
			pc, bindErr := (&net.ListenConfig{}).ListenPacket(ctx, "udp4", testEphemeralAddress)
			listener = pc
			if bindErr != nil {
				return nil, nil, fmt.Errorf("listen forwarding UDP: %w", bindErr)
			}
			return pc, nil, nil
		},
	}
	r, err := dnsx.ListenLocal(cfg)
	if err != nil || r.System != sys {
		t.Fatalf("listen: %+v, %v", r, err)
	}
	if _, installErr := r.System.Install(ctx, dnsx.InstallOptions{Suffixes: []string{"local.test"}, Port: r.Addr.Port()}); installErr != nil {
		t.Fatal(installErr)
	}
	checkConcurrentForwarding(ctx, t, listener.LocalAddr().String(), sys)
	closeForwarder(ctx, t, r, sys)
}

func checkConcurrentForwarding(ctx context.Context, t *testing.T, addr string, sys *forwardingSystem) {
	t.Helper()
	c := dialTestSocket(ctx, t, "udp4", addr)
	defer func() { _ = c.Close() }()
	if _, err := c.Write(wireQuery(t, "slow.test", dnsx.TypeA)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-sys.started:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	q := wireQuery(t, "fast.test", dnsx.TypeA)
	binary.BigEndian.PutUint16(q, 42)
	if _, err := c.Write(q); err != nil {
		t.Fatal(err)
	}
	b := make([]byte, 512)
	n, err := c.Read(b)
	if err != nil || n < dnsx.HeaderLen || binary.BigEndian.Uint16(b) != 42 || dnsx.RCode(b[3]&15) != dnsx.RCodeOK {
		t.Fatalf("fast reply: %x, %v", b[:n], err)
	}
}

func closeForwarder(ctx context.Context, t *testing.T, r dnsx.Listener, sys *forwardingSystem) {
	t.Helper()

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

type closeCountPacketConn struct {
	net.PacketConn
	closes int
}

func (c *closeCountPacketConn) Close() error {
	c.closes++
	if err := c.PacketConn.Close(); err != nil {
		return fmt.Errorf("close packet conn: %w", err)
	}
	return nil
}

type closeCountListener struct {
	net.Listener
	closes int
}

func (l *closeCountListener) Close() error {
	l.closes++
	if err := l.Listener.Close(); err != nil {
		return fmt.Errorf("close listener: %w", err)
	}
	return nil
}

func TestStartOwnsSocketsOnValidationFailure(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	lc := net.ListenConfig{}
	pc, err := lc.ListenPacket(ctx, "udp4", testEphemeralAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pc.Close() }()
	ln, err := lc.Listen(ctx, "tcp4", testEphemeralAddress)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	udp := &closeCountPacketConn{PacketConn: pc}
	tcp := &closeCountListener{Listener: ln}
	_, err = dnsx.Start(dnsx.ServerConfig{UDP: udp, TCP: tcp, Idle: -1})
	var fields dnsx.Errors
	if !errors.As(err, &fields) || !errors.Is(err, dnsx.ErrInvalid) || len(fields) != 4 {
		t.Fatalf("validation: %v", err)
	}
	// Count the ownership cleanup directly: fake networks may allow setting
	// deadlines even after a socket has been closed.
	if udp.closes != 1 {
		t.Fatalf("UDP closed %d times, want once", udp.closes)
	}
	if tcp.closes != 1 {
		t.Fatalf("TCP closed %d times, want once", tcp.closes)
	}
}

func TestSystemDNSRequiresPort53(t *testing.T) {
	t.Parallel()
	sys := dnsx.NewResolverFilesSystem(t.TempDir(), "")
	opts := dnsx.InstallOptions{Port: 8053, Suffixes: []string{"ok.test", "bad..name"}}
	if _, err := sys.Install(t.Context(), opts); !errors.Is(err, dnsx.ErrClosed) {
		t.Fatalf("install while closed: %v", err)
	}
	lo := netip.MustParseAddr("127.0.0.1")
	if _, err := sys.Open(t.Context(), lo); err != nil {
		t.Fatal(err)
	}
	if err := sys.Sweep(t.Context()); !errors.Is(err, dnsx.ErrOpen) {
		t.Fatalf("sweep while open: %v", err)
	}
	var fields dnsx.Errors
	_, err := sys.Install(t.Context(), opts)
	if !errors.As(err, &fields) || len(fields) != 2 || fields[0].Field != "Port" {
		t.Fatalf("install validation: %v", err)
	}
	checkListenPortValidation(t, sys, opts.Port)
	if err := sys.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func checkListenPortValidation(t *testing.T, sys *dnsx.System, port uint16) {
	t.Helper()
	scope := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { scope.Close(nil); <-scope.Finished() })
	lbs, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: lbs, System: sys, Port: port,
		OnQuery: new(dnsx.Resolver).Handle,
		OnListen: func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error) {
			t.Fatal("attempt to bind unsupported system port")
			return nil, nil, dnsx.ErrAddressInUse
		},
	})
	var fields dnsx.Errors
	if !errors.As(err, &fields) || len(fields) != 1 || fields[0].Field != "Port" {
		t.Fatalf("listen validation: %v", err)
	}
}

func TestListenLocalReportsBusyAddress(t *testing.T) {
	t.Parallel()
	scope := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	t.Cleanup(func() { scope.Close(nil); <-scope.Finished() })
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	_, err = dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: pool, Fallback: netip.MustParseAddr("127.0.0.1"),
		OnQuery: new(dnsx.Resolver).Handle,
		OnListen: func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error) {
			return nil, nil, dnsx.ErrAddressInUse
		},
	})
	if !errors.Is(err, dnsx.ErrAddressInUse) {
		t.Fatalf("busy address: %v", err)
	}
}
