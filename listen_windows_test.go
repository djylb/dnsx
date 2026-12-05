package dnsx_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
	"golang.org/x/sys/windows"
)

func TestListenLocalRetriesBusyTCPPortOnWindows(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()

	first := netip.MustParseAddr("127.100.0.2")
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Initial: dnsx.LoopbackSnapshot[netip.Addr]{Resolver: first}})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	occupied, err := lc.Listen(ctx, "tcp4", netip.AddrPortFrom(first, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()
	tcpAddr, ok := occupied.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("unexpected listener address %T", occupied.Addr())
	}
	busy := tcpAddr.AddrPort()

	var attempted []netip.AddrPort
	result, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, OnQuery: func([]byte) ([]byte, bool) { return nil, false },
		Loopbacks: pool,
		Port:      busy.Port(),
		Attempts:  2,
		OnListen: func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
			attempted = append(attempted, ap)
			return listenRetrySockets(ctx, t, &lc, ap, busy)
		},
	})
	if err != nil {
		t.Fatalf("listen attempts %v: %v", attempted, err)
	}
	defer func() { _ = result.Server.Close() }()
	checkListenAttempts(t, attempted, result.Addr, busy, first)
}

func checkListenAttempts(t *testing.T, attempted []netip.AddrPort, result, busy netip.AddrPort, first netip.Addr) {
	t.Helper()
	if len(attempted) != 2 || attempted[0] != busy || attempted[1] != result ||
		result.Addr() == first || result.Port() != busy.Port() {
		t.Fatalf("listen attempts %v, resolved on %s, occupied %s", attempted, result, busy)
	}
	t.Logf("retried after WSAEADDRINUSE on %s and listened on %s", busy, result)
}

func listenRetrySockets(ctx context.Context, t *testing.T, lc *net.ListenConfig, ap, busy netip.AddrPort) (net.PacketConn, net.Listener, error) {
	t.Helper()
	pc, err := lc.ListenPacket(ctx, "udp4", ap.String())
	if err != nil {
		return nil, nil, fmt.Errorf("listen UDP: %w", err)
	}
	ln, err := lc.Listen(ctx, "tcp4", ap.String())
	if err != nil {
		if ap == busy && !errors.Is(err, windows.WSAEADDRINUSE) {
			t.Errorf("bind %s: got %v, want WSAEADDRINUSE", ap, err)
		}
		return nil, nil, errors.Join(err, pc.Close())
	}
	return pc, ln, nil
}
