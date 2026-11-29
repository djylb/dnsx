package dnsx

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/djylb/lifecycle"
	"golang.org/x/sys/windows"
)

func TestListenLocalRetriesBusyTCPPortOnWindows(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()

	first := netip.MustParseAddr("127.100.0.2")
	pool, err := NewLoopbacks(LoopbackConfig[netip.Addr]{Initial: LoopbackSnapshot[netip.Addr]{Resolver: first}})
	if err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	occupied, err := lc.Listen(ctx, "tcp4", netip.AddrPortFrom(first, 0).String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = occupied.Close() }()
	busy := occupied.Addr().(*net.TCPAddr).AddrPort()

	var attempted []netip.AddrPort
	result, err := ListenLocal(ListenConfig[netip.Addr]{
		Scope: scope, OnQuery: func([]byte) ([]byte, bool) { return nil, false },
		Loopbacks: pool,
		Port:      busy.Port(),
		Attempts:  2,
		OnListen: func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
			attempted = append(attempted, ap)
			pc, err := lc.ListenPacket(ctx, "udp4", ap.String())
			if err != nil {
				return nil, nil, err
			}
			ln, err := lc.Listen(ctx, "tcp4", ap.String())
			if err != nil {
				if ap == busy && !errors.Is(err, windows.WSAEADDRINUSE) {
					t.Errorf("bind %s: got %v, want WSAEADDRINUSE", ap, err)
				}
				return nil, nil, errors.Join(err, pc.Close())
			}
			return pc, ln, nil
		},
	})
	if err != nil {
		t.Fatalf("listen attempts %v: %v", attempted, err)
	}
	defer func() { _ = result.Server.Close() }()
	if len(attempted) != 2 || attempted[0] != busy || attempted[1] != result.Addr ||
		result.Addr.Addr() == first || result.Addr.Port() != busy.Port() {
		t.Fatalf("listen attempts %v, resolved on %s, occupied %s", attempted, result.Addr, busy)
	}
	t.Logf("retried after WSAEADDRINUSE on %s and listened on %s", busy, result.Addr)
}
