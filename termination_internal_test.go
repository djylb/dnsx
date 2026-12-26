package dnsx

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"

	"github.com/djylb/lifecycle"
)

type packetFailure struct {
	net.PacketConn
	fail   chan struct{}
	closed chan struct{}
}

func (p *packetFailure) ReadFrom([]byte) (int, net.Addr, error) {
	select {
	case <-p.fail:
		return 0, nil, io.ErrUnexpectedEOF
	case <-p.closed:
		return 0, nil, net.ErrClosed
	}
}

func (p *packetFailure) Close() error { close(p.closed); return nil }

func TestServerTermination(t *testing.T) {
	t.Parallel()
	for _, fail := range []bool{true, false} {
		sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
		p := &packetFailure{fail: make(chan struct{}), closed: make(chan struct{})}
		server, err := Start(ServerConfig{Scope: sc, UDP: p, Addr: netip.IPv6Loopback(), OnQuery: func([]byte) ([]byte, bool) { return nil, false }})
		if err != nil {
			t.Fatal(err)
		}
		var want error
		if fail {
			want = io.ErrUnexpectedEOF
			close(p.fail)
		} else {
			sc.Close(nil)
		}
		<-server.Done()
		if !errors.Is(server.Err(), want) || !errors.Is(server.Close(), want) {
			t.Fatalf("termination: %v, want %v", server.Err(), want)
		}
		sc.Close(nil)
		<-sc.Finished()
	}
}

func TestFixedLoopbackBusy(t *testing.T) {
	t.Parallel()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	pool, err := NewLoopbacks(LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	s := &System{driver: newResolverFiles(t.TempDir(), resolverMarker+instanceTag(t.Name())), claim: func(string) (func(), error) { return func() {}, nil }}
	fixed, err := s.Open(t.Context(), netip.IPv6Loopback())
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	_, err = ListenLocal(ListenConfig[netip.Addr]{Scope: sc, System: s, Loopbacks: pool, Fallback: fixed, OnQuery: func([]byte) ([]byte, bool) { return nil, false }, OnListen: func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error) {
		calls++
		return nil, nil, ErrAddressInUse
	}})
	if !errors.Is(err, ErrAddressInUse) || !errors.Is(err, ErrFixedLoopbackInUse) || calls != 1 {
		t.Fatalf("calls=%d err=%v", calls, err)
	}
}
