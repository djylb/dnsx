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
func (*unavailableSystem) Install(context.Context, []string) error { return ErrUnavailable }
func (s *unavailableSystem) Close(context.Context) error           { s.closed = true; return nil }

func TestLocalFallbackServesUDPAndTCP(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	sc := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	ip := netip.MustParseAddr("127.0.0.1")
	pool, err := NewLoopbacks(LoopbackConfig{})
	if err != nil {
		t.Fatal(err)
	}
	sys := new(unavailableSystem)
	var udp, tcp string
	result, err := ListenLocal(ListenConfig{
		ServerConfig: ServerConfig{Scope: sc, OnQuery: func(b []byte) ([]byte, bool) {
			q, code, ok := ParseQuery(b)
			return Reply(q, code, []netip.Addr{ip}, time.Minute), ok
		}},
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
