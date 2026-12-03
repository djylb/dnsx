//go:build darwin || windows

package dnsx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/djylb/lifecycle"
)

func TestNativeSystemDNS(t *testing.T) {
	if os.Getenv("DNSX_PRIVILEGED_CI") != "1" {
		t.Skip("requires an elevated test host")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	tag := "dnsx-" + hex.EncodeToString(nonce[:])
	suffix := tag + ".example.com"
	name := "answer." + suffix
	cfg := SystemConfig{Instance: tag}
	system, err := NewSystemDNS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := system.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	addr, err := system.Open(ctx, netip.MustParseAddr("127.100.0.2"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := system.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	ap := netip.AddrPortFrom(addr, 53).String()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", ap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ln, err := lc.Listen(ctx, "tcp", ap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	owner := lifecycle.New(ctx, lifecycle.CancelOnError())
	t.Cleanup(func() { owner.Close(nil); <-owner.Finished() })
	expected := netip.MustParseAddr("192.0.2.123")
	var resolver Resolver
	if err := resolver.Update(tag, Zone{Suffix: suffix, OnLookup: func(q Question) Answer {
		if q.Name == name {
			if q.Type != TypeA {
				return Answer{}
			}
			return Answer{Records: []Record{{Name: q.Name, Type: TypeA, Data: expected.AsSlice()}}}
		}
		return Answer{Code: RCodeNXDomain}
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := Start(ServerConfig{Scope: owner, Addr: addr, UDP: pc, TCP: ln, OnQuery: resolver.Handle}); err != nil {
		t.Fatal(err)
	}
	if err := system.Install(ctx, InstallOptions{Suffixes: []string{suffix}}); err != nil {
		t.Fatal(err)
	}
	nativeDNSReadback(t, ctx, tag, suffix, addr)
	if err := system.Close(ctx); err != nil {
		t.Fatal(err)
	}
	nativeDNSReadback(t, ctx, tag, suffix, netip.Addr{})
}
