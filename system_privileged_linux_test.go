package dnsx

import (
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"
)

func TestNativeDummyLifecycle(t *testing.T) {
	if os.Getenv("DNSX_PRIVILEGED_CI") != "1" {
		t.Skip("requires private network namespace")
	}
	s := newLinux(t.Name())
	ctx := t.Context()
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Sweep(ctx); err != nil {
			t.Error(err)
		}
	})
	got, err := s.Open(ctx, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	ifc, err := net.InterfaceByName(s.name)
	if err != nil {
		t.Fatal(err)
	}
	as, err := ifc.Addrs()
	if err != nil || !slices.ContainsFunc(as, func(a net.Addr) bool { return a.String() == netip.PrefixFrom(got, 32).String() }) {
		t.Fatalf("link addresses %v, %v", as, err)
	}
	if err := s.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := net.InterfaceByName(s.name); err == nil {
		t.Fatal("dummy link still exists")
	}
}
