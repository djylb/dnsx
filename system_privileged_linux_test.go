package dnsx_test

import (
	"context"
	"net"
	"net/netip"
	"os"
	"slices"
	"testing"

	"github.com/djylb/dnsx"
)

func TestNativeDummyLifecycle(t *testing.T) {
	t.Parallel()
	if os.Getenv("DNSX_PRIVILEGED_CI") != "1" {
		t.Skip("requires private network namespace")
	}
	s := dnsx.NewLinuxTestDriver(t.Name())
	ctx := t.Context()
	if err := s.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Sweep(context.WithoutCancel(ctx)); err != nil {
			t.Error(err)
		}
	})
	got, err := s.Open(ctx, netip.Addr{})
	if err != nil {
		t.Fatal(err)
	}
	ifc, err := net.InterfaceByName(s.Name())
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
	if _, err := net.InterfaceByName(s.Name()); err == nil {
		t.Fatal("dummy link still exists")
	}
}
