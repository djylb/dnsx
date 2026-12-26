package dnsx_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
)

const backendResolvconf = "resolvconf"

func TestNativeLinuxBackend(t *testing.T) {
	t.Parallel()
	backend := os.Getenv("DNSX_LINUX_BACKEND")
	if backend == "" {
		t.Skip("requires a private namespace with a DNS manager")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	t.Cleanup(func() { scope.Close(nil); <-scope.Finished() })
	listen := func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
		return listenTestSockets(ctx, ap.String(), ap.String())
	}
	private := netip.MustParseAddr("192.0.2.10")
	public := netip.MustParseAddr("192.0.2.20")
	if backend != "nm" {
		startTestUpstream(ctx, t, scope, public, listen)
	}
	system, opts := nativeLinuxSystem(t, backend)
	if err := system.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	forwarded := startNativeLinuxResolver(t, scope, system, private, listen)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := system.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	exerciseLinuxRoot(ctx, t, system, backend, public, private, forwarded)
	if backend == backendResolvconf {
		// Simulate process exit without withdrawing the registration.
		dnsx.AbandonSystem(system)
		opts.Instance += "-recovery"
		recovery, createErr := dnsx.NewSystemDNS(opts)
		if createErr != nil {
			t.Fatal(createErr)
		}
		checkResolvconfRecovery(ctx, t, recovery, public)
	}
	if err := system.Close(ctx); err != nil {
		t.Fatal(err)
	}
	checkLinuxBackendClosed(t, backend)
	if backend != "nm" {
		checkNativeLinuxLookup(ctx, t, "after."+suffix, public)
	}
}

func nativeLinuxSystem(t *testing.T, backend string) (*dnsx.System, dnsx.SystemConfig) {
	t.Helper()
	opts := dnsx.SystemConfig{Instance: t.Name()}
	if backend == backendResolvconf {
		if _, err := dnsx.NewSystemDNS(opts); !errors.Is(err, dnsx.ErrUnavailable) {
			t.Fatalf("resolvconf available without opt-in: %v", err)
		}
		opts.AllowResolvconf = true
	}
	system, createErr := dnsx.NewSystemDNS(opts)
	if createErr != nil {
		t.Fatal(createErr)
	}
	actual := dnsx.LinuxBackendName(system)
	if actual != backend {
		t.Fatalf("backend = %s, want %s", actual, backend)
	}
	return system, opts
}

const upstreamName = "upstream.root-" + suffix
const linuxRootName = "answer.root-" + suffix
const suffix = "verify.example.com"

func startNativeLinuxResolver(t *testing.T, scope *lifecycle.Scope, system *dnsx.System, private netip.Addr, listen func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error)) *atomic.Bool {
	t.Helper()
	var zones dnsx.Resolver
	for _, zone := range []string{suffix, linuxRootName} {
		if err := zones.Update(zone, dnsx.Zone{Suffix: zone, OnLookup: func(q dnsx.Question) dnsx.Answer {
			if q.Name == "answer."+suffix || q.Name == linuxRootName {
				return dnsx.Answer{Records: []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, Data: private.AsSlice()}}}
			}
			return dnsx.Answer{Code: dnsx.RCodeNXDomain}
		}}); err != nil {
			t.Fatal(err)
		}
	}
	lb, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Instance: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	var forwarded atomic.Bool
	handle := func(wire []byte) ([]byte, bool) {
		answer, ok := zones.Handle(wire)
		if !ok {
			if q, _, _ := dnsx.ParseQuery(wire); q.Name == upstreamName {
				forwarded.Store(true)
			}
		}
		return answer, ok
	}
	result, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{Scope: scope, OnQuery: handle, Loopbacks: lb, System: system, OnListen: listen})
	if err != nil || result.System == nil {
		t.Fatalf("listen: %v / %v", err, result.SystemError)
	}
	return &forwarded
}

func checkLinuxBackendClosed(t *testing.T, backend string) {
	t.Helper()
	if backend == backendResolvconf {
		a, err := dnsx.ReadNameservers()
		if err != nil || fmt.Sprint(a) != "[127.0.0.1]" {
			t.Fatalf("restored nameservers %v: %v", a, err)
		}
	}
	if backend != backendResolvconf {
		link := dnsx.NewLinuxTestDriver(t.Name()).Name()
		if _, err := net.InterfaceByName(link); err == nil {
			t.Fatalf("owned link %s remained after close", link)
		}
	}
	t.Log("original configuration restored")
}

func startTestUpstream(ctx context.Context, t *testing.T, scope *lifecycle.Scope, public netip.Addr, listen func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error)) {
	t.Helper()
	lo := netip.MustParseAddr("127.0.0.1")
	pc, ln, err := listen(ctx, netip.AddrPortFrom(lo, 53))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dnsx.Start(dnsx.ServerConfig{Scope: scope, Addr: lo, UDP: pc, TCP: ln, OnQuery: func(b []byte) ([]byte, bool) {
		q, code, ok := dnsx.ParseQuery(b)
		return dnsx.Reply(q, code, []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, TTL: time.Second, Data: public.AsSlice()}}), ok
	}}); err != nil {
		t.Fatal(err)
	}
}

func checkNativeLinuxLookup(ctx context.Context, t *testing.T, name string, expected netip.Addr) {
	t.Helper()
	queryCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	out, err := net.DefaultResolver.LookupNetIP(queryCtx, "ip4", name)
	if err != nil || !slices.ContainsFunc(out, func(a netip.Addr) bool { return a.Unmap() == expected }) {
		t.Fatalf("system lookup %s: %v (%v)", name, out, err)
	}
}

func checkResolvconfRecovery(ctx context.Context, t *testing.T, cleanup *dnsx.System, public netip.Addr) {
	t.Helper()
	if err := cleanup.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	checkNativeLinuxLookup(ctx, t, "recovered.example.net", public)
}

func exerciseLinuxRoot(ctx context.Context, t *testing.T, system *dnsx.System, backend string, public, private netip.Addr, forwarded *atomic.Bool) {
	t.Helper()
	if backend != "nm" {
		checkNativeLinuxLookup(ctx, t, "before."+suffix, public)
	}
	want := []string{suffix}
	if system.SupportsRoot() {
		want = append(want, ".")
	} else if backend != backendResolvconf {
		t.Fatal("root unsupported")
	}
	if _, err := system.Install(ctx, dnsx.InstallOptions{Suffixes: want}); err != nil {
		t.Fatal(err)
	}
	checkNativeLinuxLookup(ctx, t, "answer."+suffix, private)
	if system.SupportsRoot() {
		checkNativeLinuxLookup(ctx, t, linuxRootName, private)
	}
	if backend != "nm" {
		checkNativeLinuxLookup(ctx, t, upstreamName, public)
		if !forwarded.Load() {
			t.Fatal("lookup bypassed listener")
		}
	}
}
