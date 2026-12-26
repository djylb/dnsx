package dnsx_test

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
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
	if backend == backendResolvconf {
		startTestUpstream(ctx, t, scope, public, listen)
	}
	system, opts := nativeLinuxSystem(t, backend)
	if err := system.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	startNativeLinuxResolver(t, scope, system, private, listen)
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := system.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	if _, err := system.Install(ctx, dnsx.InstallOptions{Suffixes: []string{suffix}}); err != nil {
		t.Fatal(err)
	}
	checkNativeLinuxLookup(ctx, t, backend, "answer."+suffix, private, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "getent", "ahostsv4", "answer."+suffix)
	})
	if backend == backendResolvconf {
		checkNativeLinuxLookup(ctx, t, backendResolvconf, "upstream.example.net", public, func(ctx context.Context) *exec.Cmd {
			return exec.CommandContext(ctx, "getent", "ahostsv4", "upstream.example.net")
		})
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

const suffix = "verify.example.com"

func startNativeLinuxResolver(t *testing.T, scope *lifecycle.Scope, system *dnsx.System, private netip.Addr, listen func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error)) {
	t.Helper()
	var zones dnsx.Resolver
	if err := zones.Update("test", dnsx.Zone{Suffix: suffix, OnLookup: func(q dnsx.Question) dnsx.Answer {
		if q.Name == "answer."+suffix {
			return dnsx.Answer{Records: []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, Data: private.AsSlice()}}}
		}
		return dnsx.Answer{Code: dnsx.RCodeNXDomain}
	}}); err != nil {
		t.Fatal(err)
	}
	lb, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Instance: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	result, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{Scope: scope, OnQuery: zones.Handle, Loopbacks: lb, System: system, OnListen: listen})
	if err != nil || result.System == nil {
		t.Fatalf("listen: %v / %v", err, result.SystemError)
	}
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

func checkNativeLinuxLookup(ctx context.Context, t *testing.T, backend, name string, expected netip.Addr, query func(context.Context) *exec.Cmd) {
	t.Helper()
	queryCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	for {
		cmd := query(queryCtx)
		out, err := cmd.CombinedOutput()
		if err == nil && slices.Contains(strings.Fields(string(out)), expected.String()) {
			break
		}
		// NetworkManager starts its DNS process asynchronously after
		// applying its connection. Query the real resolver until ready.
		if backend != "nm" || queryCtx.Err() != nil {
			config, readErr := os.ReadFile("/etc/resolv.conf")
			t.Fatalf("system lookup %s: %s (%v), resolv.conf: %s (%v)", name, out, err, config, readErr)
		}
	}

	t.Logf("getent %s = %s", name, expected)
}

func checkResolvconfRecovery(ctx context.Context, t *testing.T, cleanup *dnsx.System, public netip.Addr) {
	t.Helper()
	if err := cleanup.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	checkNativeLinuxLookup(ctx, t, backendResolvconf, "recovered.example.net", public, func(ctx context.Context) *exec.Cmd {
		return exec.CommandContext(ctx, "getent", "ahostsv4", "recovered.example.net")
	})
}
