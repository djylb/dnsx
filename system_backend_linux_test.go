package dnsx_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
)

const (
	backendResolvconf = "resolvconf"
	backendFile       = "file"
)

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
	system, opts := nativeLinuxSystem(t, backend)
	if os.Getenv("DNSX_CRASH_CHILD") != "" {
		startNativeLinuxResolver(t, scope, system, private, listen)
		waitForKill(ctx, t, system)
		return
	}
	if backend != "nm" {
		startTestUpstream(ctx, t, scope, public, listen)
	}
	if backend == backendFile {
		checkFileCrash(ctx, t, private, public)
	}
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
		checkResolvconfRecovery(ctx, t, abandonedEntry(t, system, opts), public)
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
	if backend == backendResolvconf || backend == backendFile {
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

func startNativeLinuxResolver(t *testing.T, scope *lifecycle.Scope, system *dnsx.System, private netip.Addr, listen func(context.Context, netip.AddrPort) (net.PacketConn, net.Listener, error)) <-chan struct{} {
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
	forwarded := make(chan struct{})
	mark := sync.OnceFunc(func() { close(forwarded) })
	handle := func(wire []byte) ([]byte, bool) {
		answer, ok := zones.Handle(wire)
		if !ok {
			if q, _, _ := dnsx.ParseQuery(wire); q.Name == upstreamName {
				mark()
			}
		}
		return answer, ok
	}
	result, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{Scope: scope, OnQuery: handle, Loopbacks: lb, System: system, OnListen: listen})
	if err != nil || result.System == nil {
		t.Fatalf("listen: %v / %v", err, result.SystemError)
	}
	return forwarded
}

func checkLinuxBackendClosed(t *testing.T, backend string) {
	t.Helper()
	if backend == backendResolvconf || backend == backendFile {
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
		// A parallel resolver can ask both servers. Only the listener
		// knows the private answers, independent of scheduling.
		if q.Name == "answer."+suffix || q.Name == linuxRootName {
			return nil, true
		}
		return dnsx.Reply(q, code, []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, TTL: time.Second, Data: public.AsSlice()}}), ok
	}}); err != nil {
		t.Fatal(err)
	}
}

func checkNativeLinuxLookup(ctx context.Context, t *testing.T, name string, expected netip.Addr) {
	t.Helper()
	queryCtx, stop := context.WithTimeout(ctx, 4*time.Second)
	defer stop()
	if os.Getenv("DNSX_LINUX_BACKEND") == backendFile {
		// Exercise the container's libc even with a static test binary.
		const lookup = "import socket,sys; print(socket.getaddrinfo(sys.stdin.read(),None,socket.AF_INET)[0][4][0])"
		cmd := exec.CommandContext(queryCtx, "python3", "-c", lookup)
		cmd.Stdin = strings.NewReader(name)
		raw, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(raw)) != expected.String() {
			t.Fatalf("libc lookup: %v (%s)", err, raw)
		}
		return
	}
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

func exerciseLinuxRoot(ctx context.Context, t *testing.T, system *dnsx.System, backend string, public, private netip.Addr, forwarded <-chan struct{}) {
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
		select {
		case <-forwarded:
		case <-ctx.Done():
			t.Fatal("lookup bypassed listener")
		}
	}
}

// The parent keeps the original upstream alive while the listener dies.
// Check fallback before the next Sweep has a chance to repair the file.
func checkFileCrash(ctx context.Context, t *testing.T, private, public netip.Addr) {
	t.Helper()
	child := exec.CommandContext(ctx, "/proc/self/exe", "-test.run=^TestNativeLinuxBackend$")
	child.Env = append(os.Environ(), "DNSX_CRASH_CHILD=1")
	child.Stderr = os.Stderr
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if child.ProcessState == nil {
			_ = child.Process.Kill()
			_ = child.Wait()
		}
	}()
	var ready [5]byte
	if _, err = io.ReadFull(out, ready[:]); err != nil || string(ready[:]) != "ready" {
		t.Fatal("child failed to install", err)
	}
	checkNativeLinuxLookup(ctx, t, "answer."+suffix, private)
	if err = child.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	if err = child.Wait(); err == nil {
		t.Fatal("child exited normally")
	}
	checkNativeLinuxLookup(ctx, t, upstreamName, public)
}

func waitForKill(ctx context.Context, t *testing.T, system *dnsx.System) {
	t.Helper()
	if _, err := system.Install(ctx, dnsx.InstallOptions{Suffixes: []string{suffix}}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stdout.WriteString("ready"); err != nil {
		t.Fatal(err)
	}
	<-ctx.Done()
}

func abandonedEntry(t *testing.T, system *dnsx.System, opts dnsx.SystemConfig) *dnsx.System {
	t.Helper()
	// Simulate process exit without withdrawing the registration.
	dnsx.AbandonSystem(system)
	opts.Instance += "-recovery"
	recovery, err := dnsx.NewSystemDNS(opts)
	if err != nil {
		t.Fatal(err)
	}
	return recovery
}
