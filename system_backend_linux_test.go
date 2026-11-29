package dnsx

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

	"github.com/djylb/lifecycle"
)

func TestNativeLinuxBackend(t *testing.T) {
	backend := os.Getenv("DNSX_LINUX_BACKEND")
	if backend == "" {
		t.Skip("requires a private namespace with a DNS manager")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	t.Cleanup(func() { scope.Close(nil); <-scope.Finished() })
	var libc net.ListenConfig
	listen := func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
		pc, err := libc.ListenPacket(ctx, "udp", ap.String())
		if err != nil {
			return nil, nil, err
		}
		ln, err := libc.Listen(ctx, "tcp", ap.String())
		if err != nil {
			_ = pc.Close()
			return nil, nil, err
		}
		return pc, ln, nil
	}
	private := netip.MustParseAddr("192.0.2.10")
	public := netip.MustParseAddr("192.0.2.20")
	if backend == "resolvconf" {
		lo := netip.MustParseAddr("127.0.0.1")
		pc, ln, err := listen(ctx, netip.AddrPortFrom(lo, 53))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := Start(ServerConfig{Scope: scope, Addr: lo, UDP: pc, TCP: ln, OnQuery: func(b []byte) ([]byte, bool) {
			q, code, ok := ParseQuery(b)
			return Reply(q, code, []Record{{Name: q.Name, Type: TypeA, TTL: time.Second, Data: public.AsSlice()}}), ok
		}}); err != nil {
			t.Fatal(err)
		}
	}
	opts := SystemConfig{Instance: t.Name()}
	if backend == "resolvconf" {
		if _, err := NewSystemDNS(opts); !errors.Is(err, ErrUnavailable) {
			t.Fatalf("resolvconf available without opt-in: %v", err)
		}
		opts.AllowResolvconf = true
	}
	system, err := NewSystemDNS(opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("backend %T", system.driver)
	switch actual := system.driver.(type) {
	case *linuxDNS:
		if backend != "resolved" {
			t.Fatalf("unexpected %T", actual)
		}
	case *networkManagerDNS:
		if backend != "nm" {
			t.Fatalf("unexpected %T", actual)
		}
	case *resolvconfDNS:
		if backend != "resolvconf" {
			t.Fatalf("unexpected %T", actual)
		}
	default:
		t.Fatalf("unexpected %T", actual)
	}
	if err := system.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	var zones Resolver
	const suffix = "verify.example.com"
	if err := zones.Update("test", Zone{Suffix: suffix, OnLookup: func(q Question) Answer {
		if q.Name == "answer."+suffix {
			return Answer{Records: []Record{{Name: q.Name, Type: TypeA, Data: private.AsSlice()}}}
		}
		return Answer{Code: RCodeNXDomain}
	}}); err != nil {
		t.Fatal(err)
	}
	lb, err := NewLoopbacks(LoopbackConfig[netip.Addr]{Instance: t.Name()})
	if err != nil {
		t.Fatal(err)
	}
	result, err := ListenLocal(ListenConfig[netip.Addr]{Scope: scope, OnQuery: zones.Handle, Loopbacks: lb, System: system, OnListen: listen})
	if err != nil || result.System == nil {
		t.Fatalf("listen: %v / %v", err, result.SystemError)
	}
	t.Cleanup(func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := system.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	if err := system.Install(ctx, InstallOptions{Suffixes: []string{suffix}}); err != nil {
		t.Fatal(err)
	}
	check := func(name string, expected netip.Addr) {
		t.Helper()
		queryCtx, stop := context.WithTimeout(ctx, 4*time.Second)
		defer stop()
		for {
			cmd := exec.CommandContext(queryCtx, "getent", "ahostsv4", name)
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
	check("answer."+suffix, private)
	if backend == "resolvconf" {
		check("upstream.example.net", public)
		// A standalone cleanup can restore the preceding configuration
		// when the previous adapter never got to Close.
		cleanup, err := NewSystemDNS(opts)
		if err != nil {
			t.Fatal(err)
		}
		if err := cleanup.Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		check("recovered.example.net", public)
	}
	if err := system.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if backend == "resolvconf" {
		a, err := readNameservers()
		if err != nil || fmt.Sprint(a) != "[127.0.0.1]" {
			t.Fatalf("restored nameservers %v: %v", a, err)
		}
	}
	if backend != "resolvconf" {
		link := newLinux(t.Name()).name
		if _, err := net.InterfaceByName(link); err == nil {
			t.Fatalf("owned link %s remained after close", link)
		}
	}
	t.Log("original configuration restored")
}
