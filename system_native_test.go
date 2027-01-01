package dnsx_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
)

func TestNativeSystemDNS(t *testing.T) {
	t.Parallel()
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
	name := rootName(suffix)
	cfg := dnsx.SystemConfig{Instance: tag}
	system, createErr := dnsx.NewSystemDNS(cfg)
	if createErr != nil {
		t.Fatal(createErr)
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
	// Rules that can name a port leave 53 to the other programs of the host.
	ap := netip.AddrPortFrom(addr, 53)
	if system.SupportsPort() {
		ap = netip.AddrPortFrom(addr, 53053)
	}
	startNativeResolver(ctx, t, system, tag, suffix, name, ap)
	checkNativeSystemRegistration(ctx, t, system, tag, suffix, ap)
}

func rootName(suffix string) string {
	return "answer.root-" + suffix
}

func checkNativeSystemRegistration(ctx context.Context, t *testing.T, system *dnsx.System, tag, suffix string, ap netip.AddrPort) {
	t.Helper()
	server, err := url.Parse(os.Getenv("DNSX_TEST_URL"))
	if err != nil || server.Hostname() == "" {
		t.Fatal("missing runner URL")
	}
	host := server.Hostname()
	verifyNativeUpstream(ctx, t, host)
	if !system.SupportsRoot() {
		t.Fatal("root unsupported")
	}
	if _, err = system.Install(ctx, dnsx.InstallOptions{Suffixes: []string{suffix, "."}, Port: ap.Port()}); err != nil {
		t.Fatal(err)
	}
	nativeDNSReadback(ctx, t, tag, suffix, ap.Addr())
	nativeLookup(ctx, t, rootName(suffix))
	verifyNativeUpstream(ctx, t, host)
	question := dnsx.Question{Name: host, Type: dnsx.TypeA}
	wire, err := dnsx.NewQuery(question)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := system.Forward(ctx, wire)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := dnsx.ParseResponse(reply, question)
	if err != nil || len(parsed.Answers) == 0 {
		t.Fatalf("upstream reply: %v %v", parsed, err)
	}
	if err = system.Close(ctx); err != nil {
		t.Fatal(err)
	}
	nativeDNSReadback(ctx, t, tag, suffix, netip.Addr{})
	verifyNativeUpstream(ctx, t, host)
}

func verifyNativeUpstream(ctx context.Context, t *testing.T, host string) {
	t.Helper()
	if answers, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host); err != nil || len(answers) == 0 {
		t.Fatal(answers, err)
	}
}

func startNativeResolver(ctx context.Context, t *testing.T, system *dnsx.System, tag, suffix, name string, ap netip.AddrPort) {
	t.Helper()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(ctx, "udp", ap.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	ln, err := lc.Listen(ctx, "tcp", ap.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	owner := lifecycle.New(ctx, lifecycle.CancelOnError())
	t.Cleanup(func() { owner.Close(nil); <-owner.Finished() })
	expected := netip.MustParseAddr("192.0.2.123")
	var resolver dnsx.Resolver
	for _, zone := range []string{suffix, strings.TrimPrefix(name, "answer.")} {
		if updateErr := resolver.Update(tag+zone, dnsx.Zone{Suffix: zone, OnLookup: func(q dnsx.Question) dnsx.Answer {
			if q.Name == "answer."+zone {
				if q.Type != dnsx.TypeA {
					return dnsx.Answer{}
				}
				return dnsx.Answer{Records: []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, Data: expected.AsSlice()}}}
			}
			return dnsx.Answer{Code: dnsx.RCodeNXDomain}
		}}); updateErr != nil {
			t.Fatal(updateErr)
		}
	}
	if _, err := dnsx.Start(dnsx.ServerConfig{Scope: owner, Addr: ap.Addr(), UDP: pc, TCP: ln, OnQuery: func(q []byte) ([]byte, bool) {
		if r, ok := resolver.Handle(q); ok {
			return r, true
		}
		r, err := system.Forward(ctx, q)
		return r, err == nil && r != nil
	}}); err != nil {
		t.Fatal(err)
	}
}
