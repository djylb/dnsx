package dnsx

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/djylb/lifecycle"
)

const otherPort = 5300

func TestResolverFilePort(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	open := func() *System {
		s := testSystem(newResolverFiles(dir, resolverMarker+ownTag))
		if _, err := s.Open(t.Context(), resolverLoopback()); err != nil {
			t.Fatal(err)
		}
		return s
	}
	// The second adapter takes over the files of one that never closed.
	first, second := open(), open()
	for _, c := range []struct {
		system *System
		want   string
		port   uint16
	}{{first, "port 5300\n", otherPort}, {second, "port 5301\n", otherPort + 1}, {second, "", 0}} {
		if _, err := c.system.Install(t.Context(), InstallOptions{Suffixes: []string{otherZone}, Port: c.port}); err != nil {
			t.Fatal(err)
		}
		b, err := fs.ReadFile(os.DirFS(dir), otherZone)
		if want := resolverMarker + ownTag + "\nnameserver 127.0.0.1\n" + c.want; err != nil || string(b) != want {
			t.Fatalf("resolver file = %q, want %q (%v)", b, want, err)
		}
	}
	if err := second.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, otherZone)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
}

// portStore keeps the dictionary that the commands publish.
type portStore struct {
	entries map[string]string
	view    string
}

func (p *portStore) run(_ context.Context, in string) (string, error) {
	var out, entry strings.Builder
	for line := range strings.Lines(in) {
		f := strings.Fields(line)
		switch f[0] {
		case "list":
			for key := range p.entries {
				_, _ = fmt.Fprintf(&out, "  subKey [0] = %s\n", key)
			}
		case "d.add":
			_, _ = fmt.Fprintf(&entry, "  %s : %s\n", f[1], f[len(f)-1])
		case "add", "set":
			if f[0] == "add" && p.entries[f[1]] != "" {
				return "  Key already exists\n", nil
			}
			p.entries[f[1]] = entry.String()
		case "show":
			out.WriteString(p.entries[f[1]])
		case "remove":
			delete(p.entries, f[1])
		}
	}
	return out.String(), nil
}

func TestStorePort(t *testing.T) {
	t.Parallel()
	const key, peer = servicePrefix + ownTag + "/DNS", servicePrefix + liveTag + "/DNS"
	p := &portStore{entries: map[string]string{peer: "  DNSXOwner : " + liveTag + "\n  ServerPort : 5400\n"}}
	d := newResolverFiles(t.TempDir(), resolverMarker+ownTag)
	d.store = &dynamicStore{run: p.run, dns: func(context.Context) (string, error) { return p.view, nil }}
	s := testSystem(d)
	if _, err := s.Open(t.Context(), resolverLoopback()); err != nil {
		t.Fatal(err)
	}
	for _, port := range []uint16{otherPort, otherPort + 1} {
		// Its own entry and one of another instance would send a query round
		// in circles. Another resolver on the same address is an upstream.
		p.view = fmt.Sprintf("resolver #1\n nameserver[0] : 127.0.0.1\n port : %d\nresolver #2\n nameserver[0] : 127.0.0.1\n port : 5400\nresolver #3\n nameserver[0] : 127.0.0.1\n", port)
		if _, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"."}, Port: port}); err != nil {
			t.Fatal(err)
		}
		if got := p.entries[key]; !strings.Contains(got, fmt.Sprintf("ServerPort : %d\n", port)) {
			t.Fatalf("entry = %s", got)
		}
		q, err := NewQuery(Question{Name: otherZone, Type: TypeA})
		if err != nil {
			t.Fatal(err)
		}
		checkDials(t, s, q, upstream{addr: netip.AddrPortFrom(resolverLoopback(), dnsPort)})
	}
	if err := s.Close(t.Context()); err != nil || len(p.entries) != 1 {
		t.Fatal(p.entries, err)
	}
}

// portless stands for a system whose rules hold an address alone.
type portless struct{ *resolverFiles }

func (portless) forwarding() forwarding { return forwarding{} }

func TestPortlessInstall(t *testing.T) {
	t.Parallel()
	s := testSystem(portless{newResolverFiles(t.TempDir(), resolverMarker+ownTag)})
	if _, err := s.Open(t.Context(), resolverLoopback()); err != nil || s.SupportsPort() {
		t.Fatal(err)
	}
	if _, err := s.Install(t.Context(), InstallOptions{Port: otherPort}); !errors.Is(err, errSystemPort) || !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

type systemPortCase struct {
	driver systemDriver
	want   error
	ports  []uint16
	busy   []uint16
	tried  []uint16
	port   uint16
}

func TestListenSystemPorts(t *testing.T) {
	t.Parallel()
	pool, err := NewLoopbacks(LoopbackConfig[netip.Addr]{})
	if err != nil {
		t.Fatal(err)
	}
	files := func() *resolverFiles { return newResolverFiles(t.TempDir(), resolverMarker+ownTag) }
	for name, c := range map[string]systemPortCase{
		"next port":       {driver: files(), ports: []uint16{5300, 5301, 5302}, busy: []uint16{5300}, tried: []uint16{5300, 5301}},
		"all busy":        {driver: files(), ports: []uint16{5300, 5301}, busy: []uint16{5300, 5301}, tried: []uint16{5300, 5301}, want: ErrFixedLoopbackInUse},
		"fixed port":      {driver: files(), port: 5300, tried: []uint16{5300}},
		"portless":        {driver: portless{files()}, ports: []uint16{5300}, tried: []uint16{dnsPort}},
		"no adapter port": {driver: portless{files()}, port: 5300, ports: []uint16{5300, 5301}, tried: []uint16{dnsPort}},
		"same port":       {driver: files(), port: 5300, ports: []uint16{5300, 5301}, tried: []uint16{5300}},
		"unsupported":     {driver: portless{files()}, port: 5300, want: errSystemPort},
		"zero":            {driver: files(), ports: []uint16{0}, want: ErrInvalid},
	} {
		t.Run(name, func(t *testing.T) { t.Parallel(); listenSystemPorts(t, pool, c) })
	}
}

func listenSystemPorts(t *testing.T, pool *Loopbacks[netip.Addr], c systemPortCase) {
	t.Helper()
	sc := lifecycle.New(t.Context(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	s := testSystem(c.driver)
	var tried []uint16
	l, err := ListenLocal(ListenConfig[netip.Addr]{
		Scope: sc, System: s, Loopbacks: pool, Port: c.port, SystemPorts: c.ports,
		OnQuery: func([]byte) ([]byte, bool) { return nil, false },
		OnListen: func(ctx context.Context, ap netip.AddrPort) (net.PacketConn, net.Listener, error) {
			tried = append(tried, ap.Port())
			if slices.Contains(c.busy, ap.Port()) {
				return nil, nil, ErrAddressInUse
			}
			pc, err := new(net.ListenConfig).ListenPacket(ctx, "udp4", "127.0.0.1:0")
			if err != nil {
				return nil, nil, fmt.Errorf("listen: %w", err)
			}
			return pc, nil, nil
		},
	})
	if !errors.Is(err, c.want) || !slices.Equal(tried, c.tried) {
		t.Fatalf("tried %v, want %v: %v", tried, c.tried, err)
	}
	if c.want != nil {
		// A refusal leaves nothing open.
		if _, err := s.Open(t.Context(), resolverLoopback()); err != nil {
			t.Fatal(err)
		}
		return
	}
	if l.System == nil || l.Addr.Port() != tried[len(tried)-1] {
		t.Fatalf("listener %+v", l)
	}
}
