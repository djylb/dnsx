//go:build linux

package dnsx_test

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/djylb/dnsx"
)

// fakeProc builds a procfs root: self's netns and the processes given as
// pid -> {comm, netns}.
func fakeProc(t *testing.T, self string, procs map[string][2]string) string {
	t.Helper()
	root := t.TempDir()
	mk := func(dir, comm, ns string) {
		if err := os.MkdirAll(filepath.Join(root, dir, "ns"), 0o750); err != nil {
			t.Fatal(err)
		}
		if comm != "" {
			if err := os.WriteFile(filepath.Join(root, dir, "comm"), []byte(comm+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if ns != "" {
			if err := os.Symlink(ns, filepath.Join(root, dir, "ns", "net")); err != nil {
				t.Fatal(err)
			}
		}
	}
	mk("self", "app", self)
	for pid, p := range procs {
		mk(pid, p[0], p[1])
	}
	return root
}

func TestResolvedHere(t *testing.T) {
	t.Parallel()
	const host, priv = "net:[4026531840]", "net:[4026532999]"
	for _, c := range []struct {
		name  string
		self  string
		procs map[string][2]string
		want  string // "" or a substring of the reason
	}{
		{"same namespace", host, map[string][2]string{"1": {"systemd", host}, "412": {dnsx.ResolvedComm, host}}, ""},
		{"private namespace", priv, map[string][2]string{"412": {dnsx.ResolvedComm, host}}, "another network namespace"},
		{"not running", host, map[string][2]string{"1": {"systemd", host}}, "not running"},
		{"unreadable namespace", host, map[string][2]string{"412": {dnsx.ResolvedComm, ""}}, "unknown"},
		{"one of two instances here", priv, map[string][2]string{"412": {dnsx.ResolvedComm, host}, "977": {dnsx.ResolvedComm, priv}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			got := dnsx.ResolvedHere(fakeProc(t, c.self, c.procs))
			if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
				t.Fatalf("resolvedHere = %q, want %q", got, c.want)
			}
		})
	}
}

func TestNewLinuxNaming(t *testing.T) {
	t.Parallel()
	a, addr, owned := dnsx.LinuxLinkInfo("/var/lib/app/a")
	b, _, _ := dnsx.LinuxLinkInfo("/var/lib/app/b")
	if !strings.HasPrefix(a, "dx") || len(a) > 15 {
		t.Fatalf("link name %q: want dx<tag> within IFNAMSIZ-1", a)
	}
	if a == b {
		t.Fatalf("two instances share link %q", a)
	}
	if again, againAddr, _ := dnsx.LinuxLinkInfo("/var/lib/app/a"); again != a || againAddr != addr {
		t.Fatalf("not stable: %v/%v vs %v/%v", again, againAddr, a, addr)
	}
	checkLinuxLinkAddress(t, addr)
	if owned {
		t.Fatal("a new adapter owns no link yet")
	}
}

func checkLinuxLinkAddress(t *testing.T, addr netip.Addr) {
	t.Helper()
	if p := addr.As4(); p[0] != 169 || p[1] != 254 || p[2] != 53 || p[3] == 0 || p[3] == 255 {
		t.Fatalf("resolver address %v outside 169.254.53.1-254", addr)
	}
}
