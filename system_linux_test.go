//go:build linux

package dnsx

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeProc builds a procfs root: self's netns and the processes given as
// pid -> {comm, netns}.
func fakeProc(t *testing.T, self string, procs map[string][2]string) string {
	t.Helper()
	root := t.TempDir()
	mk := func(dir, comm, ns string) {
		if err := os.MkdirAll(filepath.Join(root, dir, "ns"), 0o755); err != nil {
			t.Fatal(err)
		}
		if comm != "" {
			if err := os.WriteFile(filepath.Join(root, dir, "comm"), []byte(comm+"\n"), 0o644); err != nil {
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
	const host, priv = "net:[4026531840]", "net:[4026532999]"
	for _, c := range []struct {
		name  string
		self  string
		procs map[string][2]string
		want  string // "" or a substring of the reason
	}{
		{"same namespace", host, map[string][2]string{"1": {"systemd", host}, "412": {resolvedComm, host}}, ""},
		{"private namespace", priv, map[string][2]string{"412": {resolvedComm, host}}, "another network namespace"},
		{"not running", host, map[string][2]string{"1": {"systemd", host}}, "not running"},
		{"unreadable namespace", host, map[string][2]string{"412": {resolvedComm, ""}}, "unknown"},
		{"one of two instances here", priv, map[string][2]string{"412": {resolvedComm, host}, "977": {resolvedComm, priv}}, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := resolvedHere(fakeProc(t, c.self, c.procs))
			if c.want == "" && got != "" || c.want != "" && !strings.Contains(got, c.want) {
				t.Fatalf("resolvedHere = %q, want %q", got, c.want)
			}
		})
	}
}

func TestNewLinuxNaming(t *testing.T) {
	a, b := newLinux("/var/lib/app/a"), newLinux("/var/lib/app/b")
	if !strings.HasPrefix(a.name, "dx") || len(a.name) > 15 {
		t.Fatalf("link name %q: want dx<tag> within IFNAMSIZ-1", a.name)
	}
	if a.name == b.name {
		t.Fatalf("two instances share link %q", a.name)
	}
	if again := newLinux("/var/lib/app/a"); again.name != a.name || again.addr != a.addr {
		t.Fatalf("not stable: %v/%v vs %v/%v", again.name, again.addr, a.name, a.addr)
	}
	if p := a.addr.As4(); p[0] != 169 || p[1] != 254 || p[2] != 53 || p[3] == 0 || p[3] == 255 {
		t.Fatalf("resolver address %v outside 169.254.53.1-254", a.addr)
	}
	if a.remove != nil {
		t.Fatal("a new adapter owns no link yet")
	}
}
