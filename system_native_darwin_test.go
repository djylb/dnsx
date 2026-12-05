package dnsx_test

import (
	"context"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func nativeDNSReadback(ctx context.Context, t *testing.T, _, suffix string, addr netip.Addr) {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS("/etc/resolver"), suffix)
	if !addr.IsValid() {
		if !os.IsNotExist(err) {
			t.Fatalf("rule removal: %s (%v)", data, err)
		}
		return
	}
	if err != nil || !strings.Contains(string(data), "nameserver "+addr.String()) {
		t.Fatalf("resolver file: %s (%v)", data, err)
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", "answer."+suffix)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "192.0.2.123") {
		t.Fatalf("native DNS query: %s (%v)", out, err)
	}
	t.Logf("system lookup = %s", strings.TrimSpace(string(out)))
}
