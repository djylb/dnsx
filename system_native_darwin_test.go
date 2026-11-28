package dnsx

import (
	"context"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func nativeDNSReadback(t *testing.T, ctx context.Context, _, suffix string, addr netip.Addr) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("/etc/resolver", suffix))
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
