package dnsx_test

import (
	"context"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/djylb/dnsx"
)

func nativeDNSReadback(ctx context.Context, t *testing.T, instance, suffix string, addr netip.Addr) {
	t.Helper()
	data, err := fs.ReadFile(os.DirFS("/etc/resolver"), suffix)
	cmd := exec.CommandContext(ctx, "scutil")
	cmd.Stdin = strings.NewReader("list State:/Network/Service/dnsx-" + dnsx.InstanceTag(instance) + "/DNS\n")
	out, readErr := cmd.CombinedOutput()
	if readErr != nil || strings.Contains(string(out), dnsx.InstanceTag(instance)) != addr.IsValid() {
		t.Fatal("dynamic resolver mismatch", readErr)
	}
	if !addr.IsValid() {
		if !os.IsNotExist(err) {
			t.Fatalf("rule removal: %s (%v)", data, err)
		}
		if out, err = exec.CommandContext(ctx, "scutil", "--dns").CombinedOutput(); err != nil || strings.Contains(string(out), suffix) {
			t.Fatalf("resolver still in use: %s (%v)", out, err)
		}
		return
	}
	if err != nil || !strings.Contains(string(data), "nameserver "+addr.String()) {
		t.Fatalf("resolver file: %s (%v)", data, err)
	}
	nativeLookup(ctx, t, "answer."+suffix)
}

func nativeLookup(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "/usr/bin/dscacheutil", "-q", "host", "-a", "name", name)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "192.0.2.123") {
		t.Fatalf("native DNS query: %s (%v)", out, err)
	}
	t.Logf("system lookup = %s", strings.TrimSpace(string(out)))
}
