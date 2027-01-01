package dnsx_test

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"github.com/djylb/dnsx"
)

func nativeDNSReadback(ctx context.Context, t *testing.T, instance, suffix string, addr netip.Addr) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "resolvectl", "domain").CombinedOutput()
	if err != nil || strings.Contains(string(out), "dx"+dnsx.InstanceTag(instance)) != addr.IsValid() {
		t.Fatalf("link of the instance: %s (%v)", out, err)
	}
	if addr.IsValid() {
		nativeLookup(ctx, t, "answer."+suffix)
	}
}

func nativeLookup(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	out, err := exec.CommandContext(ctx, "getent", "ahostsv4", name).CombinedOutput()
	if err != nil || !strings.Contains(string(out), "192.0.2.123") {
		t.Fatalf("native DNS query: %s (%v)", out, err)
	}
	t.Logf("system lookup = %s", strings.TrimSpace(string(out)))
}
