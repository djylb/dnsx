package dnsx

import (
	"context"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

func nativeDNSReadback(t *testing.T, ctx context.Context, instance, suffix string, addr netip.Addr) {
	t.Helper()
	tag, _ := instanceTag(instance)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"@((Get-DnsClientNrptRule -ErrorAction Stop) | Where-Object Comment -eq 'dnsx:"+tag+"').Count")
	out, err := cmd.CombinedOutput()
	want := "0"
	if addr.IsValid() {
		want = "1"
	}
	if err != nil || strings.TrimSpace(string(out)) != want {
		t.Fatalf("NRPT owned rules = %s, want %s: %v", out, want, err)
	}
	if !addr.IsValid() {
		return
	}
	cmd = exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; [System.Net.Dns]::GetHostAddresses('answer."+suffix+"') | ForEach-Object { $_.IPAddressToString }")
	out, err = cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "192.0.2.123") {
		t.Fatalf("native DNS query: %s (%v)", out, err)
	}
	t.Logf("NRPT owned rules = 1, system lookup = %s", strings.TrimSpace(string(out)))
}
