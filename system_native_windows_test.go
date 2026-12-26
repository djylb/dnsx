package dnsx_test

import (
	"context"
	"github.com/djylb/dnsx"
	"net/netip"
	"os/exec"
	"strings"
	"testing"
)

func nativeDNSReadback(ctx context.Context, t *testing.T, instance, suffix string, addr netip.Addr) {
	t.Helper()
	tag := dnsx.InstanceTag(instance)
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"@((Get-DnsClientNrptRule -ErrorAction Stop) | Where-Object Comment -eq ('dnsx:'+$env:DNSX_TEST_TAG)).Count")
	cmd.Env = append(cmd.Environ(), "DNSX_TEST_TAG="+tag)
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
	nativeLookup(ctx, t, "answer."+suffix)
}

func nativeLookup(ctx context.Context, t *testing.T, name string) {
	t.Helper()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
		"$ErrorActionPreference='Stop'; [System.Net.Dns]::GetHostAddresses($env:DNSX_TEST_HOST) | ForEach-Object { $_.IPAddressToString }")
	cmd.Env = append(cmd.Environ(), "DNSX_TEST_HOST="+name)
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "192.0.2.123") {
		t.Fatalf("native DNS query: %s (%v)", out, err)
	}
	t.Logf("NRPT owned rules = 1, system lookup = %s", strings.TrimSpace(string(out)))
}
