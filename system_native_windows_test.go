package dnsx_test

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/djylb/dnsx"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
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

// The rule for every name belongs to the whole system, so this test runs alone.
//
//nolint:paralleltest // see above
func TestWindowsNRPTLifetime(t *testing.T) {
	if os.Getenv("DNSX_PRIVILEGED_CI") != "1" {
		t.Skip("requires an elevated test host")
	}
	const instance = "nrpt-lifetime"
	const suffix = "lifetime.example"
	ctx := t.Context()
	system, err := dnsx.NewSystemDNS(dnsx.SystemConfig{Instance: instance})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := system.Open(ctx, netip.MustParseAddr("127.100.0.3"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if e := system.Close(ctx); e != nil {
			t.Error(e)
		}
	}()
	startNativeResolver(ctx, t, system, instance, suffix, rootName(suffix), netip.AddrPortFrom(addr, 53))
	if _, err = system.Install(ctx, dnsx.InstallOptions{Suffixes: []string{suffix, "."}}); err != nil {
		t.Fatal(err)
	}
	if err = persistentChild(nrptRuleKey(t, "dnsx:"+dnsx.InstanceTag(instance))); !errors.Is(err, windows.ERROR_CHILD_MUST_BE_VOLATILE) {
		t.Fatalf("creating persistent child: %v", err)
	}
	nativeLookup(ctx, t, "answer."+suffix)
	nativeLookup(ctx, t, rootName(suffix))
}

// nrptRuleKey finds the registry key of the rule with the comment.
func nrptRuleKey(t *testing.T, comment string) string {
	t.Helper()
	const path = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	store, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.READ)
	if err != nil {
		t.Fatal(err)
	}
	names, err := store.ReadSubKeyNames(-1)
	if err = errors.Join(err, store.Close()); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		rule, err := registry.OpenKey(registry.LOCAL_MACHINE, path+`\`+name, registry.READ)
		if err != nil {
			t.Fatal(err)
		}
		value, _, _ := rule.GetStringValue("Comment")
		if err = rule.Close(); err != nil {
			t.Fatal(err)
		}
		if value == comment {
			return path + `\` + name
		}
	}
	t.Fatalf("no rule %q", comment)
	return ""
}

// persistentChild creates a key that outlives the system session. Windows
// refuses that below one that does not.
func persistentChild(path string) error {
	const name = "LifetimeProbe"
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.CREATE_SUB_KEY)
	if err != nil {
		return fmt.Errorf("open rule: %w", err)
	}
	child, _, err := registry.CreateKey(key, name, registry.READ)
	if err == nil {
		err = errors.Join(child.Close(), registry.DeleteKey(key, name))
	}
	return errors.Join(err, key.Close())
}
