package dnsx

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"unicode/utf16"
)

func TestWindowsNRPTLifecycle(t *testing.T) {
	ctx := t.Context()
	const instance = "nrpt-lifecycle"
	tag, _ := instanceTag(instance)
	otherTag, _ := instanceTag("another-instance")
	comment := "dnsx:" + tag
	loopback := netip.MustParseAddr("127.100.0.2")
	foreign := []testNRPTRule{
		{"other", "dnsx:" + otherTag, []string{".other.example"}, []string{"127.100.0.3"}},
		{"similar", comment + "-other", []string{".old.example"}, []string{"192.0.2.1"}},
		{"manual", "admin", []string{".old.example"}, []string{"192.0.2.2"}},
	}
	stale := testNRPTRule{"stale", comment, []string{".stale.example"}, []string{loopback.String()}}
	staleRules := append(append([]testNRPTRule(nil), foreign...), stale)
	fake := testNRPT{t: t, rules: staleRules}
	system, err := NewSystemDNS(SystemConfig{Instance: instance})
	if err != nil {
		t.Fatal(err)
	}
	driver := system.driver.(*windowsDNS)
	policy := true
	driver.hasPolicy = func() bool { return policy }
	driver.run = fake.run

	if err := system.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	fake.checkRules(foreign)
	if addr, err := system.Open(ctx, loopback); err != nil || addr != loopback {
		t.Fatalf("Open = %v, %v", addr, err)
	}
	install := func(suffixes ...string) error {
		return system.Install(ctx, InstallOptions{Suffixes: suffixes})
	}
	checkPolicy := func() {
		t.Helper()
		calls := fake.calls
		if err := install("blocked.example"); !errors.Is(err, errPolicyOverride) {
			t.Fatalf("Install under GPO = %v", err)
		}
		if fake.calls != calls {
			t.Fatal("Install under GPO invoked PowerShell")
		}
	}
	// Exercise a rule present in Windows before this System tracks any suffixes.
	fake.rules = staleRules
	checkPolicy()
	fake.checkRules(staleRules)
	if err := install(); err != nil {
		t.Fatalf("explicit withdrawal under GPO: %v", err)
	}
	fake.checkRules(foreign)
	t.Log("GPO rejection preserved an untracked rule, and explicit withdrawal removed only the owned rule")

	policy = false
	if err := install("stale.example"); err != nil {
		t.Fatal(err)
	}
	if err := install("old.example", "extra.example"); err != nil {
		t.Fatal(err)
	}
	previous := testNRPTRule{fmt.Sprintf("added-%d", fake.calls), comment, []string{".extra.example", ".old.example"}, []string{loopback.String()}}
	want := append(append([]testNRPTRule(nil), foreign...), previous)
	fake.checkRules(want)
	policy = true
	checkPolicy()
	fake.checkRules(want)
	policy = false

	for _, failure := range []string{"add", "remove"} {
		fake.fail = failure
		calls := fake.calls
		err := install("replacement.example")
		if err == nil || !strings.Contains(err.Error(), "injected "+failure+" failure") || fake.fail != "" {
			t.Fatalf("Install with failed %s = %v", failure, err)
		}
		if fake.calls != calls+2 {
			t.Fatalf("failed %s should run an install and a rollback, got %d commands", failure, fake.calls-calls)
		}
		fake.checkRules(want)
	}
	t.Log("GPO and failed replacement preserved the previous rule and its native identifier")

	policy = true
	for range 2 {
		if err := system.Close(ctx); err != nil {
			t.Fatal(err)
		}
		fake.checkRules(foreign)
	}
	t.Log("sweep and repeated close removed only rules with this instance's comment")
}

type testNRPTRule struct {
	Name        string
	Comment     string
	Namespace   []string
	NameServers []string
}

type testNRPT struct {
	t     *testing.T
	rules []testNRPTRule
	calls int
	fail  string
}

func (f *testNRPT) checkRules(want []testNRPTRule) {
	f.t.Helper()
	if !reflect.DeepEqual(f.rules, want) {
		f.t.Fatalf("NRPT rules = %+v, want %+v", f.rules, want)
	}
}

func (f *testNRPT) run(ctx context.Context, script string) ([]byte, error) {
	f.t.Helper()
	f.calls++
	state, err := json.Marshal(f.rules)
	if err != nil {
		f.t.Fatal(err)
	}
	// Execute the production script with local functions shadowing every DNS
	// cmdlet it uses. Disable module autoloading so DNS cmdlets cannot load.
	fixture := fmt.Sprintf(`
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
Import-Module Microsoft.PowerShell.Utility
$rules=@((ConvertFrom-Json -InputObject '%s') | ForEach-Object { $_ })
$failure='%s'
function Get-DnsClientNrptRule { $rules }
function Add-DnsClientNrptRule([string[]]$Namespace, [string[]]$NameServers, [string]$Comment) {
    if ($failure -eq 'add') { throw 'injected add failure' }
    $script:rules += [pscustomobject]@{ Name='added-%d'; Comment=$Comment; Namespace=$Namespace; NameServers=$NameServers }
}
function Remove-DnsClientNrptRule([string]$Name, [switch]$Force) {
    if ($failure -eq 'remove') { throw 'injected remove failure' }
    $script:rules=@($rules | Where-Object Name -ne $Name)
}
function Clear-DnsClientCache {}
try { %s }
catch { $failed=$true; [Console]::WriteLine($_.Exception.Message) }
[Console]::WriteLine('rules:' + (ConvertTo-Json -InputObject @($rules) -Compress))
if ($failed) { exit 1 }
`, strings.ReplaceAll(string(state), "'", "''"), f.fail, f.calls, script)
	f.fail = ""
	var encoded []byte
	for _, unit := range utf16.Encode([]rune(fixture)) {
		encoded = binary.LittleEndian.AppendUint16(encoded, unit)
	}
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive",
		"-EncodedCommand", base64.StdEncoding.EncodeToString(encoded)).Output()
	output, encodedRules, ok := bytes.Cut(out, []byte("rules:"))
	if !ok {
		f.t.Fatalf("PowerShell substitute did not report rules: %s (%v)", out, err)
	}
	// Decode into fresh storage so assertions retain their original snapshots.
	var rules []testNRPTRule
	if decodeErr := json.Unmarshal(bytes.TrimSpace(encodedRules), &rules); decodeErr != nil {
		f.t.Fatalf("decoding PowerShell substitute rules: %v\n%s", decodeErr, out)
	}
	f.rules = rules
	return output, err
}
