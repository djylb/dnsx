package dnsx_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/djylb/dnsx"
)

const oldSuffix = "old.example"
const manualRule = "manual"
const oldNRPTNamespace = "." + oldSuffix

func TestWindowsNRPTLifecycle(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const instance = "nrpt-lifecycle"
	tag := dnsx.InstanceTag(instance)
	otherTag := dnsx.InstanceTag("another-instance")
	comment := "dnsx:" + tag
	loopback := netip.MustParseAddr("127.100.0.2")
	foreign := []testNRPTRule{
		{"other", "dnsx:" + otherTag, []string{".other.example"}, []string{"127.100.0.3"}},
		{"similar", comment + "-other", []string{oldNRPTNamespace}, []string{"192.0.2.1"}},
		{manualRule, "admin", []string{oldNRPTNamespace, ".sub.OLD.example.", ".notold.example", ".example"}, []string{"192.0.2.2"}},
	}
	stale := testNRPTRule{"stale", comment, []string{".stale.example"}, []string{loopback.String()}}
	staleRules := append(append([]testNRPTRule(nil), foreign...), stale)
	fake := testNRPT{t: t, rules: staleRules}
	policy := true
	system := dnsx.NewNRPTTestSystem(instance, func() bool { return policy }, fake.run)

	if err := system.Sweep(ctx); err != nil {
		t.Fatal(err)
	}
	fake.checkRules(foreign)
	if addr, err := system.Open(ctx, loopback); err != nil || addr != loopback {
		t.Fatalf("Open = %v, %v", addr, err)
	}
	install := func(suffixes ...string) error {
		report, err := system.Install(ctx, dnsx.InstallOptions{Suffixes: suffixes})
		if err == nil && slices.Contains(suffixes, oldSuffix) && !slices.Equal(report, []dnsx.Overlap{
			{Suffix: oldSuffix, Other: manualRule, Domain: oldSuffix},
			{Suffix: oldSuffix, Other: manualRule, Domain: "sub.old.example"},
			{Suffix: oldSuffix, Other: "similar", Domain: oldSuffix},
		}) {
			t.Fatalf("overlaps = %+v", report)
		}
		if err != nil {
			return fmt.Errorf("install: %w", err)
		}
		return nil
	}

	checkUntrackedNRPTRule(t, &fake, install, staleRules, foreign)

	policy = false
	want := replaceNRPTRule(t, &fake, install, foreign, comment, loopback.String())
	policy = true
	checkNRPTPolicy(t, &fake, install)
	fake.checkRules(want)
	policy = false

	checkFailedNRPTReplacement(t, &fake, install, want)
	t.Log("GPO and failed replacement preserved the previous rule and its native identifier")

	policy = true
	checkNRPTClose(ctx, t, system, &fake, foreign)
}

func replaceNRPTRule(t *testing.T, fake *testNRPT, install func(...string) error, foreign []testNRPTRule, comment, address string) []testNRPTRule {
	t.Helper()
	if err := install("stale.example"); err != nil {
		t.Fatal(err)
	}
	if err := install(oldSuffix, "extra.example"); err != nil {
		t.Fatal(err)
	}
	previous := testNRPTRule{fmt.Sprintf("added-%d", fake.calls), comment, []string{".extra.example", oldNRPTNamespace}, []string{address}}
	want := append(append([]testNRPTRule(nil), foreign...), previous)
	fake.checkRules(want)
	return want
}

func checkNRPTPolicy(t *testing.T, fake *testNRPT, install func(...string) error) {
	t.Helper()
	calls := fake.calls
	if err := install("blocked.example"); !errors.Is(err, dnsx.ErrPolicyOverride) {
		t.Fatalf("Install under GPO = %v", err)
	}
	if fake.calls != calls {
		t.Fatal("Install under GPO invoked PowerShell")
	}
}

func checkUntrackedNRPTRule(t *testing.T, fake *testNRPT, install func(...string) error, staleRules, foreign []testNRPTRule) {
	t.Helper()
	// Exercise a rule present in Windows before this System tracks any suffixes.
	fake.rules = staleRules
	checkNRPTPolicy(t, fake, install)
	fake.checkRules(staleRules)
	if err := install(); err != nil {
		t.Fatalf("explicit withdrawal under GPO: %v", err)
	}
	fake.checkRules(foreign)
	t.Log("GPO rejection preserved an untracked rule, and explicit withdrawal removed only the owned rule")
}

func checkNRPTClose(ctx context.Context, t *testing.T, system *dnsx.System, fake *testNRPT, foreign []testNRPTRule) {
	t.Helper()
	for range 2 {
		if err := system.Close(ctx); err != nil {
			t.Fatal(err)
		}
		fake.checkRules(foreign)
	}
	t.Log("sweep and repeated close removed only rules with this instance's comment")
}

func checkFailedNRPTReplacement(t *testing.T, fake *testNRPT, install func(...string) error, want []testNRPTRule) {
	t.Helper()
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
}

type testNRPTRule struct {
	Name        string   `json:"name"`
	Comment     string   `json:"comment"`
	Namespace   []string `json:"namespace"`
	NameServers []string `json:"nameServers"`
}

type testNRPT struct {
	t     *testing.T
	fail  string
	rules []testNRPTRule
	calls int
}

func (f *testNRPT) checkRules(want []testNRPTRule) {
	f.t.Helper()
	if !reflect.DeepEqual(f.rules, want) {
		f.t.Fatalf("NRPT rules = %+v, want %+v", f.rules, want)
	}
}

func (f *testNRPT) run(ctx context.Context, environ []string) ([]byte, error) {
	f.t.Helper()
	f.calls++
	state, err := json.Marshal(f.rules)
	if err != nil {
		f.t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", nrptFixture)
	cmd.Env = append(cmd.Environ(), environ...)
	cmd.Env = append(cmd.Env,
		"DNSX_FIXTURE_RULES="+string(state),
		"DNSX_FIXTURE_FAILURE="+f.fail,
		"DNSX_FIXTURE_CALLS="+strconv.Itoa(f.calls),
	)
	f.fail = ""
	out, err := cmd.Output()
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
	if err != nil {
		return output, fmt.Errorf("run PowerShell fixture: %w", err)
	}
	return output, nil
}

// Shadow every DNS cmdlet used by the production script and prevent autoloading.
const nrptFixture = `
$ErrorActionPreference='Stop'
$PSModuleAutoLoadingPreference='None'
Import-Module Microsoft.PowerShell.Utility
$rules=@((ConvertFrom-Json -InputObject $env:DNSX_FIXTURE_RULES) | ForEach-Object { $_ })
$failure=$env:DNSX_FIXTURE_FAILURE
function Get-DnsClientNrptRule { $rules }
function Add-DnsClientNrptRule([string[]]$Namespace, [string[]]$NameServers, [string]$Comment) {
    if ($failure -eq 'add') { throw 'injected add failure' }
    $script:rules += [pscustomobject]@{ Name=('added-'+$env:DNSX_FIXTURE_CALLS); Comment=$Comment; Namespace=$Namespace; NameServers=$NameServers }
}
function Remove-DnsClientNrptRule([string]$Name, [switch]$Force) {
    if ($failure -eq 'remove') { throw 'injected remove failure' }
    $script:rules=@($rules | Where-Object Name -ne $Name)
}
function Clear-DnsClientCache {}
try {
` + dnsx.NRPTUpdateScript + `
}
catch { $failed=$true; [Console]::WriteLine($_.Exception.Message) }
[Console]::WriteLine('rules:' + (ConvertTo-Json -InputObject @($rules) -Compress))
if ($failed) { exit 1 }
`
