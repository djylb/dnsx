package dnsx_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"reflect"
	"slices"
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
	system := dnsx.NewNRPTTestSystem(instance, func() bool { return policy }, fake.read, fake.add, fake.remove, fake.refresh)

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
		t.Fatal("Install under GPO modified local rules")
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
		if !errors.Is(err, fs.ErrPermission) || !strings.Contains(err.Error(), "injected "+failure+" failure") || fake.fail != "" {
			t.Fatalf("Install with failed %s = %v", failure, err)
		}
		if fake.calls != calls+2 {
			t.Fatalf("failed %s should run an install and a rollback, got %d commands", failure, fake.calls-calls)
		}
		fake.checkRules(want)
	}
}

type testNRPTRule = dnsx.NRPTTestRule

type testNRPT struct {
	t             *testing.T
	fail          string
	rules         []testNRPTRule
	calls         int
	notifications int
}

func (f *testNRPT) checkRules(want []testNRPTRule) {
	f.t.Helper()
	if !reflect.DeepEqual(f.rules, want) {
		f.t.Fatalf("NRPT rules = %+v, want %+v", f.rules, want)
	}
}

func (f *testNRPT) read(ctx context.Context) ([]testNRPTRule, error) {
	f.calls++
	return slices.Clone(f.rules), ctx.Err()
}

func (f *testNRPT) add(rule testNRPTRule) error {
	if f.fail == "add" {
		f.fail = ""
		return fmt.Errorf("injected add failure: %w", fs.ErrPermission)
	}
	rule.Name = fmt.Sprintf("added-%d", f.calls)
	f.rules = append(slices.Clone(f.rules), rule)
	return nil
}

func (f *testNRPT) remove(rule testNRPTRule) error {
	if f.fail == "remove" {
		f.fail = ""
		return fmt.Errorf("injected remove failure: %w", fs.ErrPermission)
	}
	f.rules = slices.DeleteFunc(slices.Clone(f.rules), func(r testNRPTRule) bool { return r.Name == rule.Name })
	return nil
}

func (f *testNRPT) refresh() error {
	f.notifications++
	if f.fail == "refresh" {
		f.fail = ""
		return fmt.Errorf("injected refresh failure: %w", fs.ErrPermission)
	}
	return nil
}

// A failed notification must not release the claim. Even when deletion
// succeeded, the next Close must still notify the resolver.
func TestNRPTCloseNotification(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	fake := testNRPT{t: t}
	system := dnsx.NewNRPTTestSystem("notification", func() bool { return false }, fake.read, fake.add, fake.remove, fake.refresh)
	if _, err := system.Open(ctx, netip.MustParseAddr("127.100.0.4")); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := system.Close(ctx); err != nil {
			t.Error(err)
		}
	})
	if _, err := system.Install(ctx, dnsx.InstallOptions{Suffixes: []string{"notify.example"}}); err != nil {
		t.Fatal(err)
	}
	fake.fail = "refresh"
	if err := system.Close(ctx); !errors.Is(err, fs.ErrPermission) || len(fake.rules) != 0 {
		t.Fatal("notification failure lost", err)
	}
	if err := system.Sweep(ctx); !errors.Is(err, dnsx.ErrOpen) {
		t.Fatal("claim released", err)
	}
	if err := system.Close(ctx); err != nil || fake.notifications != 3 {
		t.Fatal("pending notification lost", err, fake.notifications)
	}
}
