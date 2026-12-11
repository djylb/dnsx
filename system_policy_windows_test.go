package dnsx_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/djylb/dnsx"
)

// An NRPT policy key without rules still makes the DNS client ignore local
// rules, so it counts as group policy. Not parallel: the key would disable
// the NRPT rules TestNativeSystemDNS checks.
//
//nolint:paralleltest // see above
func TestWindowsEmptyNRPTPolicy(t *testing.T) {
	if os.Getenv("DNSX_PRIVILEGED_CI") != "1" {
		t.Skip("requires an elevated test host")
	}
	const policy = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`
	if dnsx.PolicyRules() {
		t.Skip("the host already has an NRPT policy key")
	}
	// Create the missing keys and remove exactly those, deepest first.
	var created []string
	path := ""
	for part := range strings.SplitSeq(policy, `\`) {
		path = strings.TrimPrefix(path+`\`+part, `\`)
		k, existing, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
		if err != nil {
			t.Fatal(err)
		}
		_ = k.Close()
		if !existing {
			created = append(created, path)
		}
	}
	defer func() {
		for _, path := range slices.Backward(created) {
			if err := registry.DeleteKey(registry.LOCAL_MACHINE, path); err != nil {
				t.Errorf("remove %s: %v", path, err)
			}
		}
		if dnsx.PolicyRules() {
			t.Error("policy still detected after removal")
		}
	}()
	if !dnsx.PolicyRules() {
		t.Fatal("empty NRPT policy key not detected")
	}
}
