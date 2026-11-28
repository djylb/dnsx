package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"golang.org/x/sys/windows/registry"
)

const nrptPolicy = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

var errPolicyOverride = errors.New("NRPT rules from group policy override local rules")

type windowsDNS struct {
	tag string
	lo  netip.Addr
}

func newSystemDNS(c SystemConfig) (systemDriver, error) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	tag, _ := instanceTag(c.Instance)
	return &windowsDNS{tag: tag}, nil
}

func (w *windowsDNS) Sweep(ctx context.Context) error { return w.Install(ctx, nil) }

func (w *windowsDNS) Open(_ context.Context, lo netip.Addr) (netip.Addr, error) {
	w.lo = lo
	return lo, nil
}

func (w *windowsDNS) Install(ctx context.Context, suffixes []string) error {
	if len(suffixes) > 0 && policyRules() {
		return errPolicyOverride
	}
	var script strings.Builder
	// Get the previous rule names before installing the replacement. The
	// cmdlet allocates the native identifiers and publishes the rules.
	fmt.Fprintf(&script, `$ErrorActionPreference='Stop'; $owned=@(Get-DnsClientNrptRule | Where-Object Comment -eq 'dnsx:%s'); `, w.tag)
	if len(suffixes) > 0 {
		names := make([]string, 0, len(suffixes))
		for _, s := range suffixes {
			if !validName(s) {
				return errors.New("invalid NRPT namespace")
			}
			names = append(names, "'."+s+"'")
		}
		fmt.Fprintf(&script, `Add-DnsClientNrptRule -Namespace @(%s) -NameServers '%s' -Comment 'dnsx:%s'; `, strings.Join(names, ","), w.lo, w.tag)
	}
	script.WriteString(`foreach($rule in $owned) { Remove-DnsClientNrptRule -Name $rule.Name -Force }; if ($owned.Count -gt 0) { Clear-DnsClientCache }`)
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script.String()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("NRPT update: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (w *windowsDNS) Close(ctx context.Context) error { return w.Sweep(ctx) }

func policyRules() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicy, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadSubKeyNames(1)
	return err == nil && len(names) > 0
}
