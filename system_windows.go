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
	tag       string
	lo        netip.Addr
	hasPolicy func() bool
	run       func(context.Context, string) ([]byte, error)
}

func newSystemDNS(c SystemConfig) (systemDriver, error) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	tag, _ := instanceTag(c.Instance)
	return &windowsDNS{tag: tag, hasPolicy: policyRules, run: runNRPT}, nil
}

func (w *windowsDNS) Sweep(ctx context.Context) error { return w.Install(ctx, nil) }

func (w *windowsDNS) Open(_ context.Context, lo netip.Addr) (netip.Addr, error) {
	w.lo = lo
	return lo, nil
}

func (w *windowsDNS) Install(ctx context.Context, suffixes []string) error {
	if len(suffixes) > 0 && w.hasPolicy() {
		return &systemInstallUnchanged{errPolicyOverride}
	}
	var script strings.Builder
	fmt.Fprintf(&script, `$ErrorActionPreference='Stop'; $owned=@(Get-DnsClientNrptRule | Where-Object Comment -eq 'dnsx:%s'); `, w.tag)
	if len(suffixes) > 0 {
		names := make([]string, 0, len(suffixes))
		for _, s := range suffixes {
			if !validName(s) {
				return errors.New("invalid NRPT namespace")
			}
			names = append(names, "'."+s+"'")
		}
		// Reuse an existing match on rollback. Publish a new rule before
		// retiring obsolete rules, so a failed add leaves them in place.
		fmt.Fprintf(&script, `$names=@(%s); $server='%s'; $ns=($names | Sort-Object) -join ','; `, strings.Join(names, ","), w.lo)
		script.WriteString(`$match=$owned | Where-Object { (($_.Namespace | Sort-Object) -join ',') -eq $ns -and ($_.NameServers -join ',') -eq $server } | Select-Object -First 1; `)
		fmt.Fprintf(&script, `if ($null -eq $match) { Add-DnsClientNrptRule -Namespace $names -NameServers $server -Comment 'dnsx:%s' } else { $owned=@($owned | Where-Object Name -ne $match.Name) }; `, w.tag)
	}
	script.WriteString(`foreach($rule in $owned) { Remove-DnsClientNrptRule -Name $rule.Name -Force }; if ($owned.Count -gt 0) { Clear-DnsClientCache }`)
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := w.run(ctx, script.String())
	if err != nil {
		return fmt.Errorf("NRPT update: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (w *windowsDNS) Close(ctx context.Context) error { return w.Sweep(ctx) }

func runNRPT(ctx context.Context, script string) ([]byte, error) {
	return exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
}

func policyRules() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicy, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadSubKeyNames(1)
	return err == nil && len(names) > 0
}
