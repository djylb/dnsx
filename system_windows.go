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

var (
	errPolicyOverride = errors.New("NRPT rules from group policy override local rules")
	errNRPTNamespace  = errors.New("invalid NRPT namespace")
)

type windowsDNS struct {
	hasPolicy func() bool
	run       func(context.Context, nrptUpdate) ([]byte, error)
	lo        netip.Addr
	tag       string
}

func newSystemDNS(c SystemConfig) (*System, error) {
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	tag := instanceTag(c.Instance)
	return &System{driver: &windowsDNS{tag: tag, hasPolicy: policyRules, run: runNRPT}}, nil
}

func (w *windowsDNS) Sweep(ctx context.Context) error { return w.Install(ctx, nil) }

func (w *windowsDNS) Open(_ context.Context, lo netip.Addr) (netip.Addr, error) {
	w.lo = lo
	return lo, nil
}

func (w *windowsDNS) Install(ctx context.Context, suffixes []string) error {
	if len(suffixes) > 0 && w.hasPolicy() {
		return &systemInstallUnchangedError{errPolicyOverride}
	}
	update := nrptUpdate{tag: w.tag}
	if len(suffixes) > 0 {
		names := make([]string, 0, len(suffixes))
		for _, suffix := range suffixes {
			if !validName(suffix) {
				return errNRPTNamespace
			}
			names = append(names, "."+suffix)
		}
		update.names = strings.Join(names, ",")
		update.server = w.lo.String()
	}
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	out, err := w.run(ctx, update)
	if err != nil {
		return fmt.Errorf("NRPT update: %s: %w", strings.TrimSpace(string(out)), err)
	}
	return nil
}

func (w *windowsDNS) Close(ctx context.Context) error { return w.Sweep(ctx) }

type nrptUpdate struct {
	tag, names, server string
}

func (u nrptUpdate) environ() []string {
	return []string{
		"DNSX_NRPT_TAG=" + u.tag,
		"DNSX_NRPT_NAMES=" + u.names,
		"DNSX_NRPT_SERVER=" + u.server,
	}
}

// Reuse an existing match on rollback. Publish a new rule before retiring
// obsolete rules, so a failed add leaves them in place. Pass values separately
// from the script so PowerShell never interprets them as code.
const updateNRPTScript = `
$ErrorActionPreference='Stop'
$comment='dnsx:'+$env:DNSX_NRPT_TAG
$owned=@(Get-DnsClientNrptRule | Where-Object Comment -eq $comment)
if ($env:DNSX_NRPT_NAMES) {
    $names=$env:DNSX_NRPT_NAMES.Split(',')
    $server=$env:DNSX_NRPT_SERVER
    $ns=($names | Sort-Object) -join ','
    $match=$owned | Where-Object { (($_.Namespace | Sort-Object) -join ',') -eq $ns -and ($_.NameServers -join ',') -eq $server } | Select-Object -First 1
    if ($null -eq $match) {
        Add-DnsClientNrptRule -Namespace $names -NameServers $server -Comment $comment
    } else {
        $owned=@($owned | Where-Object Name -ne $match.Name)
    }
}
foreach ($rule in $owned) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
if ($owned.Count -gt 0) { Clear-DnsClientCache }
`

func runNRPT(ctx context.Context, update nrptUpdate) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", updateNRPTScript)
	cmd.Env = append(cmd.Environ(), update.environ()...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("run PowerShell: %w", err)
	}
	return out, nil
}

// policyRules reports whether group policy controls NRPT. The DNS client
// ignores every local rule while the policy key exists, even with no rules
// under it.
func policyRules() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicy, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}
