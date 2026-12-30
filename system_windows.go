package dnsx

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"os/exec"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const nrptPolicy = `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig`

var (
	errPolicyOverride = errors.New("NRPT rules from group policy override local rules")
	errNRPTNamespace  = errors.New("invalid NRPT namespace")
)

type windowsDNS struct {
	lookup    func(context.Context) ([]dnsRoute, error)
	list      func(context.Context) ([]string, error)
	hasPolicy func() bool
	run       func(context.Context, nrptUpdate) ([]byte, error)
	lo        netip.Addr
	tag       string
	// timeout bounds each NRPT update; zero leaves only the caller's context.
	timeout time.Duration
}

func newSystemDNS(c SystemConfig) (*System, error) {
	v := windows.RtlGetVersion()
	if err := nrptSupported(v.MajorVersion, v.MinorVersion); err != nil {
		return nil, err
	}
	if _, err := exec.LookPath("powershell.exe"); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	tag := instanceTag(c.Instance)
	return &System{driver: &windowsDNS{lookup: adapterRoutes, tag: tag, hasPolicy: policyRules, run: runNRPT, list: listNRPT, timeout: commandTimeout}}, nil
}

// nrptSupported: the NRPT cmdlets (DnsClient module) come with Windows 8
// and Server 2012 (6.2); on older releases nothing is swept or written.
func nrptSupported(major, minor uint32) error {
	if major > 6 || major == 6 && minor >= 2 {
		return nil
	}
	return fmt.Errorf("%w: NRPT (Add-DnsClientNrptRule) needs Windows 8 or later, this is %d.%d", ErrUnsupportedOS, major, minor)
}

func (w *windowsDNS) sweep(ctx context.Context, reap reapFunc) error {
	tags, err := w.list(ctx)
	if err != nil {
		return err
	}
	var failures []error
	for _, tag := range tags {
		if err := ctx.Err(); err != nil {
			return errors.Join(append(failures, err)...)
		}
		if err := reap(tag, func() error {
			_, err := w.update(ctx, nrptUpdate{tag: tag})
			return err
		}); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
}

func listNRPT(ctx context.Context) ([]string, error) {
	const script = `
$ErrorActionPreference='Stop'
Get-DnsClientNrptRule | Where-Object { $_.Comment -cmatch '\Adnsx:[0-9a-f]{10}\z' } |
    ForEach-Object { $_.Comment.Substring(5) } | Sort-Object -Unique
`
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("list NRPT rules: %s: %w", strings.TrimSpace(consoleText([]byte(stderr.String()), consoleCP())), err)
	}
	return strings.Fields(string(out)), nil
}

func (w *windowsDNS) Open(_ context.Context, lo netip.Addr) (netip.Addr, error) {
	w.lo = lo
	return lo, nil
}

func (w *windowsDNS) Install(ctx context.Context, suffixes []string) ([]Overlap, error) {
	if len(suffixes) > 0 && w.hasPolicy() {
		return nil, &systemInstallUnchangedError{errPolicyOverride}
	}
	update := nrptUpdate{tag: w.tag}
	if len(suffixes) > 0 {
		names := make([]string, 0, len(suffixes))
		for _, suffix := range suffixes {
			if suffix == "." {
				names = append(names, suffix)
				continue
			}
			if !validName(suffix) {
				return nil, errNRPTNamespace
			}
			names = append(names, "."+suffix)
		}
		update.names = strings.Join(names, ",")
		update.server = w.lo.String()
	}
	out, err := w.update(ctx, update)
	if err != nil || len(suffixes) == 0 {
		return nil, err
	}
	return nrptOverlaps(consoleText(out, consoleCP()), suffixes), nil
}

func nrptDomain(raw string) string {
	if raw == "." {
		return raw
	}
	return normalize(strings.TrimPrefix(raw, "."))
}

func nrptOverlaps(text string, suffixes []string) []Overlap {
	var report []Overlap
	for row := range strings.SplitSeq(text, "\n") {
		name, raw, ok := strings.Cut(strings.TrimSpace(row), "\t")
		if !ok || name == "" {
			continue
		}
		domain := nrptDomain(raw)
		if domain != "." && !validName(domain) {
			continue
		}
		for _, suffix := range suffixes {
			if suffix == "." || domain == suffix || strings.HasSuffix(domain, "."+suffix) {
				report = append(report, Overlap{Suffix: suffix, Other: name, Domain: domain})
			}
		}
	}
	return report
}

func (w *windowsDNS) update(ctx context.Context, update nrptUpdate) ([]byte, error) {
	if w.timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, w.timeout)
		defer cancel()
	}
	out, err := w.run(ctx, update)
	if err != nil {
		return nil, fmt.Errorf("NRPT update: %s: %w", strings.TrimSpace(consoleText(out, consoleCP())), err)
	}
	return out, nil
}

func (w *windowsDNS) Close(ctx context.Context) error {
	_, err := w.Install(ctx, nil)
	return err
}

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

// Add-DnsClientNrptRule always creates a persistent key. Write its version 2
// generic DNS server rule in a volatile child of the local policy store.
const addNRPTScript = `
function Add-LocalRule([string[]]$Namespace, [string]$Server, [string]$Comment) {
    $store=[Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig')
    try {
        $id=[guid]::NewGuid().ToString('B')
        $key=$store.CreateSubKey($id, [Microsoft.Win32.RegistryKeyPermissionCheck]::Default, [Microsoft.Win32.RegistryOptions]::Volatile)
        try {
            try {
                $key.SetValue('Comment', $Comment)
                $key.SetValue('Name', $Namespace, [Microsoft.Win32.RegistryValueKind]::MultiString)
                $key.SetValue('GenericDNSServers', $Server)
                $key.SetValue('ConfigOptions', 8)
                $key.SetValue('Version', 2)
            } finally { $key.Dispose() }
        } catch {
            $store.DeleteSubKey($id)
            throw
        }
    } finally { $store.Dispose() }
}
`

// Reuse an existing match on rollback. Publish a new rule before retiring
// obsolete rules, so a failed add leaves them in place. Pass values separately
// from the script so PowerShell never interprets them as code.
const updateNRPTScript = `
$ErrorActionPreference='Stop'
$comment='dnsx:'+$env:DNSX_NRPT_TAG
$owned=@(Get-DnsClientNrptRule | Where-Object Comment -ceq $comment)
if ($env:DNSX_NRPT_NAMES) {
    $names=$env:DNSX_NRPT_NAMES.Split(',')
    $server=$env:DNSX_NRPT_SERVER
    $ns=($names | Sort-Object) -join ','
    $match=$owned | Where-Object { (($_.Namespace | Sort-Object) -join ',') -eq $ns -and ($_.NameServers -join ',') -eq $server } | Select-Object -First 1
    if ($null -eq $match) {
        Add-LocalRule -Namespace $names -Server $server -Comment $comment
    } else {
        $owned=@($owned | Where-Object Name -ne $match.Name)
    }
}
foreach ($rule in $owned) { Remove-DnsClientNrptRule -Name $rule.Name -Force }
if ($owned.Count -gt 0) { Clear-DnsClientCache }
if ($env:DNSX_NRPT_NAMES) {
    try {
        foreach ($rule in Get-DnsClientNrptRule) {
            if ($rule.Comment -ceq $comment) { continue }
            foreach ($domain in $rule.Namespace) {
                [Console]::WriteLine($rule.Name + [char]9 + $domain)
            }
        }
    } catch {
        # A failed diagnostic read must not undo the update.
    }
}
`

func runNRPT(ctx context.Context, update nrptUpdate) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-Command", addNRPTScript+updateNRPTScript)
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

// Code pages (winnls.h).
const (
	cpACP  = 0
	cpUTF8 = 65001
)

// consoleCP is the code page PowerShell writes its piped output in: the
// console's, else (no console, as in a service) the OEM code page.
func consoleCP() uint32 {
	if cp, err := windows.GetConsoleOutputCP(); err == nil && cp != 0 {
		return cp
	}
	oem := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetOEMCP")
	if oem.Find() != nil {
		return cpACP
	}
	cp, _, _ := oem.Call()
	if cp > math.MaxUint32 {
		return cpACP
	}
	return uint32(cp)
}

// consoleText decodes b from code page cp (UTF-8 as is); input that is
// too long or does not decode is returned unchanged.
func consoleText(b []byte, cp uint32) string {
	size := len(b)
	if size == 0 || cp == cpUTF8 {
		return string(b)
	}
	if size > math.MaxInt32 {
		return string(b)
	}
	nb := int32(size)
	n, err := windows.MultiByteToWideChar(cp, 0, &b[0], nb, nil, 0)
	if err != nil || n <= 0 {
		return string(b)
	}
	w := make([]uint16, n)
	if _, err = windows.MultiByteToWideChar(cp, 0, &b[0], nb, &w[0], n); err != nil {
		return string(b)
	}
	return string(utf16.Decode(w))
}
