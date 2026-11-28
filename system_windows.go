//go:build windows

package dnsx

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

// NRPT keys (D110 §9): the local rules and the group policy's, which
// override the local ones when present.
const (
	nrptLocal  = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptPolicy = `SOFTWARE\Policies\Microsoft\windowsDNS NT\DNSClient\DnsPolicyConfig`
	// nrptGenericDNS is ConfigOptions 0x8: the rule names generic DNS
	// servers.
	nrptGenericDNS = 0x8
)

// errPolicyOverride is returned when group policy NRPT rules exist and override the local
// ones; the administrator has to push the rule by GPO.
var errPolicyOverride = errors.New("dnsx: NRPT rules from group policy override local rules")

type windowsDNS struct {
	tag string
	lo  netip.Addr
}

func newSystemDNS(instance string) (SystemDNS, error) {
	tag, _ := instanceTag(instance)
	return &windowsDNS{tag: tag}, nil
}

func (w *windowsDNS) mark() string { return "dnsx:" + w.tag }

// Sweep deletes the rules a previous run of this instance left.
func (w *windowsDNS) Sweep(context.Context) error { return w.remove() }

// Open takes the instance's loopback resolver address (no platform object
// is needed).
func (w *windowsDNS) Open(_ context.Context, lo netip.Addr) (netip.Addr, error) {
	w.lo = lo
	return lo, nil
}

// Install replaces this instance's rules by one per suffix.
func (w *windowsDNS) Install(_ context.Context, suffixes []string) error {
	if len(suffixes) > 0 && policyRules() {
		return errPolicyOverride
	}
	if err := w.remove(); err != nil {
		return err
	}
	for i, s := range suffixes {
		k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptLocal+`\dnsx-`+w.tag+"-"+strconv.Itoa(i), registry.SET_VALUE)
		if err != nil {
			return err
		}
		err = errors.Join(
			k.SetStringValue("Comment", w.mark()),
			k.SetStringsValue("Name", []string{"." + s}),
			k.SetStringValue("GenericDNSServers", w.lo.String()),
			k.SetDWordValue("ConfigOptions", nrptGenericDNS),
			k.SetDWordValue("Version", 2))
		_ = k.Close()
		if err != nil {
			return errors.Join(err, registry.DeleteKey(registry.LOCAL_MACHINE, nrptLocal+`\dnsx-`+w.tag+"-"+strconv.Itoa(i)))
		}
	}
	flush()
	return nil
}

// Close removes this instance's rules.
func (w *windowsDNS) Close(context.Context) error {
	err := w.remove()
	flush()
	return err
}

// remove deletes the rules marked as this instance's.
func (w *windowsDNS) remove() error {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal, registry.ENUMERATE_SUB_KEYS)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	names, err := k.ReadSubKeyNames(-1)
	_ = k.Close()
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		if !strings.HasPrefix(n, "dnsx-"+w.tag+"-") {
			continue
		}
		r, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal+`\`+n, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		c, _, err := r.GetStringValue("Comment")
		_ = r.Close()
		if err != nil || c != w.mark() {
			continue // not ours
		}
		errs = append(errs, registry.DeleteKey(registry.LOCAL_MACHINE, nrptLocal+`\`+n))
	}
	return errors.Join(errs...)
}

// policyRules reports whether group policy NRPT rules exist.
func policyRules() bool {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptPolicy, registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return false
	}
	defer func() { _ = k.Close() }()
	names, err := k.ReadSubKeyNames(1)
	return err == nil && len(names) > 0
}

var procFlush = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

// flush makes the DNS client drop its cache so the rules apply at once.
func flush() {
	if procFlush.Find() == nil {
		_, _, _ = procFlush.Call()
	}
}
