package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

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
	run       func(context.Context, nrptUpdate) ([]nrptRule, error)
	lo        netip.Addr
	tag       string
}

func newSystemDNS(c SystemConfig) (*System, error) {
	v := windows.RtlGetVersion()
	if err := nrptSupported(v.MajorVersion, v.MinorVersion); err != nil {
		return nil, err
	}
	store := &nrptStore{read: readNRPT, add: addNRPT, remove: removeNRPT, refresh: refreshNRPT}
	tag := instanceTag(c.Instance)
	return &System{driver: &windowsDNS{lookup: adapterRoutes, tag: tag, hasPolicy: policyRules, run: store.run, list: store.list}}, nil
}

// nrptSupported: local NRPT support starts with Windows 8
// and Server 2012 (6.2); on older releases nothing is swept or written.
func nrptSupported(major, minor uint32) error {
	if major > 6 || major == 6 && minor >= 2 {
		return nil
	}
	return fmt.Errorf("%w: NRPT needs Windows 8 or later, this is %d.%d", ErrUnsupportedOS, major, minor)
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
			_, err := w.run(ctx, nrptUpdate{tag: tag})
			return err
		}); err != nil {
			failures = append(failures, err)
		}
	}
	return errors.Join(failures...)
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
		update.names = names
		update.server = w.lo.String()
	}
	out, err := w.run(ctx, update)
	if err != nil || len(suffixes) == 0 {
		return nil, err
	}
	return nrptOverlaps(out, suffixes), nil
}

func nrptDomain(raw string) string {
	if raw == "." {
		return raw
	}
	return normalize(strings.TrimPrefix(raw, "."))
}

func nrptOverlaps(rules []nrptRule, suffixes []string) []Overlap {
	var report []Overlap
	for _, rule := range rules {
		for _, raw := range rule.Namespace {
			domain := nrptDomain(raw)
			if domain != "." && !validName(domain) {
				continue
			}
			for _, suffix := range suffixes {
				if suffix == "." || domain == suffix || strings.HasSuffix(domain, "."+suffix) {
					report = append(report, Overlap{Suffix: suffix, Other: rule.Name, Domain: domain})
				}
			}
		}
	}
	return report
}

func (w *windowsDNS) Close(ctx context.Context) error {
	_, err := w.Install(ctx, nil)
	return err
}

type nrptUpdate struct {
	names       []string
	tag, server string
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
