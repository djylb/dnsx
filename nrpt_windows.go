package dnsx

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const (
	nrptLocal     = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`
	nrptVersion   = 2
	nrptConfigDNS = 8
)

type nrptRule struct {
	Name, Comment          string
	Namespace, NameServers []string
}

type nrptStore struct {
	read    func(context.Context) ([]nrptRule, error)
	add     func(nrptRule) error
	remove  func(nrptRule) error
	refresh func() error
	// Keep the notification pending across a failed Close or rollback.
	dirty bool
}

func (s *nrptStore) list(ctx context.Context) ([]string, error) {
	rules, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, r := range rules {
		if tag, ok := strings.CutPrefix(r.Comment, "dnsx:"); ok && validTag(tag) {
			tags = append(tags, tag)
		}
	}
	slices.Sort(tags)
	return slices.Compact(tags), nil
}

// The caller holds the tag claim. Read again under that claim, publish
// before retiring old rules, and reuse one matching rule during rollback.
func (s *nrptStore) run(ctx context.Context, u nrptUpdate) ([]nrptRule, error) {
	rules, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	want := nrptRule{Comment: "dnsx:" + u.tag, Namespace: u.names, NameServers: []string{u.server}}
	others, obsolete, found := partitionNRPTRules(rules, want)
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("update NRPT rules: %w", err)
	}
	applyErr := s.apply(want, obsolete, found)
	if applyErr != nil {
		others = nil
	}
	if s.dirty {
		refreshErr := s.refresh()
		s.dirty = refreshErr != nil
		return others, errors.Join(applyErr, refreshErr)
	}
	return others, applyErr
}

func (s *nrptStore) apply(want nrptRule, obsolete []nrptRule, found bool) error {
	if len(want.Namespace) > 0 && !found {
		if err := s.add(want); err != nil {
			return err
		}
		s.dirty = true
	}
	for _, old := range obsolete {
		if err := s.remove(old); err != nil {
			return err
		}
		s.dirty = true
	}
	return nil
}

func partitionNRPTRules(rules []nrptRule, want nrptRule) ([]nrptRule, []nrptRule, bool) {
	var others, obsolete []nrptRule
	found := false
	for _, r := range rules {
		if r.Comment != want.Comment {
			others = append(others, r)
			continue
		}
		if !found && len(want.Namespace) > 0 && slices.Equal(r.NameServers, want.NameServers) {
			names := slices.Clone(r.Namespace)
			slices.Sort(names)
			if slices.Equal(names, want.Namespace) {
				found = true
				continue
			}
		}
		obsolete = append(obsolete, r)
	}
	return others, obsolete, found
}

func readNRPT(ctx context.Context) ([]nrptRule, error) {
	store, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal, registry.READ)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open NRPT store: %w", err)
	}
	defer func() { _ = store.Close() }()
	names, err := store.ReadSubKeyNames(-1)
	if err != nil {
		return nil, fmt.Errorf("enumerate NRPT rules: %w", err)
	}
	var rules []nrptRule
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return nil, fmt.Errorf("read NRPT rules: %w", err)
		}
		k, e := registry.OpenKey(store, name, registry.QUERY_VALUE)
		if errors.Is(e, registry.ErrNotExist) || errors.Is(e, windows.ERROR_KEY_DELETED) {
			continue
		}
		if e != nil {
			return nil, fmt.Errorf("open NRPT rule %q: %w", name, e)
		}
		r, err := readNRPTRule(k, name)
		if err != nil {
			return nil, err
		}
		rules = append(rules, r)
	}
	return rules, nil
}

func readNRPTRule(k registry.Key, name string) (nrptRule, error) {
	defer func() { _ = k.Close() }()
	comment, _, e := k.GetStringValue("Comment")
	if e != nil && !errors.Is(e, registry.ErrNotExist) && !errors.Is(e, registry.ErrUnexpectedType) && !errors.Is(e, windows.ERROR_KEY_DELETED) {
		return nrptRule{}, fmt.Errorf("read comment for NRPT rule %q: %w", name, e)
	}
	r := nrptRule{Name: name, Comment: comment}
	r.Namespace, _, _ = k.GetStringsValue("Name")
	if options, _, _ := k.GetIntegerValue("ConfigOptions"); options == nrptConfigDNS {
		if server, _, e := k.GetStringValue("GenericDNSServers"); e == nil {
			r.NameServers = []string{server}
		}
	}
	return r, nil
}

var regCreateKeyEx = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW") //nolint:gochecknoglobals // cache the system DLL procedure for volatile key creation

// registry.CreateKey always creates a persistent key. A volatile rule must
// disappear on reboot even if the instance never starts again.
func addNRPT(r nrptRule) error {
	store, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptLocal, registry.CREATE_SUB_KEY|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return fmt.Errorf("create NRPT store: %w", err)
	}
	defer func() { _ = store.Close() }()
	id, err := windows.GenerateGUID()
	if err != nil {
		return fmt.Errorf("generate NRPT rule identifier: %w", err)
	}
	name := id.String()
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return fmt.Errorf("encode NRPT rule identifier: %w", err)
	}
	var key registry.Key
	var disposition uint32
	const volatile = 1 // REG_OPTION_VOLATILE

	status, _, _ := regCreateKeyEx.Call(uintptr(store), uintptr(unsafe.Pointer(path)), 0, 0, volatile, registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&disposition))) //nolint:gosec // RegCreateKeyExW requires UTF-16 input and output pointers
	if status != 0 {
		return fmt.Errorf("create volatile NRPT rule: %w", syscall.Errno(status))
	}
	if disposition != 1 {
		_ = key.Close()
		return windows.ERROR_ALREADY_EXISTS
	}
	err = writeNRPT(key, r)
	if err = errors.Join(err, key.Close()); err != nil {
		return errors.Join(err, registry.DeleteKey(store, name))
	}
	return nil
}

func writeNRPT(k registry.Key, r nrptRule) error {
	if err := k.SetStringValue("Comment", r.Comment); err != nil {
		return fmt.Errorf("set NRPT rule comment: %w", err)
	}
	if err := k.SetStringsValue("Name", r.Namespace); err != nil {
		return fmt.Errorf("set NRPT rule namespaces: %w", err)
	}
	if err := k.SetStringValue("GenericDNSServers", r.NameServers[0]); err != nil {
		return fmt.Errorf("set NRPT rule DNS server: %w", err)
	}
	if err := k.SetDWordValue("Version", nrptVersion); err != nil {
		return fmt.Errorf("set NRPT rule version: %w", err)
	}
	if err := k.SetDWordValue("ConfigOptions", nrptConfigDNS); err != nil {
		return fmt.Errorf("set NRPT rule options: %w", err)
	}
	return nil
}

func removeNRPT(r nrptRule) error {
	path := nrptLocal + `\` + r.Name
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("open NRPT rule %q for removal: %w", r.Name, err)
	}
	defer func() { _ = key.Close() }()
	comment, _, err := key.GetStringValue("Comment")
	if err != nil {
		return fmt.Errorf("read comment for NRPT rule %q before removal: %w", r.Name, err)
	}
	if comment != r.Comment {
		return nil
	}
	err = registry.DeleteKey(registry.LOCAL_MACHINE, path)
	if err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("delete NRPT rule %q: %w", r.Name, err)
	}
	return nil
}

var flushDNS = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache") //nolint:gochecknoglobals // cache the system DLL procedure for repeated resolver notifications

func refreshNRPT() error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("open Service Control Manager: %w", err)
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	name, err := windows.UTF16PtrFromString("Dnscache")
	if err != nil {
		return fmt.Errorf("encode DNS Client service name: %w", err)
	}
	service, err := windows.OpenService(manager, name, windows.SERVICE_PAUSE_CONTINUE)
	if err != nil {
		return fmt.Errorf("open DNS Client service: %w", err)
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	var status windows.SERVICE_STATUS
	if err = windows.ControlService(service, windows.SERVICE_CONTROL_PARAMCHANGE, &status); err != nil {
		return fmt.Errorf("notify Dnscache: %w", err)
	}
	if err = flushDNS.Find(); err != nil {
		return fmt.Errorf("resolve DnsFlushResolverCache: %w", err)
	}
	if ok, _, e := flushDNS.Call(); ok == 0 {
		return fmt.Errorf("flush DNS cache: %w", e)
	}
	return nil
}
