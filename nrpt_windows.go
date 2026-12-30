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

const nrptLocal = `SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig`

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
func (s *nrptStore) run(ctx context.Context, u nrptUpdate) (others []nrptRule, err error) {
	rules, err := s.read(ctx)
	if err != nil {
		return nil, err
	}
	want := nrptRule{Comment: "dnsx:" + u.tag, Namespace: u.names, NameServers: []string{u.server}}
	var obsolete []nrptRule
	found := false
	for _, r := range rules {
		if r.Comment != want.Comment {
			others = append(others, r)
			continue
		}
		if !found && len(u.names) > 0 && slices.Equal(r.NameServers, want.NameServers) {
			names := slices.Clone(r.Namespace)
			slices.Sort(names)
			if slices.Equal(names, want.Namespace) {
				found = true
				continue
			}
		}
		obsolete = append(obsolete, r)
	}
	if err = ctx.Err(); err != nil {
		return nil, err
	}
	defer func() {
		if s.dirty {
			refreshErr := s.refresh()
			s.dirty = refreshErr != nil
			err = errors.Join(err, refreshErr)
		}
	}()
	if len(u.names) > 0 && !found {
		if err = s.add(want); err != nil {
			return nil, err
		}
		s.dirty = true
	}
	for _, old := range obsolete {
		if err = s.remove(old); err != nil {
			return nil, err
		}
		s.dirty = true
	}
	return others, nil
}

func readNRPT(ctx context.Context) ([]nrptRule, error) {
	store, err := registry.OpenKey(registry.LOCAL_MACHINE, nrptLocal, registry.READ)
	if errors.Is(err, registry.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = store.Close() }()
	names, err := store.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	var rules []nrptRule
	for _, name := range names {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		k, e := registry.OpenKey(store, name, registry.QUERY_VALUE)
		if errors.Is(e, registry.ErrNotExist) || errors.Is(e, windows.ERROR_KEY_DELETED) {
			continue
		}
		if e != nil {
			return nil, e
		}
		r := nrptRule{Name: name}
		r.Comment, _, e = k.GetStringValue("Comment")
		if e != nil && !errors.Is(e, registry.ErrNotExist) && !errors.Is(e, registry.ErrUnexpectedType) && !errors.Is(e, windows.ERROR_KEY_DELETED) {
			_ = k.Close()
			return nil, e
		}
		r.Namespace, _, _ = k.GetStringsValue("Name")
		if options, _, _ := k.GetIntegerValue("ConfigOptions"); options == 8 {
			if server, _, e := k.GetStringValue("GenericDNSServers"); e == nil {
				r.NameServers = []string{server}
			}
		}
		_ = k.Close()
		rules = append(rules, r)
	}
	return rules, nil
}

var regCreateKeyEx = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// registry.CreateKey always creates a persistent key. A volatile rule must
// disappear on reboot even if the instance never starts again.
func addNRPT(r nrptRule) error {
	store, _, err := registry.CreateKey(registry.LOCAL_MACHINE, nrptLocal, registry.CREATE_SUB_KEY|registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	name := id.String()
	path, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	var key registry.Key
	var disposition uint32
	const volatile = 1 // REG_OPTION_VOLATILE
	status, _, _ := regCreateKeyEx.Call(uintptr(store), uintptr(unsafe.Pointer(path)), 0, 0, volatile, registry.SET_VALUE, 0, uintptr(unsafe.Pointer(&key)), uintptr(unsafe.Pointer(&disposition)))
	if status != 0 {
		return syscall.Errno(status)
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
		return err
	}
	if err := k.SetStringsValue("Name", r.Namespace); err != nil {
		return err
	}
	if err := k.SetStringValue("GenericDNSServers", r.NameServers[0]); err != nil {
		return err
	}
	if err := k.SetDWordValue("Version", 2); err != nil {
		return err
	}
	return k.SetDWordValue("ConfigOptions", 8)
}

func removeNRPT(r nrptRule) error {
	path := nrptLocal + `\` + r.Name
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = key.Close() }()
	comment, _, err := key.GetStringValue("Comment")
	if err != nil || comment != r.Comment {
		return err
	}
	err = registry.DeleteKey(registry.LOCAL_MACHINE, path)
	if errors.Is(err, registry.ErrNotExist) {
		return nil
	}
	return err
}

var flushDNS = windows.NewLazySystemDLL("dnsapi.dll").NewProc("DnsFlushResolverCache")

func refreshNRPT() error {
	manager, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(manager) }()
	name, err := windows.UTF16PtrFromString("Dnscache")
	if err != nil {
		return err
	}
	service, err := windows.OpenService(manager, name, windows.SERVICE_PAUSE_CONTINUE)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseServiceHandle(service) }()
	var status windows.SERVICE_STATUS
	if err = windows.ControlService(service, windows.SERVICE_CONTROL_PARAMCHANGE, &status); err != nil {
		return fmt.Errorf("notify Dnscache: %w", err)
	}
	if err = flushDNS.Find(); err != nil {
		return err
	}
	if ok, _, e := flushDNS.Call(); ok == 0 {
		return fmt.Errorf("flush DNS cache: %w", e)
	}
	return nil
}
