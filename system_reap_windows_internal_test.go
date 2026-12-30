//go:build windows

package dnsx

import (
	"context"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func TestNRPTReap(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{liveTag: true}
	var removed []string
	w := &windowsDNS{
		lookup: func(context.Context) ([]dnsRoute, error) { return nil, nil },
		tag:    ownTag,
		list: func(context.Context) ([]string, error) {
			return []string{ownTag, liveTag, deadTag, deadTag + "-other", "manual"}, nil
		},
		run: func(_ context.Context, update nrptUpdate) ([]nrptRule, error) {
			if !claims[update.tag] || len(update.names) != 0 || update.server != "" {
				t.Fatalf("unexpected update %+v with claims %v", update, claims)
			}
			removed = append(removed, update.tag)
			return nil, nil
		},
	}
	claims.sweep(t, w)
	if !slices.Equal(removed, []string{ownTag, deadTag}) {
		t.Fatalf("removed rules = %v", removed)
	}
}

func TestNRPTRootStops(t *testing.T) {
	t.Parallel()
	checkStops(t, func(step func()) (func(), func()) {
		var rules []string
		policy := false
		driver := func() *windowsDNS {
			return &windowsDNS{
				lookup: func(context.Context) ([]dnsRoute, error) { return nil, nil },
				tag:    ownTag, hasPolicy: func() bool { return policy },
				list: func(context.Context) ([]string, error) { return []string{ownTag}, nil },
				run: func(_ context.Context, u nrptUpdate) ([]nrptRule, error) {
					if u.tag != ownTag {
						t.Fatal(u)
					}
					names := strings.Join(u.names, ",")
					if names != "" {
						rules = append(rules, names)
						step()
					}
					rules = slices.DeleteFunc(rules, func(rule string) bool { return rule != names })
					step()
					return []nrptRule{{Name: "manual", Namespace: []string{".zone", "."}}}, nil
				},
			}
		}
		return func() {
				s := testSystem(driver())
				report := registerRoot(t, s)
				if !slices.Equal(rules, []string{".,.zone"}) || len(report) != 3 {
					t.Fatal(rules, report)
				}
				policy = true
				if _, err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"."}}); err == nil {
					t.Fatal("accepted policy override")
				}
				if err := s.Close(t.Context()); err != nil {
					t.Fatal(err)
				}
			}, func() {
				if err := testSystem(driver()).Sweep(t.Context()); err != nil || len(rules) != 0 {
					t.Fatal(rules, err)
				}
			}
	})
}

func TestAdapterRoutes(t *testing.T) {
	t.Parallel()
	fast, slow := dnsLinkAddress(2), dnsLinkAddress(3)
	routes := windowsRoutes([]adapterDNS{
		{name: "a", servers: []netip.Addr{netip.IPv6Loopback(), slow, unsetServers().Addr().Next()}, metric4: 20, metric6: 5},
		{name: "b", suffix: otherZone, servers: []netip.Addr{fast}, metric4: 10, metric6: 10},
	})
	if len(routes) != 3 || routes[0].servers[0].addr.Addr() != netip.IPv6Loopback() || len(routes[0].servers) != 1 ||
		routes[1].servers[0].addr.Addr() != fast || routes[2].servers[0].addr.Addr() != slow {
		t.Fatal(routes)
	}
	got := selectServers(routes, otherZone, netip.IPv6Loopback())
	if len(got) != 1 || got[0].link != "b" || got[0].addr.Addr() != fast {
		t.Fatal(got)
	}
}

// The addresses are the system's own; only the reading is under test.
func TestReadAdapterRoutes(t *testing.T) {
	t.Parallel()
	routes, err := adapterRoutes(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		for _, s := range r.servers {
			if s.link == "" || !s.addr.IsValid() {
				t.Fatal(routes)
			}
		}
	}
}

// The tag claim covers enumeration and withdrawal. Duplicate, incomplete,
// or reordered entries may outlive a process, but foreign entries must survive.
func TestNRPTStoreRecovery(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	const comment = "dnsx:" + ownTag
	live := nrptRule{Name: "live", Comment: "dnsx:" + liveTag}
	foreign := nrptRule{Name: "手动", Comment: comment + "-extra"}
	kept := nrptRule{Name: "first", Comment: comment, Namespace: []string{".z.example", ".a.example"}, NameServers: []string{"127.100.0.2"}}
	duplicate := kept
	duplicate.Name = "second"
	rules := []nrptRule{live, foreign, {Name: "incomplete", Comment: comment}, kept, duplicate}
	claims := fakeClaims{liveTag: true}
	changes := 0
	store := nrptStore{
		read: func(ctx context.Context) ([]nrptRule, error) { return slices.Clone(rules), ctx.Err() },
		add:  func(nrptRule) error { t.Fatal("replaced equivalent rule"); return nil },
		remove: func(r nrptRule) error {
			if !claims[ownTag] || r.Comment != comment {
				t.Fatalf("unexpected removal: %v", r)
			}
			rules = slices.DeleteFunc(rules, func(x nrptRule) bool { return x.Name == r.Name })
			return nil
		},
		refresh: func() error { changes++; return nil },
	}
	driver := &windowsDNS{tag: ownTag, list: store.list, run: store.run}
	claims[ownTag] = true
	update := nrptUpdate{tag: ownTag, names: []string{".a.example", ".z.example"}, server: "127.100.0.2"}
	for range 2 {
		if _, err := store.run(ctx, update); err != nil {
			t.Fatal(err)
		}
	}
	if len(rules) != 3 || rules[2].Name != kept.Name || changes != 1 {
		t.Fatal(rules, changes)
	}
	delete(claims, ownTag)
	for range 2 {
		claims.sweep(t, driver)
	}
	if len(rules) != 2 || rules[0].Name != live.Name || rules[1].Name != foreign.Name || changes != 2 {
		t.Fatal(rules, changes)
	}
}
