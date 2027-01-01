package dnsx_test

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/timeshim"
)

func wireQuery(t *testing.T, name string, typ dnsx.Type) []byte {
	t.Helper()
	q, err := dnsx.NewQuery(dnsx.Question{Name: name, Type: typ, ID: 7})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestWireAddressResponses(t *testing.T) {
	t.Parallel()
	raw := wireQuery(t, "WWW.Example.", dnsx.TypeAAAA)
	q, code, ok := dnsx.ParseQuery(raw)
	if !ok || code != dnsx.RCodeOK || q.Name != "www.example" {
		t.Fatalf("query %+v, %v, %v", q, code, ok)
	}
	raw[13] = 'x'
	ip := netip.MustParseAddr("2001:db8::1")
	records := make([]dnsx.Record, 50)
	for i := range records {
		records[i] = dnsx.Record{Name: q.Name, Type: dnsx.TypeAAAA, TTL: time.Duration(1<<63 - 1), Data: ip.AsSlice()}
	}
	small := dnsx.ReplyUDP(q, dnsx.RCodeOK, records)
	full := dnsx.Reply(q, dnsx.RCodeOK, records)
	if len(small) > 512 || small[2]&2 == 0 || full[2]&2 != 0 || binary.BigEndian.Uint16(full[6:]) != 50 {
		t.Fatalf("small=%d full=%d", len(small), len(full))
	}
	checkWireAnswer(t, small, full)
}

func TestBadQueriesAndEDNS(t *testing.T) {
	t.Parallel()
	q := wireQuery(t, "ok.test", dnsx.TypeA)
	for i := range q {
		_, code, ok := dnsx.ParseQuery(q[:i])
		if i < dnsx.HeaderLen && ok || i >= dnsx.HeaderLen && (!ok || code != dnsx.RCodeFormErr) {
			t.Fatalf("truncated at %d: %v %v", i, code, ok)
		}
	}
}

func TestQueryEDNS(t *testing.T) {
	t.Parallel()
	q := wireQuery(t, "ok.test", dnsx.TypeA)
	q[11] = 1
	q = append(q, 0, 0, 41, 0x05, 0xd0, 0, 0, 0, 0, 0, 0)
	x, code, ok := dnsx.ParseQuery(q)
	if !ok || code != dnsx.RCodeOK || dnsx.QueryUDPSize(x) != 1232 {
		t.Fatalf("EDNS: %+v %v %v", x, code, ok)
	}
	if r := dnsx.ReplyUDP(x, dnsx.RCodeOK, nil); binary.BigEndian.Uint16(r[10:]) != 1 {
		t.Fatal("reply lost the OPT record")
	}
	q[len(q)-5] = 1
	if x, code, _ := dnsx.ParseQuery(q); code != dnsx.RCodeBadVersion || dnsx.ReplyUDP(x, code, nil)[len(q)-6] != 1 {
		t.Fatalf("EDNS version mismatch %v", code)
	}
	if _, code, _ := dnsx.ParseQuery(q[:len(q)-1]); code != dnsx.RCodeFormErr {
		t.Fatalf("short EDNS: %v", code)
	}
}

func TestZonesPrecedenceAndRemoval(t *testing.T) {
	t.Parallel()
	r := new(dnsx.Resolver)
	ip := netip.MustParseAddr("127.0.0.1")
	for _, c := range []struct {
		id, suffix string
		code       dnsx.RCode
	}{
		{"first", "Example.", dnsx.RCodeOK}, {"second", "example", dnsx.RCodeRefused}, {"nested", "sub.example", dnsx.RCodeNXDomain},
	} {
		if err := r.Update(c.id, dnsx.Zone{Suffix: c.suffix, OnLookup: func(q dnsx.Question) dnsx.Answer {
			return dnsx.Answer{Code: c.code, Records: []dnsx.Record{{Name: q.Name, Type: dnsx.TypeA, TTL: time.Minute, Data: ip.AsSlice()}}}
		}}); err != nil {
			t.Fatal(err)
		}
	}
	if r.Owner("EXAMPLE") != "first" || !slices.Equal(r.Suffixes(), []string{"example", "sub.example"}) {
		t.Fatal("zone precedence")
	}
	check := func(name string, code dnsx.RCode) {
		t.Helper()
		resp, ok := r.Handle(wireQuery(t, name, dnsx.TypeA))
		if !ok || dnsx.RCode(resp[3]&15) != code {
			t.Fatalf("%s -> %x, %v", name, resp, ok)
		}
	}
	check("www.example", dnsx.RCodeOK)
	check("www.sub.example", dnsx.RCodeNXDomain)
	if err := r.Update("first", dnsx.Zone{}); err != nil {
		t.Fatal(err)
	}
	check("www.example", dnsx.RCodeRefused)
	if _, ok := r.Handle(wireQuery(t, "notexample", dnsx.TypeA)); ok {
		t.Fatal("matched a partial label")
	}
}

type testLeaseKey uint16

func (k testLeaseKey) AppendBinary(dst []byte) ([]byte, error) {
	return binary.BigEndian.AppendUint16(dst, uint16(k)), nil
}

func TestLoopbackLeaseHoldAndReload(t *testing.T) {
	t.Parallel()
	clock := timeshim.NewFake(time.Unix(1, 0))
	var saved dnsx.LoopbackSnapshot[testLeaseKey]
	c := dnsx.LoopbackConfig[testLeaseKey]{Prefix: netip.MustParsePrefix("127.100.0.0/30"), Clock: clock, Hold: time.Minute, OnChange: func(in dnsx.LoopbackSnapshot[testLeaseKey]) { saved = in }}
	l, err := dnsx.NewLoopbacks(c)
	if err != nil {
		t.Fatal(err)
	}
	first := testLeaseKey(1)
	a, err := l.Assign(first)
	if err != nil {
		t.Fatal(err)
	}
	l.Keep(nil)
	c.Initial = saved
	r, err := dnsx.NewLoopbacks(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Resolver(); !errors.Is(err, dnsx.ErrPoolExhausted) {
		t.Fatalf("held address %v", err)
	}
	clock.Advance(time.Minute)
	if b, err := r.Resolver(); err != nil || a != b {
		t.Fatalf("reclaimed %s %v", b, err)
	}
	c.Initial.Leases = append(c.Initial.Leases, c.Initial.Leases...)
	if _, err := dnsx.NewLoopbacks(c); !errors.Is(err, dnsx.ErrInvalid) {
		t.Fatal(err)
	}
}

func TestResolverFilesConflict(t *testing.T) {
	t.Parallel()
	const foreignSuffix = "z.test"
	dir := t.TempDir()
	s := dnsx.NewResolverFilesSystem(dir, "# owner\n")
	lo := netip.MustParseAddr("127.0.0.1")
	if _, err := s.Open(t.Context(), lo); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, foreignSuffix)
	if err := os.WriteFile(foreign, []byte("nameserver 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Install(t.Context(), dnsx.InstallOptions{Suffixes: []string{"old.test"}}); err != nil {
		t.Fatal(err)
	}
	report, err := s.Install(t.Context(), dnsx.InstallOptions{Suffixes: []string{"new.test", foreignSuffix}})
	if err != nil || len(report) != 1 || report[0] != (dnsx.Overlap{Suffix: foreignSuffix, Other: foreign, Domain: foreignSuffix, Held: true}) {
		t.Fatal(report, err)
	}
	if files := fileNames(t, dir); !slices.Equal(files, []string{"new.test", foreignSuffix}) {
		t.Fatal(files)
	}
	checkResolverFilesCleanup(t, s, dir, foreignSuffix)
}

func fileNames(t *testing.T, dir string) []string {
	t.Helper()
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	names := make([]string, len(files))
	for i, f := range files {
		names[i] = f.Name()
	}
	return names
}

func checkResolverFilesCleanup(t *testing.T, s *dnsx.System, dir, foreignSuffix string) {
	t.Helper()
	if _, err := s.Install(t.Context(), dnsx.InstallOptions{Suffixes: []string{"../outside"}}); !errors.Is(err, dnsx.ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != foreignSuffix {
		t.Fatalf("remaining %v, %v", files, err)
	}
}

func TestLoopbackBusyAndReconsidered(t *testing.T) {
	t.Parallel()
	l, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[testLeaseKey]{Prefix: netip.MustParsePrefix("127.100.0.0/30")})
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Resolver()
	if err != nil {
		t.Fatal(err)
	}
	l.Busy(a)
	if _, err := l.Resolver(); !errors.Is(err, dnsx.ErrPoolExhausted) {
		t.Fatalf("busy pool: %v", err)
	}
	l.ReconsiderBusy([]netip.Addr{a})
	if got, err := l.Resolver(); err != nil || a != got {
		t.Fatalf("reconsidered %s: %v", got, err)
	}
}

func TestLimitUDPClampsEDNSAdvertisement(t *testing.T) {
	t.Parallel()
	q := wireQuery(t, "edns.test", dnsx.TypeA)
	q[11] = 1
	q = append(q, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0) // OPT advertises 4096 bytes
	if got := dnsx.LimitUDP(q, make([]byte, 1232)); len(got) != 1232 {
		t.Fatalf("1232-byte reply became %d bytes", len(got))
	}
	got := dnsx.LimitUDP(q, make([]byte, 1233))
	if len(got) >= 1232 || got[2]&2 == 0 {
		t.Fatalf("oversized reply length %d, flags %x", len(got), got[2:4])
	}
}

func TestLoopbackResolverAndZeroKey(t *testing.T) {
	t.Parallel()
	var snapshot dnsx.LoopbackSnapshot[testLeaseKey]
	clock := timeshim.NewFake(time.Unix(1, 0))
	c := dnsx.LoopbackConfig[testLeaseKey]{
		Clock: clock, Prefix: netip.MustParsePrefix("127.100.0.0/29"),
		OnChange: func(s dnsx.LoopbackSnapshot[testLeaseKey]) { snapshot = s },
	}
	pool, err := dnsx.NewLoopbacks(c)
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := pool.Resolver()
	if err != nil {
		t.Fatal(err)
	}
	zero, err := pool.Assign(0)
	if err != nil || zero == resolver {
		t.Fatalf("zero key = %s, %v; resolver = %s", zero, err, resolver)
	}
	if _, assignErr := pool.Assign(1); assignErr != nil {
		t.Fatal(assignErr)
	}
	pool.Keep(func(k testLeaseKey) bool { return k == 0 })
	checkLeaseSnapshot(t, snapshot, resolver, clock.Now())
	checkRestoredLeases(t, c, &snapshot, resolver, zero)
}

func checkLeaseSnapshot(t *testing.T, snapshot dnsx.LoopbackSnapshot[testLeaseKey], resolver netip.Addr, now time.Time) {
	t.Helper()
	if snapshot.Resolver != resolver || len(snapshot.Leases) != 2 {
		t.Fatalf("snapshot = %+v", snapshot)
	}
	if snapshot.Leases[0].Addr.Compare(snapshot.Leases[1].Addr) >= 0 {
		t.Fatalf("unordered leases: %+v", snapshot.Leases)
	}
	for _, lease := range snapshot.Leases {
		want := time.Time{}
		if lease.Key == 1 {
			want = now
		}
		if !lease.Released.Equal(want) {
			t.Fatalf("released at %v, want %v for %+v", lease.Released, want, lease.Key)
		}
	}
}

func checkRestoredLeases(t *testing.T, c dnsx.LoopbackConfig[testLeaseKey], snapshot *dnsx.LoopbackSnapshot[testLeaseKey], resolver, zero netip.Addr) {
	t.Helper()
	c.Initial = *snapshot
	pool, err := dnsx.NewLoopbacks(c)
	if err != nil {
		t.Fatal(err)
	}
	if addr, err := pool.Resolver(); err != nil || addr != resolver {
		t.Fatalf("restored resolver = %s, %v; want %s", addr, err, resolver)
	}
	if addr, err := pool.Assign(0); err != nil || addr != zero {
		t.Fatalf("restored zero key = %s, %v; want %s", addr, err, zero)
	}
	pool.Busy(resolver)
	if snapshot.Resolver.IsValid() || len(snapshot.Leases) != 2 {
		t.Fatalf("snapshot after busy resolver = %+v", snapshot)
	}
	c.Initial.Resolver = zero
	if _, err := dnsx.NewLoopbacks(c); !errors.Is(err, dnsx.ErrInvalid) {
		t.Fatalf("resolver overlaps keyed lease: %v", err)
	}
}

type interfaceLeaseKey struct{ value any }

func (interfaceLeaseKey) AppendBinary(dst []byte) ([]byte, error) { return dst, nil }

func TestLoopbackRuntimeKeyValidation(t *testing.T) {
	t.Parallel()
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[interfaceLeaseKey]{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Assign(interfaceLeaseKey{value: []int{1}}); !errors.Is(err, dnsx.ErrInvalid) {
		t.Fatalf("incomparable key: %v", err)
	}
	if _, err := pool.Assign(interfaceLeaseKey{value: math.NaN()}); !errors.Is(err, dnsx.ErrInvalid) {
		t.Fatalf("NaN key: %v", err)
	}
}

func TestLoopbackDeterministicPlacement(t *testing.T) {
	t.Parallel()
	c := dnsx.LoopbackConfig[testLeaseKey]{Instance: "office"}
	assign := func(c dnsx.LoopbackConfig[testLeaseKey], keys ...testLeaseKey) netip.Addr {
		t.Helper()
		pool, err := dnsx.NewLoopbacks(c)
		if err != nil {
			t.Fatal(err)
		}
		var addr netip.Addr
		for _, k := range keys {
			addr, err = pool.Assign(k)
			if err != nil {
				t.Fatal(err)
			}
		}
		return addr
	}
	first := assign(c, 1)
	if want := netip.MustParseAddr("127.100.187.33"); first != want {
		t.Fatalf("probe address = %s, want %s", first, want)
	}
	if second := assign(c, 2, 1); second != first {
		t.Fatalf("same instance and key, independent pools: %s != %s", second, first)
	}
	c.Instance = "lab"
	if other, want := assign(c, 1), netip.MustParseAddr("127.100.112.111"); other != want {
		t.Fatalf("probe address for second instance = %s, want %s", other, want)
	}
}

var errTestLeaseEncoding = errors.New("encode test lease")

type brokenLeaseKey struct{}

func (brokenLeaseKey) AppendBinary([]byte) ([]byte, error) {
	return nil, errTestLeaseEncoding
}

func TestLoopbackEncodingError(t *testing.T) {
	t.Parallel()
	changes := 0
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[brokenLeaseKey]{
		OnChange: func(dnsx.LoopbackSnapshot[brokenLeaseKey]) { changes++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	addr, err := pool.Assign(brokenLeaseKey{})
	if err == nil {
		t.Fatalf("Assign = %s, want an encoding error", addr)
	}
	if !errors.Is(err, errTestLeaseEncoding) || err.Error() == errTestLeaseEncoding.Error() || changes != 0 {
		t.Fatalf("error = %v, snapshot changes = %d; want a wrapped encoding error and no changes", err, changes)
	}
}

func checkWireAnswer(t *testing.T, small, full []byte) {
	t.Helper()
	if small[13] != 'W' || binary.BigEndian.Uint32(full[len(full)-22:]) != ^uint32(0) {
		t.Fatal("question case or TTL was lost")
	}
	if _, _, ok := dnsx.ParseQuery(full); ok {
		t.Fatal("parsed response as query")
	}
}

func TestNewQueryRejectsInvalidNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"a..b", "a/test", "a\n.test"} {
		if _, err := dnsx.NewQuery(dnsx.Question{Name: name}); !errors.Is(err, dnsx.ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
}
