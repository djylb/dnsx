package dnsx

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/djylb/timeshim"
)

func wireQuery(t *testing.T, name string, typ Type) []byte {
	t.Helper()
	q, err := NewQuery(Question{Name: name, Type: typ, ID: 7})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestWireAddressResponses(t *testing.T) {
	raw := wireQuery(t, "WWW.Example.", TypeAAAA)
	q, code, ok := ParseQuery(raw)
	if !ok || code != RCodeOK || q.Name != "www.example" {
		t.Fatalf("query %+v, %v, %v", q, code, ok)
	}
	raw[13] = 'x'
	ip := netip.MustParseAddr("2001:db8::1")
	records := make([]Record, 50)
	for i := range records {
		records[i] = Record{Name: q.Name, Type: TypeAAAA, TTL: time.Duration(1<<63 - 1), Data: ip.AsSlice()}
	}
	small := ReplyUDP(q, RCodeOK, records)
	full := Reply(q, RCodeOK, records)
	if len(small) > 512 || small[2]&2 == 0 || full[2]&2 != 0 || binary.BigEndian.Uint16(full[6:]) != 50 {
		t.Fatalf("small=%d full=%d", len(small), len(full))
	}
	if small[13] != 'W' || binary.BigEndian.Uint32(full[len(full)-22:]) != ^uint32(0) {
		t.Fatal("question case or TTL was lost")
	}
	if _, _, ok := ParseQuery(full); ok {
		t.Fatal("parsed response as query")
	}
}

func TestBadQueriesAndEDNS(t *testing.T) {
	q := wireQuery(t, "ok.test", TypeA)
	for i := range len(q) {
		_, code, ok := ParseQuery(q[:i])
		if i < HeaderLen && ok || i >= HeaderLen && (!ok || code != RCodeFormErr) {
			t.Fatalf("truncated at %d: %v %v", i, code, ok)
		}
	}
	q[11] = 1
	q = append(q, 0, 0, 41, 0x05, 0xd0, 0, 0, 0, 0, 0, 0)
	x, code, ok := ParseQuery(q)
	if !ok || code != RCodeOK || x.udpSize != 1232 {
		t.Fatalf("EDNS: %+v %v %v", x, code, ok)
	}
	if r := ReplyUDP(x, RCodeOK, nil); binary.BigEndian.Uint16(r[10:]) != 1 {
		t.Fatal("reply lost the OPT record")
	}
	q[len(q)-5] = 1
	if x, code, _ := ParseQuery(q); code != RCodeBadVersion || ReplyUDP(x, code, nil)[len(q)-6] != 1 {
		t.Fatalf("EDNS version mismatch %v", code)
	}
	if _, code, _ := ParseQuery(q[:len(q)-1]); code != RCodeFormErr {
		t.Fatalf("short EDNS: %v", code)
	}
	for _, name := range []string{"a..b", "a/test", "a\n.test"} {
		if _, err := NewQuery(Question{Name: name}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", name, err)
		}
	}
}

func TestZonesPrecedenceAndRemoval(t *testing.T) {
	r := new(Resolver)
	ip := netip.MustParseAddr("127.0.0.1")
	for _, c := range []struct {
		id, suffix string
		code       RCode
	}{
		{"first", "Example.", RCodeOK}, {"second", "example", RCodeRefused}, {"nested", "sub.example", RCodeNXDomain},
	} {
		if err := r.Update(c.id, Zone{Suffix: c.suffix, OnLookup: func(q Question) Answer {
			return Answer{Code: c.code, Records: []Record{{Name: q.Name, Type: TypeA, TTL: time.Minute, Data: ip.AsSlice()}}}
		}}); err != nil {
			t.Fatal(err)
		}
	}
	if r.Owner("EXAMPLE") != "first" || !slices.Equal(r.Suffixes(), []string{"example", "sub.example"}) {
		t.Fatal("zone precedence")
	}
	check := func(name string, code RCode) {
		t.Helper()
		resp, ok := r.Handle(wireQuery(t, name, TypeA))
		if !ok || RCode(resp[3]&15) != code {
			t.Fatalf("%s -> %x, %v", name, resp, ok)
		}
	}
	check("www.example", RCodeOK)
	check("www.sub.example", RCodeNXDomain)
	if err := r.Update("first", Zone{}); err != nil {
		t.Fatal(err)
	}
	check("www.example", RCodeRefused)
	if _, ok := r.Handle(wireQuery(t, "notexample", TypeA)); ok {
		t.Fatal("matched a partial label")
	}
}

func TestLoopbackLeaseHoldAndReload(t *testing.T) {
	clock := timeshim.NewFake(time.Unix(1, 0))
	var saved []Lease
	c := LoopbackConfig{Prefix: netip.MustParsePrefix("127.100.0.0/30"), Clock: clock, Hold: time.Minute, OnChange: func(in []Lease) { saved = in }}
	l, err := NewLoopbacks(c)
	if err != nil {
		t.Fatal(err)
	}
	first := LeaseKey{Group: "a", ID: 1}
	a, err := l.Assign(first)
	if err != nil {
		t.Fatal(err)
	}
	l.Keep(first.Group, nil)
	c.Initial = saved
	r, err := NewLoopbacks(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Resolver(); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("held address %v", err)
	}
	clock.Advance(time.Minute)
	if b, err := r.Resolver(); err != nil || a != b {
		t.Fatalf("reclaimed %s %v", b, err)
	}
	c.Initial = append(c.Initial, c.Initial...)
	if _, err := NewLoopbacks(c); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}

func TestResolverFilesRestoreAfterConflict(t *testing.T) {
	dir := t.TempDir()
	driver := &resolverFiles{dir: dir, mark: "# owner\n"}
	s := &System{driver: driver}
	lo := netip.MustParseAddr("127.0.0.1")
	if _, err := s.Open(t.Context(), lo); err != nil {
		t.Fatal(err)
	}
	foreign := filepath.Join(dir, "z.test")
	if err := os.WriteFile(foreign, []byte("nameserver 192.0.2.1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"old.test"}}); err != nil {
		t.Fatal(err)
	}
	if err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"new.test", "z.test"}}); err == nil {
		t.Fatal("overwrote conflicting file")
	}
	for path, present := range map[string]bool{"old.test": true, "new.test": false, "z.test": true} {
		_, err := os.Stat(filepath.Join(dir, path))
		if present && err != nil || !present && !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: %v", path, err)
		}
	}
	if err := s.Install(t.Context(), InstallOptions{Suffixes: []string{"../outside"}}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
	if err := s.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 1 || files[0].Name() != "z.test" {
		t.Fatalf("remaining %v, %v", files, err)
	}
}

func TestLoopbackBusyAndReconsidered(t *testing.T) {
	l, err := NewLoopbacks(LoopbackConfig{Prefix: netip.MustParsePrefix("127.100.0.0/30")})
	if err != nil {
		t.Fatal(err)
	}
	a, err := l.Resolver()
	if err != nil {
		t.Fatal(err)
	}
	l.Busy(a)
	if _, err := l.Resolver(); !errors.Is(err, ErrPoolExhausted) {
		t.Fatalf("busy pool: %v", err)
	}
	l.ReconsiderBusy([]netip.Addr{a})
	if got, err := l.Resolver(); err != nil || a != got {
		t.Fatalf("reconsidered %s: %v", got, err)
	}
}

func TestLimitUDPClampsEDNSAdvertisement(t *testing.T) {
	q := wireQuery(t, "edns.test", TypeA)
	q[11] = 1
	q = append(q, 0, 0, 41, 16, 0, 0, 0, 0, 0, 0, 0) // OPT advertises 4096 bytes
	if got := LimitUDP(q, make([]byte, 1232)); len(got) != 1232 {
		t.Fatalf("1232-byte reply became %d bytes", len(got))
	}
	got := LimitUDP(q, make([]byte, 1233))
	if len(got) >= 1232 || got[2]&2 == 0 {
		t.Fatalf("oversized reply length %d, flags %x", len(got), got[2:4])
	}
}
