package dnsx

import (
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	ownTag      = "0123456789"
	deadTag     = "aa6f7c00fc"
	liveTag     = "abcdef1234"
	manualEntry = "manual"
)

type fakeClaims map[string]bool

func (c fakeClaims) claim(tag string) (func(), error) {
	if c[tag] {
		return nil, fs.ErrExist
	}
	c[tag] = true
	return func() { delete(c, tag) }, nil
}

func (c fakeClaims) sweep(t *testing.T, driver systemDriver) {
	t.Helper()
	s := System{driver: driver, tag: ownTag, claim: c.claim}
	if err := s.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(c) != 1 || !c[liveTag] {
		t.Fatalf("claims after sweep = %v", c)
	}
}

func TestSystemClaims(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{}
	dir := t.TempDir()
	adapter := func() *System {
		return &System{tag: ownTag, claim: claims.claim, driver: newResolverFiles(dir, resolverMarker+ownTag)}
	}
	owner, other := adapter(), adapter()
	ctx := t.Context()
	lo := netip.MustParseAddr("127.0.0.1")
	if _, err := owner.Open(ctx, lo); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Install(ctx, InstallOptions{Suffixes: []string{"owner.test"}}); err != nil {
		t.Fatal(err)
	}
	checkClaimConflict(t, other, dir)
	if err := owner.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := other.Open(ctx, lo); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(ctx); err != nil || !claims[ownTag] {
		t.Fatalf("repeated Close = %v, claims = %v", err, claims)
	}
	if err := other.Close(ctx); err != nil || len(claims) != 0 {
		t.Fatalf("final Close = %v, claims = %v", err, claims)
	}
}

func checkClaimConflict(t *testing.T, other *System, dir string) {
	t.Helper()
	ctx := t.Context()
	lo := netip.MustParseAddr("127.0.0.1")
	if _, err := other.Open(ctx, lo); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("second Open = %v", err)
	}
	if err := other.Close(ctx); err != nil {
		t.Fatal(err)
	}
	if err := other.Sweep(ctx); !errors.Is(err, fs.ErrExist) {
		t.Fatalf("competing Sweep = %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "owner.test")); err != nil {
		t.Fatal(err)
	}
}

func TestResolverFilesReap(t *testing.T) {
	t.Parallel()
	const deadFile, ownFile = "dead.test", "own.test"
	dir := t.TempDir()
	d := newResolverFiles(dir, resolverMarker+ownTag)
	claims := fakeClaims{liveTag: true}
	for name, first := range map[string]string{
		ownFile:     d.mark,
		deadFile:    resolverMarker + deadTag,
		"live":      resolverMarker + liveTag,
		"similar":   resolverMarker + deadTag + "extra",
		"upper":     resolverMarker + strings.ToUpper(deadTag),
		manualEntry: "# " + manualEntry + "\n" + resolverMarker + deadTag,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(first+"\nnameserver 127.0.0.1\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var removed []string
	d.remove = func(path string) error {
		name := filepath.Base(path)
		if name == deadFile && !claims[deadTag] {
			t.Fatalf("removing %s without claim", name)
		}
		removed = append(removed, name)
		return nil
	}
	claims.sweep(t, d)
	if !slices.Equal(removed, []string{deadFile, ownFile}) {
		t.Fatalf("removed = %v", removed)
	}
	removed = nil
	if err := d.Close(t.Context()); err != nil || !slices.Equal(removed, []string{ownFile}) {
		t.Fatalf("Close removed %v, err = %v", removed, err)
	}
}

func TestResolverFileReplacedDuringSweep(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "changed.test")
	write := func(tag string) {
		if err := os.WriteFile(path, []byte(resolverMarker+tag+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(deadTag)
	d := newResolverFiles(dir, resolverMarker+ownTag)
	s := System{tag: ownTag, driver: d, claim: func(tag string) (func(), error) {
		if tag == deadTag {
			write(liveTag)
		}
		return func() {}, nil
	}}
	if err := s.Sweep(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
}

func TestReapErrors(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{}
	s := System{claim: claims.claim}
	if err := s.reap(deadTag, func() error { return fs.ErrPermission }); !errors.Is(err, fs.ErrPermission) || claims[deadTag] {
		t.Fatalf("removal error = %v, claims = %v", err, claims)
	}
	s.claim = func(string) (func(), error) { return nil, fs.ErrPermission }
	err := s.reap(deadTag, func() error { t.Fatal("removed after claim failure"); return nil })
	if !errors.Is(err, fs.ErrPermission) {
		t.Fatalf("claim error = %v", err)
	}
}

func TestClaimOnCloseFailure(t *testing.T) {
	t.Parallel()
	claims := fakeClaims{}
	d := newResolverFiles(t.TempDir(), resolverMarker+ownTag)
	s := System{driver: d, tag: ownTag, claim: claims.claim}
	ctx := t.Context()
	if _, err := s.Open(ctx, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatal(err)
	}
	d.list = func(string) ([]os.DirEntry, error) { return nil, fs.ErrPermission }
	if err := s.Close(ctx); !errors.Is(err, fs.ErrPermission) || !claims[ownTag] {
		t.Fatalf("failed Close = %v, claims = %v", err, claims)
	}
	d.list = os.ReadDir
	if err := s.Close(ctx); err != nil || claims[ownTag] {
		t.Fatalf("retried Close = %v, claims = %v", err, claims)
	}
}
