package dnsx_test

import (
	"crypto/rand"
	"errors"
	"net/netip"
	"testing"

	"github.com/djylb/dnsx"
)

// NRPT needs Windows 8 (6.2): older releases report ErrUnsupportedOS,
// which is also ErrUnavailable.
func TestNRPTSupported(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		major, minor uint32
		ok           bool
	}{{6, 1, false}, {6, 0, false}, {5, 2, false}, {6, 2, true}, {6, 3, true}, {10, 0, true}} {
		err := dnsx.NRPTSupported(c.major, c.minor)
		if (err == nil) != c.ok || !c.ok && (!errors.Is(err, dnsx.ErrUnsupportedOS) || !errors.Is(err, dnsx.ErrUnavailable)) {
			t.Errorf("%d.%d: %v", c.major, c.minor, err)
		}
	}
}

// Discovery and shutdown must not depend on launching a command interpreter.
//
//nolint:paralleltest // PATH is process-wide.
func TestNRPTWithoutPowerShell(t *testing.T) {
	cfg := dnsx.SystemConfig{Instance: rand.Text()}
	system, err := dnsx.NewSystemDNS(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = system.Open(t.Context(), netip.MustParseAddr("127.100.0.5")); err != nil {
		t.Fatal(err)
	}
	// Even an instance with no active suffixes must check for old rules.
	t.Setenv("PATH", t.TempDir())
	if err = system.Close(t.Context()); err != nil {
		t.Error(err)
	}
	if _, err = dnsx.NewSystemDNS(cfg); err != nil {
		t.Error(err)
	}
}
