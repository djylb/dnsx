package dnsx_test

import (
	"errors"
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

// PowerShell's piped errors are in the console code page: GBK (936)
// bytes decode to the text, UTF-8 stays as it is.
func TestConsoleText(t *testing.T) {
	t.Parallel()
	const want = "\u65e0\u6cd5"           // "cannot" in Chinese
	gbk := []byte{0xce, 0xde, 0xb7, 0xa8} // want in GBK
	if got := dnsx.ConsoleText(gbk, 936); got != want {
		t.Errorf("936: %q", got)
	}
	if got := dnsx.ConsoleText([]byte(want), 65001); got != want {
		t.Errorf("utf-8: %q", got)
	}
	if got := dnsx.ConsoleText(nil, 936); got != "" {
		t.Errorf("empty: %q", got)
	}
}
