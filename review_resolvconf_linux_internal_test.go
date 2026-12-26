//go:build linux

package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

var errReviewDialStopped = errors.New("dial stopped")

func reviewResolvconfQuery(t *testing.T, dial func(context.Context, string, string) (net.Conn, error)) error {
	t.Helper()
	wire, err := NewQuery(Question{Name: reviewName, ID: 9, Type: TypeA})
	if err != nil {
		t.Fatal(err)
	}
	server := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 53)
	defer func() {
		if v := recover(); v != nil {
			t.Errorf("query panicked for dial result: %v", v)
		}
	}()
	r := upstream{addr: server}
	_, got := r.query(context.Background(), func(ctx context.Context, n, a, _ string) (net.Conn, error) { return dial(ctx, n, a) }, upstreamUDP, wire)
	return got
}

// Partial-resource errors at the OnDial extension point must not transfer an
// unusable socket to query I/O.
func TestReviewResolvconfDialConnectionAndError(t *testing.T) {
	t.Parallel()
	conn := new(reviewCloseConn)
	got := reviewResolvconfQuery(t, func(context.Context, string, string) (net.Conn, error) {
		return conn, errReviewDialStopped
	})
	if !errors.Is(got, errReviewDialStopped) {
		t.Fatalf("error = %v, want dial error", got)
	}
	if n := conn.closes.Load(); n != 1 {
		t.Fatalf("partial connection closed %d times, want once", n)
	}
}

// A dial that reports success without a connection must fail the query.
func TestReviewResolvconfDialMissingConnection(t *testing.T) {
	t.Parallel()
	got := reviewResolvconfQuery(t, func(context.Context, string, string) (net.Conn, error) {
		// A faulty extension: neither a connection nor an error.
		var conn net.Conn
		var err error
		return conn, err
	})
	if got == nil {
		t.Fatal("missing connection returned no error")
	}
}

// A typed nil connection is as unusable as a missing one.
func TestReviewResolvconfDialTypedNil(t *testing.T) {
	t.Parallel()
	for _, dialErr := range []error{nil, errReviewDialStopped} {
		t.Run(fmt.Sprintf("err=%v", dialErr), func(t *testing.T) {
			t.Parallel()
			got := reviewResolvconfQuery(t, func(context.Context, string, string) (net.Conn, error) {
				var conn *reviewCloseConn
				return conn, dialErr
			})
			if got == nil {
				t.Fatal("typed nil connection returned no error")
			}
			if dialErr != nil && !errors.Is(got, dialErr) {
				t.Fatalf("error = %v, want dial error", got)
			}
		})
	}
}
