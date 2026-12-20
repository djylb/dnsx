package dnsx

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"
)

// Partial-resource errors and missing successful results at the OnDial
// extension point must not transfer an unusable socket to query I/O.
func TestReviewResolvconfDialResultOwnership(t *testing.T) {
	wire, err := NewQuery(Question{Name: "review.test", ID: 9, Type: TypeA})
	if err != nil {
		t.Fatal(err)
	}
	server := netip.AddrPortFrom(netip.MustParseAddr("192.0.2.1"), 53)
	failed := errors.New("dial stopped")
	t.Run("connection and error", func(t *testing.T) {
		conn := new(reviewCloseConn)
		r := &resolvconfDNS{dial: func(context.Context, string, string) (net.Conn, error) {
			return conn, failed
		}}
		_, got := r.query(context.Background(), "udp", server, wire)
		if !errors.Is(got, failed) {
			t.Fatalf("error = %v, want dial error", got)
		}
		if n := conn.closes.Load(); n != 1 {
			t.Fatalf("partial connection closed %d times, want once", n)
		}
	})
	t.Run("missing connection", func(t *testing.T) {
		r := &resolvconfDNS{dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, nil
		}}
		defer func() {
			if v := recover(); v != nil {
				t.Errorf("query panicked for missing dial result: %v", v)
			}
		}()
		if _, got := r.query(context.Background(), "udp", server, wire); got == nil {
			t.Fatal("missing connection returned no error")
		}
	})
	for _, dialErr := range []error{nil, failed} {
		t.Run("typed nil/"+fmt.Sprint(dialErr), func(t *testing.T) {
			r := &resolvconfDNS{dial: func(context.Context, string, string) (net.Conn, error) {
				var conn *reviewCloseConn
				return conn, dialErr
			}}
			defer func() {
				if v := recover(); v != nil {
					t.Errorf("query panicked for typed nil dial result: %v", v)
				}
			}()
			if _, got := r.query(context.Background(), "udp", server, wire); got == nil {
				t.Fatal("typed nil connection returned no error")
			} else if dialErr != nil && !errors.Is(got, dialErr) {
				t.Fatalf("error = %v, want dial error", got)
			}
		})
	}
}
