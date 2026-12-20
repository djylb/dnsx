package dnsx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/djylb/lifecycle"
)

const reviewName = "review.test"

// Normal codec round trips must preserve all twelve EDNS response-code bits.
func TestReviewExtendedRCodeRoundTrip(t *testing.T) {
	t.Parallel()
	q := Question{Name: reviewName, ID: 7, Type: TypeA}
	wire, err := NewQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	binary.BigEndian.PutUint16(wire[10:], 1)
	wire = append(wire, 0, 0, typeOPT, 4, 208, 0, 0, 0, 0, 0, 0)
	x, code, ok := ParseQuery(wire)
	if !ok || code != RCodeOK {
		t.Fatalf("parse query: code=%v, ok=%v", code, ok)
	}
	for _, want := range []uint16{0, 3, 16, 23, 255, 256, 4095} {
		t.Run(strconv.FormatUint(uint64(want), 10), func(t *testing.T) {
			t.Parallel()
			response := Reply(x, RCode(want), nil)
			got, parseErr := ParseResponse(response, q)
			if parseErr != nil {
				t.Fatal(parseErr)
			}
			if uint16(got.RCode) != want {
				t.Fatalf("response code = %d, want %d", got.RCode, want)
			}
		})
	}
}

type reviewCloseConn struct {
	net.Conn
	closes atomic.Int32
}

func (c *reviewCloseConn) Close() error {
	c.closes.Add(1)
	return nil
}

func (*reviewCloseConn) SetDeadline(time.Time) error { return nil }

type reviewSingleListener struct {
	net.Listener
	conn net.Conn
}

func (l *reviewSingleListener) Accept() (net.Conn, error) { return l.conn, nil }
func (*reviewSingleListener) Close() error                { return nil }

// Admission is user code. A panic must unwind the accepted connection's owner.
func TestReviewTCPAdmissionPanicClosesAcceptedConn(t *testing.T) {
	t.Parallel()
	c := new(reviewCloseConn)
	config := ServerConfig{
		TCP: &reviewSingleListener{conn: c},
		OnTCPQuery: func(net.Conn) Handler {
			panic("admission stopped")
		},
	}
	var caught any
	func() {
		defer func() { caught = recover() }()
		_ = serveTCP(context.Background(), nil, config, nil)
	}()
	if caught != "admission stopped" {
		t.Fatalf("panic = %v, want admission panic", caught)
	}
	if got := c.closes.Load(); got != 1 {
		t.Fatalf("accepted connection closed %d times, want once", got)
	}
}

// The public API must also retain the accepted connection's owner when the
// lifecycle scope catches the callback panic and stops the whole server.
func TestReviewTCPAdmissionPanicStopsServerAndClosesConn(t *testing.T) {
	t.Parallel()
	sc := lifecycle.New(context.Background(), lifecycle.CancelOnError())
	defer func() { sc.Close(nil); <-sc.Finished() }()
	c := new(reviewCloseConn)
	server, err := Start(ServerConfig{
		Scope: sc,
		TCP:   &reviewSingleListener{conn: c},
		OnTCPQuery: func(net.Conn) Handler {
			panic("admission stopped")
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	<-server.Done()
	var panicErr *lifecycle.PanicError
	if !errors.As(server.Err(), &panicErr) || panicErr.Value != "admission stopped" {
		t.Fatalf("server error = %v, want admission panic", server.Err())
	}
	if got := c.closes.Load(); got != 1 {
		t.Fatalf("accepted connection closed %d times after server stopped, want once", got)
	}
}

func BenchmarkReviewParseResponse(b *testing.B) {
	q := Question{Name: reviewName, ID: 7, Type: TypeA}
	wire, err := NewQuery(q)
	if err != nil {
		b.Fatal(err)
	}
	for _, edns := range []bool{false, true} {
		b.Run(fmt.Sprintf("EDNS=%t", edns), func(b *testing.B) {
			query := append([]byte(nil), wire...)
			if edns {
				binary.BigEndian.PutUint16(query[10:], 1)
				query = append(query, 0, 0, typeOPT, 4, 208, 0, 0, 0, 0, 0, 0)
			}
			x, code, ok := ParseQuery(query)
			if !ok || code != RCodeOK {
				b.Fatal("invalid benchmark query")
			}
			response := Reply(x, RCodeOK, []Record{{Name: q.Name + ".", Type: TypeA, TTL: time.Minute, Data: []byte{192, 0, 2, 1}}})
			b.ReportAllocs()
			for b.Loop() {
				if got, err := ParseResponse(response, q); err != nil || len(got.Answers) != 1 {
					b.Fatalf("response: %+v, %v", got, err)
				}
			}
		})
	}
}
