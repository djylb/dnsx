package dnsx

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
)

// Handler answers one DNS query; ok false: not its to answer (refused).
type Handler func(q []byte) (resp []byte, ok bool)

// tcpIdle bounds how long a DNS-over-TCP connection waits for its next
// query (RFC 7766 §6.2.3 suggests seconds).
const tcpIdle = 10 * time.Second

// ServerConfig configures the DNS listener. Start owns the passed
// sockets after validation and closes them when the server stops.
type ServerConfig struct {
	Scope   *lifecycle.Scope
	Clock   timeshim.Clock
	UDP     net.PacketConn
	TCP     net.Listener
	Addr    netip.Addr
	OnQuery Handler
	// OnTCPQuery admits a TCP connection and supplies its handler. A nil
	// handler refuses the connection. The default admits local peers.
	OnTCPQuery func(net.Conn) Handler
	Idle       time.Duration
}

func fromLocal(a net.Addr, server netip.Addr) bool {
	if a == nil {
		return false
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return false
	}
	src := ap.Addr().Unmap()
	return src.IsLoopback() || src == server.Unmap()
}

// Server is a running UDP and optional TCP resolver.
type Server struct{ scope *lifecycle.Scope }

// Start starts serving on the supplied sockets in a child of the scope.
func Start(c ServerConfig) (*Server, error) {
	if c.Scope == nil || c.UDP == nil && c.TCP == nil {
		return nil, &FieldError{Field: "server", Err: errors.New("scope and at least one socket are required")}
	}
	if (c.UDP != nil || c.TCP != nil && c.OnTCPQuery == nil) && (c.OnQuery == nil || !c.Addr.IsValid()) {
		return nil, &FieldError{Field: "server", Err: errors.New("address and query handler are required for local DNS")}
	}
	if c.Idle < 0 {
		return nil, &FieldError{Field: "idle", Err: errors.New("must be nonnegative")}
	}
	if c.Clock == nil {
		c.Clock = timeshim.Real
	}
	if c.Idle == 0 {
		c.Idle = tcpIdle
	}
	sc, err := c.Scope.Child("dnsx", lifecycle.CancelOnError())
	closeSockets := func() {
		if c.UDP != nil {
			_ = c.UDP.Close()
		}
		if c.TCP != nil {
			_ = c.TCP.Close()
		}
	}
	if err != nil {
		closeSockets()
		return nil, fmt.Errorf("dnsx: %w", err)
	}
	context.AfterFunc(sc.Context(), closeSockets)
	if c.UDP != nil {
		err = sc.Go("dnsx.udp", func(ctx context.Context) error {
			return serveUDP(ctx, c.UDP, c.Addr, c.OnQuery)
		})
	}
	if err == nil && c.TCP != nil {
		err = sc.Go("dnsx.tcp", func(ctx context.Context) error {
			return serveTCP(ctx, sc, c)
		})
	}
	if err != nil {
		sc.Close(err)
		<-sc.Finished()
		return nil, fmt.Errorf("dnsx: %w", err)
	}
	return &Server{scope: sc}, nil
}

// Close stops the server and waits for its workers.
func (s *Server) Close() error {
	s.scope.Close(nil)
	<-s.Done()
	return s.Err()
}

// Done closes when the server has stopped.
func (s *Server) Done() <-chan struct{} { return s.scope.Finished() }

// Err reports why the server stopped.
func (s *Server) Err() error {
	if err := s.scope.Err(); err != nil {
		return fmt.Errorf("dnsx: %w", err)
	}
	return nil
}

func respond(q []byte, h Handler) []byte {
	if r, ok := h(q); ok {
		return r
	}
	x, _, ok := ParseQuery(q)
	if !ok {
		return nil
	}
	return Reply(x, RCodeRefused, nil, 0)
}

func serveUDP(ctx context.Context, pc net.PacketConn, server netip.Addr, h Handler) error {
	buf := make([]byte, 65535)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("dnsx: read UDP: %w", err)
		}
		if !fromLocal(from, server) {
			continue
		}
		if r := respond(buf[:n], h); r != nil {
			_, _ = pc.WriteTo(LimitUDP(buf[:n], r), from)
		}
	}
}

func serveTCP(ctx context.Context, sc *lifecycle.Scope, config ServerConfig) error {
	for {
		c, err := config.TCP.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("dnsx: accept TCP: %w", err)
		}
		handler := config.OnQuery
		switch {
		case config.OnTCPQuery != nil:
			handler = config.OnTCPQuery(c)
		case !fromLocal(c.RemoteAddr(), config.Addr):
			handler = nil
		}
		if handler == nil {
			_ = c.Close()
			continue
		}
		if sc.Go("dnsx.tcp.conn", func(ctx context.Context) error {
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			serveConn(config, c, handler)
			return nil
		}) != nil {
			_ = c.Close()
		}
	}
}

// serveConn answers the length-prefixed queries of one TCP connection.
func serveConn(config ServerConfig, c net.Conn, handler Handler) {
	defer func() { _ = c.Close() }()
	var hdr [2]byte
	for {
		if c.SetReadDeadline(config.Clock.Now().Add(config.Idle)) != nil {
			return
		}
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		q := make([]byte, binary.BigEndian.Uint16(hdr[:]))
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		r := respond(q, handler)
		if r == nil || len(r) > 65535 {
			return
		}
		if c.SetWriteDeadline(config.Clock.Now().Add(config.Idle)) != nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...)); err != nil {
			return
		}
	}
}
