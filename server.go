package dnsx

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/djylb/lifecycle"
	"github.com/djylb/timeshim"
)

// Handler answers one DNS query or returns false to decline it. Calls may
// overlap. The query buffer is valid for the duration of the call.
type Handler func(q []byte) (resp []byte, ok bool)

// tcpIdle bounds how long a DNS-over-TCP connection waits for its next
// query (RFC 7766 §6.2.3 suggests seconds).
const tcpIdle = 10 * time.Second

// ServerConfig configures the DNS listener.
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
	// MaxInflight bounds concurrent UDP queries. Excess datagrams are dropped.
	// Zero uses 64.
	MaxInflight int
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

// Start serves on the supplied sockets in a child of the scope. Ownership
// of both sockets transfers on entry, including when validation fails.
func Start(c ServerConfig) (*Server, error) { return start(c, nil) }

func required(field string) *FieldError {
	return &FieldError{Field: field, Err: errRequired}
}

func serverLimits(idle time.Duration, maxInflight int) Errors {
	var invalid Errors
	if idle < 0 {
		invalid = append(invalid, &FieldError{Field: "Idle", Err: errNegative})
	}
	if maxInflight < 0 {
		invalid = append(invalid, &FieldError{Field: "MaxInflight", Err: errNegative})
	}
	return invalid
}

func closeSockets(udp net.PacketConn, tcp net.Listener) {
	if udp != nil {
		_ = udp.Close()
	}
	if tcp != nil {
		_ = tcp.Close()
	}
}

func validateServer(c ServerConfig) Errors {
	invalid := serverLimits(c.Idle, c.MaxInflight)
	if c.Scope == nil {
		invalid = append(invalid, required("Scope"))
	}
	if c.UDP == nil && c.TCP == nil {
		invalid = append(invalid, &FieldError{Field: "UDP", Err: errSocketRequired})
	}
	if c.UDP != nil || c.TCP != nil && c.OnTCPQuery == nil {
		if c.OnQuery == nil {
			invalid = append(invalid, required("OnQuery"))
		}
		if !c.Addr.IsValid() {
			invalid = append(invalid, required("Addr"))
		}
	}
	return invalid
}

func withServerDefaults(c ServerConfig) ServerConfig {
	if c.MaxInflight == 0 {
		c.MaxInflight = 64
	}
	if c.Clock == nil {
		c.Clock = timeshim.Real
	}
	if c.Idle == 0 {
		c.Idle = tcpIdle
	}
	return c
}

func start(c ServerConfig, forward SystemForwarder) (*Server, error) {
	closeAll := sync.OnceFunc(func() { closeSockets(c.UDP, c.TCP) })
	invalid := validateServer(c)
	if len(invalid) != 0 {
		closeAll()
		return nil, invalid
	}
	c = withServerDefaults(c)
	sc, err := c.Scope.Child("dnsx", lifecycle.CancelOnError())
	if err != nil {
		closeAll()
		return nil, fmt.Errorf("dnsx: %w", err)
	}
	err = sc.Go("dnsx.close", func(ctx context.Context) error {
		<-ctx.Done()
		closeAll()
		return nil
	})
	if err == nil && c.UDP != nil {
		err = sc.Go("dnsx.udp", func(ctx context.Context) error {
			return serveUDP(ctx, sc, c, forward)
		})
	}
	if err == nil && c.TCP != nil {
		err = sc.Go("dnsx.tcp", func(ctx context.Context) error {
			return serveTCP(ctx, sc, c, forward)
		})
	}
	if err != nil {
		sc.Close(err)
		closeAll()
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

func respond(ctx context.Context, q []byte, h Handler, forward SystemForwarder) []byte {
	if r, ok := h(q); ok {
		return r
	}
	if forward != nil {
		r, err := forward.Forward(ctx, q)
		if err != nil {
			if x, _, ok := ParseQuery(q); ok {
				return Reply(x, RCodeServFail, nil)
			}
			return nil
		}
		if r != nil {
			return r
		}
	}
	x, _, ok := ParseQuery(q)
	if !ok {
		return nil
	}
	return Reply(x, RCodeRefused, nil)
}

func socketError(ctx context.Context, operation string, err error) error {
	if ctx.Err() == nil {
		return fmt.Errorf("dnsx: %s: %w", operation, err)
	}
	return nil
}

func serveUDP(ctx context.Context, sc *lifecycle.Scope, config ServerConfig, forward SystemForwarder) error {
	pc := config.UDP
	inflight := make(chan struct{}, config.MaxInflight)
	buf := make([]byte, math.MaxUint16)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return socketError(ctx, "read UDP", err)
		}
		if !fromLocal(from, config.Addr) {
			continue
		}
		select {
		case inflight <- struct{}{}:
		default:
			continue
		}
		q := slices.Clone(buf[:n])
		if !serveUDPQuery(sc, config, forward, inflight, q, from) {
			break
		}
	}
	return nil
}

func serveUDPQuery(sc *lifecycle.Scope, config ServerConfig, forward SystemForwarder, inflight chan struct{}, q []byte, from net.Addr) bool {
	err := sc.Go("dnsx.udp.query", func(ctx context.Context) error {
		defer func() { <-inflight }()
		if r := respond(ctx, q, config.OnQuery, forward); r != nil {
			_, _ = config.UDP.WriteTo(LimitUDP(q, r), from)
		}
		return nil
	})
	if err != nil {
		<-inflight
		return false
	}
	return true
}

func serveTCP(ctx context.Context, sc *lifecycle.Scope, config ServerConfig, forward SystemForwarder) error {
	for {
		c, err := config.TCP.Accept()
		if err != nil {
			return socketError(ctx, "accept TCP", err)
		}
		startTCPConn(sc, config, c, forward)
	}
}

// The accept loop owns c until its connection worker has been registered.
// Admission callbacks can panic or exit the goroutine before that handoff.
func startTCPConn(sc *lifecycle.Scope, config ServerConfig, c net.Conn, forward SystemForwarder) {
	handed := false
	defer func() {
		if !handed {
			_ = c.Close()
		}
	}()
	handler := config.OnQuery
	switch {
	case config.OnTCPQuery != nil:
		handler = config.OnTCPQuery(c)
	case !fromLocal(c.RemoteAddr(), config.Addr):
		handler = nil
	}
	if handler == nil {
		return
	}
	handed = sc.Go("dnsx.tcp.conn", func(ctx context.Context) error {
		stop := context.AfterFunc(ctx, func() { _ = c.Close() })
		defer stop()
		serveConn(ctx, config, c, handler, forward)
		return nil
	}) == nil
}

// serveConn answers the length-prefixed queries of one TCP connection.
func serveConn(ctx context.Context, config ServerConfig, c net.Conn, handler Handler, forward SystemForwarder) {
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
		r := respond(ctx, q, handler, forward)
		if r == nil || len(r) > math.MaxUint16 {
			return
		}
		if c.SetWriteDeadline(config.Clock.Now().Add(config.Idle)) != nil {
			return
		}
		if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r)&math.MaxUint16)), r...)); err != nil {
			return
		}
	}
}
