package dnsx

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
)

func TestForwardTCPFallback(t *testing.T) {
	t.Parallel()
	question, answer := forwardMessages(t)
	server := upstream{link: otherZone, addr: netip.AddrPortFrom(dnsLinkAddress(2), dnsPort)}
	var networks []string
	s, _ := forwardSystem(t, func(context.Context) ([]dnsRoute, error) {
		return defaultRoutes(server), nil
	})
	s.dial = func(_ context.Context, network, address, link string) (net.Conn, error) {
		if address != server.addr.String() || link != server.link {
			t.Fatal(address, link)
		}
		networks = append(networks, network)
		client, peer := net.Pipe()
		go answerWire(t, peer, network, question, answer)
		return client, nil
	}
	got, err := s.Forward(t.Context(), question)
	if err != nil || !bytes.Equal(got, answer) || !slices.Equal(networks, []string{upstreamUDP, upstreamTCP}) {
		t.Fatal(got, networks, err)
	}
}

func answerWire(t *testing.T, peer net.Conn, network string, question, answer []byte) {
	t.Helper()
	defer func() { _ = peer.Close() }()
	reply := bytes.Clone(answer)
	if network == upstreamUDP {
		reply[2] |= 2
	} else {
		question = frameWire(question)
		reply = frameWire(reply)
	}
	got := make([]byte, len(question))
	if _, err := io.ReadFull(peer, got); err != nil || !bytes.Equal(got, question) {
		t.Error(got, err)
		return
	}
	if _, err := peer.Write(reply); err != nil {
		t.Error(err)
	}
}

func frameWire(b []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(b)&0xffff)), b...)
}

func TestStrictTLS(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	server := upstream{serverName: otherZone, encrypted: true, addr: netip.AddrPortFrom(dnsLinkAddress(2), 0)}
	done := make(chan error, 1)
	dial := func(_ context.Context, network, addr, _ string) (net.Conn, error) {
		if network != upstreamTCP || addr != netip.AddrPortFrom(server.addr.Addr(), tlsPort).String() {
			t.Fatal(network, addr)
		}
		client, peer := net.Pipe()
		go func() {
			defer func() { _ = peer.Close() }()
			conn := tls.Server(peer, &tls.Config{MinVersion: tls.VersionTLS12, GetCertificate: func(info *tls.ClientHelloInfo) (*tls.Certificate, error) {
				if info.ServerName != otherZone {
					return nil, io.ErrUnexpectedEOF
				}
				return nil, io.ErrClosedPipe
			}})
			done <- conn.HandshakeContext(ctx)
		}()
		return client, nil
	}
	if _, err := server.exchange(ctx, dial, nil); err == nil {
		t.Fatal("unverified TLS accepted")
	}
	if err := <-done; !errors.Is(err, io.ErrClosedPipe) {
		t.Fatal(err)
	}
}
