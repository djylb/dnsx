package dnsx_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/djylb/dnsx"
	"github.com/djylb/lifecycle"
)

func ExampleResolver() {
	zones, err := names()
	if err != nil {
		panic(err)
	}
	answer, ok := zones.Resolve(dnsx.Question{Name: "build.example.test", Type: dnsx.TypeA})
	ip, _ := netip.AddrFromSlice(answer.Records[0].Data)
	fmt.Println(ip, ok)
	// Output: 192.0.2.10 true
}

func names() (*dnsx.Resolver, error) {
	zones := new(dnsx.Resolver)
	err := zones.Update("office", dnsx.Zone{
		Suffix:   "example.test",
		OnLookup: answers("build.example.test", netip.MustParseAddr("192.0.2.10")),
	})
	if err != nil {
		return nil, fmt.Errorf("add zone: %w", err)
	}
	return zones, nil
}

func answers(name string, address netip.Addr) func(dnsx.Question) dnsx.Answer {
	return func(q dnsx.Question) dnsx.Answer {
		if q.Name != name {
			return dnsx.Answer{Code: dnsx.RCodeNXDomain}
		}
		if q.Type != dnsx.TypeA {
			return dnsx.Answer{} // the name exists, but has no such record
		}
		return dnsx.Answer{Records: []dnsx.Record{
			{Name: name + ".", Type: dnsx.TypeA, TTL: time.Minute, Data: address.AsSlice()},
		}}
	}
}

func listen(scope *lifecycle.Scope, zones *dnsx.Resolver) (dnsx.Listener, error) {
	var none dnsx.Listener
	system, err := dnsx.NewSystemDNS(dnsx.SystemConfig{Instance: "example-app"})
	if err != nil {
		return none, fmt.Errorf("find system DNS: %w", err)
	}
	if err = system.Sweep(scope.Context()); err != nil {
		return none, fmt.Errorf("remove what a crash left behind: %w", err)
	}
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Instance: "example-app"})
	if err != nil {
		return none, fmt.Errorf("prepare loopback addresses: %w", err)
	}
	listener, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: pool, System: system,
		OnQuery: zones.Handle, OnListen: sockets,
	})
	if err != nil {
		return none, fmt.Errorf("start resolver: %w", err)
	}
	return listener, nil
}

func register(ctx context.Context, listener dnsx.Listener, suffixes []string) error {
	if listener.System == nil { // it serves, but the system does not ask it
		return fmt.Errorf("open system DNS: %w", listener.SystemError)
	}
	if _, err := listener.System.Install(ctx, dnsx.InstallOptions{Suffixes: suffixes, Port: listener.Addr.Port()}); err != nil {
		return fmt.Errorf("register names: %w", err)
	}
	return nil
}

func sockets(ctx context.Context, bind netip.AddrPort) (net.PacketConn, net.Listener, error) {
	var c net.ListenConfig
	udp, err := c.ListenPacket(ctx, "udp", bind.String())
	if err != nil {
		return nil, nil, fmt.Errorf("listen on UDP: %w", err)
	}
	tcp, err := c.Listen(ctx, "tcp", bind.String())
	if err != nil { // ListenLocal closes sockets that come with an error
		return udp, nil, fmt.Errorf("listen on TCP: %w", err)
	}
	return udp, tcp, nil
}

// This example needs permission to configure system DNS and bind port 53.
func ExampleListenLocal() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()

	zones, err := names()
	if err != nil {
		panic(err)
	}
	listener, err := listen(scope, zones)
	if err != nil {
		panic(err)
	}
	defer stop(ctx, listener)
	if err := register(ctx, listener, zones.Suffixes()); err != nil {
		panic(err)
	}
	// Serve until the application shuts down.
}

// stop takes the rules back before it ends the listener.
func stop(ctx context.Context, listener dnsx.Listener) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if listener.System != nil {
		if err := listener.System.Close(ctx); err != nil {
			panic(err)
		}
	}
	if listener.Server != nil {
		if err := listener.Server.Close(); err != nil {
			panic(err)
		}
	}
}
