//nolint:contextcheck,wrapcheck // The README shows these functions, with errors passed on as they are.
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
	return zones, err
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

func start(ctx context.Context, scope *lifecycle.Scope, zones *dnsx.Resolver) (dnsx.Listener, error) {
	var none dnsx.Listener
	system, err := dnsx.NewSystemDNS(dnsx.SystemConfig{Instance: "example-app"})
	if err != nil {
		return none, err
	}
	if err = system.Sweep(ctx); err != nil { // what a crash left behind
		return none, err
	}
	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Instance: "example-app"})
	if err != nil {
		return none, err
	}
	listener, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: pool, System: system,
		OnQuery: zones.Handle, OnListen: sockets,
	})
	if err != nil {
		return none, err
	}
	if listener.System == nil {
		return listener, listener.SystemError // it serves, but the system does not ask it
	}
	_, err = listener.System.Install(ctx, dnsx.InstallOptions{Suffixes: zones.Suffixes()})
	return listener, err
}

func sockets(ctx context.Context, bind netip.AddrPort) (net.PacketConn, net.Listener, error) {
	var c net.ListenConfig
	udp, err := c.ListenPacket(ctx, "udp", bind.String())
	if err != nil {
		return nil, nil, err
	}
	tcp, err := c.Listen(ctx, "tcp", bind.String())
	return udp, tcp, err // ListenLocal closes sockets that come with an error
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
	listener, err := start(ctx, scope, zones)
	defer stop(ctx, listener)
	if err != nil {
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
