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
	var r dnsx.Resolver
	err := r.Update("office", dnsx.Zone{Suffix: "example.test", OnLookup: func(q dnsx.Question) dnsx.Answer {
		if q.Name == "build.example.test" {
			return dnsx.Answer{Records: []dnsx.Record{{
				Name: q.Name + ".", Type: dnsx.TypeA, TTL: time.Minute,
				Data: netip.MustParseAddr("192.0.2.10").AsSlice(),
			}}}
		}
		return dnsx.Answer{Code: dnsx.RCodeNXDomain}
	}})
	if err != nil {
		panic(err)
	}
	answer, ok := r.Resolve(dnsx.Question{Name: "build.example.test", Type: dnsx.TypeA})
	ip, _ := netip.AddrFromSlice(answer.Records[0].Data)
	fmt.Println(ip, ok)
	// Output: 192.0.2.10 true
}

// This example needs permission to configure system DNS and bind port 53.
func ExampleListenLocal() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	scope := lifecycle.New(ctx, lifecycle.CancelOnError())
	defer func() { scope.Close(nil); <-scope.Finished() }()

	const instance = "example-app"
	const suffix = "office.example.test"
	system, err := dnsx.NewSystemDNS(dnsx.SystemConfig{Instance: instance})
	if err != nil {
		panic(err)
	}
	// The application holds an exclusive lock for instance at this point.
	if sweepErr := system.Sweep(ctx); sweepErr != nil {
		panic(sweepErr)
	}

	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Instance: instance})
	if err != nil {
		panic(err)
	}
	var zones dnsx.Resolver
	if zoneErr := zones.Update(instance, dnsx.Zone{Suffix: suffix}); zoneErr != nil {
		panic(zoneErr)
	}
	listener, err := openExampleListener(scope, pool, system, zones.Handle)
	if err != nil {
		panic(err)
	}
	defer closeExampleServer(listener.Server)
	if listener.System != nil {
		defer closeExampleSystem(ctx, listener.System)
		installExampleSystem(ctx, listener, suffix)
	}
	// Serve until the application shuts down.
}

func openExampleListener(scope *lifecycle.Scope, pool *dnsx.Loopbacks[netip.Addr], system *dnsx.System, handler dnsx.Handler) (dnsx.Listener, error) {
	listener, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: pool, System: system, OnQuery: handler,
		OnListen: openExampleSockets,
	})
	if err != nil {
		return listener, fmt.Errorf("start local DNS: %w", err)
	}
	return listener, nil
}

func openExampleSockets(ctx context.Context, bind netip.AddrPort) (net.PacketConn, net.Listener, error) {
	var sockets net.ListenConfig
	udp, err := sockets.ListenPacket(ctx, "udp", bind.String())
	if err != nil {
		return nil, nil, fmt.Errorf("listen UDP: %w", err)
	}
	tcp, err := sockets.Listen(ctx, "tcp", bind.String())
	if err != nil {
		return udp, tcp, fmt.Errorf("listen TCP: %w", err) // ListenLocal owns sockets returned with an error.
	}
	return udp, tcp, nil
}

func closeExampleServer(server *dnsx.Server) {
	if err := server.Close(); err != nil {
		panic(err)
	}
}

func closeExampleSystem(ctx context.Context, system dnsx.SystemDNS) {
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	if err := system.Close(cleanup); err != nil {
		panic(err)
	}
}

func installExampleSystem(ctx context.Context, listener dnsx.Listener, suffix string) {
	if _, err := listener.System.Install(ctx, dnsx.InstallOptions{Suffixes: []string{suffix}, Port: listener.Addr.Port()}); err != nil {
		panic(err)
	}
}
