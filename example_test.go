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
	if err := system.Sweep(ctx); err != nil {
		panic(err)
	}

	pool, err := dnsx.NewLoopbacks(dnsx.LoopbackConfig[netip.Addr]{Instance: instance})
	if err != nil {
		panic(err)
	}
	var zones dnsx.Resolver
	if err := zones.Update(instance, dnsx.Zone{Suffix: suffix}); err != nil {
		panic(err)
	}
	var sockets net.ListenConfig
	listener, err := dnsx.ListenLocal(dnsx.ListenConfig[netip.Addr]{
		Scope: scope, Loopbacks: pool, System: system, OnQuery: zones.Handle,
		OnListen: func(ctx context.Context, bind netip.AddrPort) (net.PacketConn, net.Listener, error) {
			udp, err := sockets.ListenPacket(ctx, "udp", bind.String())
			if err != nil {
				return nil, nil, err
			}
			tcp, err := sockets.Listen(ctx, "tcp", bind.String())
			return udp, tcp, err // ListenLocal also owns sockets returned with an error.
		},
	})
	if err != nil {
		panic(err)
	}
	defer func() {
		if err := listener.Server.Close(); err != nil {
			panic(err)
		}
	}()
	if listener.System == nil {
		return // the local resolver is still available at listener.Addr
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if err := listener.System.Close(cleanup); err != nil {
			panic(err)
		}
	}()
	if err := listener.System.Install(ctx, dnsx.InstallOptions{Suffixes: []string{suffix}, Port: listener.Addr.Port()}); err != nil {
		panic(err)
	}
	// Serve until the application shuts down.
}
