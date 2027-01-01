# dnsx

**Make private names such as `build.example.test` resolve on a computer, in
every program, without touching how other names are resolved.**

A VPN or tunnel client often has names of its own. Editing the hosts file does
not scale to a whole domain, and replacing the system's DNS server breaks other
networks. The clean way is split DNS: only your domains go to a small resolver
on this computer. Each system does that differently, and this library does it on
Linux, macOS and Windows.

Use it when your program

- connects a computer to a private network and brings that network's names
  along;
- gives local services names, each on a loopback address of its own;
- has to see all DNS queries for a while and pass on those that are not its
  own.

It is not a public or authoritative DNS server and not a DNS client: it encodes
A and AAAA answers and one question per message. If only your own process has to
know the names, a `net.Resolver` with a custom `Dial` needs no system change.

What it takes care of:

- **The system's own mechanism.** systemd-resolved, NetworkManager, resolver
  files and the dynamic store on macOS, NRPT rules on Windows. On Linux,
  `AllowResolvconf` also enables resolvconf and direct file registration.
- **Cleaning up.** `Close` takes the rules back, and `Sweep` removes those of a
  process that crashed.
- **Other programs.** `Install` reports rules that compete for the same names.
- **Forwarding.** If you register the root, queries you decline go to the
  original servers on their original interfaces. A server that only forwards
  back to you is left out.
- **Addresses.** A pool gives each of your services a stable 127.x address.

```sh
go get github.com/djylb/dnsx
```

Requires Go 1.27.3.

## Example

Answer a domain. A `Resolver` holds any number of zones, and the longest suffix
wins.

```go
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
```

Serve it and tell the system. `sockets` opens UDP and TCP on the given address;
it is in the [complete example](example_test.go).

```go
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
	if _, err := listener.System.Install(ctx, dnsx.InstallOptions{Suffixes: suffixes}); err != nil {
		return fmt.Errorf("register names: %w", err)
	}
	return nil
}
```

## Direct file registration on Linux

With `AllowResolvconf`, a system that reads servers directly from
`/etc/resolv.conf` can use your listener even without a DNS manager.
The listener handles your zones and forwards other questions using `OnDial`.
The adapter keeps the original servers after the listener for failover and
disables rotation until withdrawal. The musl resolver queries servers in parallel,
so original servers can receive private names and answer before the listener.

Call `Sweep` before opening the listener and during removal. The adapter
follows changes to the file while registered. If `System.ResolvConf()`
signals a problem, repeat `Install` to read the error.
`ErrResolvConfConflict` means another writer controls the file. The adapter
leaves the file alone for a while, then tries again and signals the result.

## Good to know

- Changing system DNS usually requires administrator rights. Depending on the
  system, binding port 53 may also require privileges.
- The adapter binds port 53 by default. Where the rules can name a port (macOS
  and systemd-resolved 246 or later), `ListenConfig.SystemPorts` lets it use
  another one, so that port 53 stays free for other programs. Pass the port of
  `Listener.Addr` to `Install`. Programs that ask `127.0.0.1:53` themselves,
  without the system resolver, then get no answer from this listener.
- Close the system adapter before the listener. If `Close` fails, keep the
  listener running and retry while registrations may still be active.
- To receive every query, install the suffix `.` where `SupportsRoot` says yes.
  Then answer all names of your zones yourself, also those that do not exist, or
  they go to the original servers.
- `ErrNotReady` means that a Linux resolver service is not up yet: try again
  later. `ErrUnsupportedOS` will not change.
- macOS binds only `127.0.0.1` by itself. Add the other loopback addresses you
  want to use there to the interface first.

See the [API reference](https://pkg.go.dev/github.com/djylb/dnsx) for the rest.

## License

[Apache-2.0](LICENSE)
