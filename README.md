# dnsx

A DNS address-record codec and a local split-DNS resolver. The codec
handles one IN question at a time, encodes A and AAAA responses, and
honors UDP size limits. The server accepts UDP and length-prefixed TCP
queries from the local host. A TCP-only listener can supply an admission
callback and a separate handler per connection.

- `Resolver` registers zones by owner and chooses the most specific suffix.
  The first registration wins when two owners register the same suffix.
- `Loopbacks` allocates sticky IPv4 loopback leases. An optional snapshot
  callback lets a host persist assignments and the reuse hold.
- `Start` serves existing sockets. `ListenLocal` selects a resolver
  address, handles bind conflicts, and can fall back to loopback.
- `NewSystemDNS` prepares scoped DNS changes on Linux, macOS, and Windows.
  Use the system adapter under an exclusive instance lock. Run `Sweep`,
  then `ListenLocal`, then `Install` once the resolver is serving. If
  opening the adapter directly, bind the address returned by `Open`.
  System registration requires port 53. Withdraw registration with
  `Close` before shutting down the listener.
- Linux uses systemd-resolved or NetworkManager with routing-domain
  support. The resolved backend uses `tunx/routedrv` to manage its
  instance-tagged dummy link. macOS uses per-domain resolver files, and
  Windows uses local NRPT rules.

On Linux, set `SystemConfig.AllowResolvconf` to opt in to the exclusive
resolvconf fallback. It replaces the machine-wide resolver and forwards
queries outside local zones to the former upstream resolvers. Set
`OnDial` to select their physical path. Keep the local query handler
authoritative for private zones, including negative answers.

With resolvconf, abrupt termination leaves the system resolver pointing
to the stopped listener. Under the same exclusive instance lock, run
`NewSystemDNS(SystemConfig{Instance: key, AllowResolvconf: true})` followed
by `Sweep(ctx)` in the next startup or in a standalone cleanup command.
Use the same instance key and a bounded context. `Sweep` does not need
a running DNS listener.

UDP serves up to `MaxInflight` queries concurrently (64 by default).
When all slots are in use it drops the new datagram, allowing the client
to retry. Query handlers and upstream forwarders may be called concurrently.

```go
var resolver dnsx.Resolver
err := resolver.Update("office", dnsx.Zone{
    Suffix: "example.test",
    OnLookup: func(q dnsx.Question) dnsx.Answer {
        if q.Name == "build.example.test" {
            return dnsx.Answer{Records: []dnsx.Record{{
                Name: q.Name + ".", Type: dnsx.TypeA, TTL: time.Minute,
                Data: netip.MustParseAddr("192.0.2.10").AsSlice(),
            }}}
        }
        return dnsx.Answer{Code: dnsx.RCodeNXDomain}
    },
})
```

Run the complete example with `go test -run Example`. Use administrator
permissions for system DNS changes. When binding addresses outside the
system's default loopback configuration, arrange the corresponding
interface addresses before listening.
