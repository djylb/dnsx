# dnsx

A DNS address-record codec and a local split-DNS resolver. The codec
handles one IN question at a time, encodes A and AAAA responses, and
honors UDP size limits. The server accepts UDP and length-prefixed TCP
queries from the local host. A TCP-only listener can supply an admission
callback and a separate handler per connection.

- `Resolver` registers zones by owner and chooses the most specific suffix.
  The first registration wins when two owners register the same suffix.
- `Loopbacks[K]` allocates stable IPv4 loopback leases for comparable keys that implement
  `encoding.BinaryAppender`.
- `Start` serves existing sockets. `ListenLocal` selects a resolver
  address, handles bind conflicts, and can fall back to loopback.
  On macOS, a busy fixed resolver address matches `ErrFixedLoopbackInUse`.
  Select on `Server.Done()` and check `Server.Err()` for a read or accept
  failure. Normal shutdown returns nil.
- `NewSystemDNS` prepares scoped DNS changes on Linux, macOS, and Windows.
  Run `Sweep` before `ListenLocal`, then `Install` once the resolver is
  serving. `Sweep` removes stale registrations for this instance and
  other instances whose owners have exited. `Open` holds an exclusive
  claim until `Close`. A competing `Open` returns an error matching
  `fs.ErrExist`. The OS releases the claim on process exit. If
  opening the adapter directly, bind the address returned by `Open`.
  System registration requires port 53. Withdraw registration with
  `Close` before shutting down the listener.
- Linux uses systemd-resolved or NetworkManager with routing-domain
  support. macOS uses per-domain resolver files, and Windows uses local
  NRPT rules.

Use `errors.Is` with `ErrNotReady` to retry discovery or opening when a
Linux resolver service is unavailable. `ErrUnsupportedOS` identifies a
platform or release without support. Both match `ErrUnavailable`.

`Install` returns `([]Overlap, error)`. A successful write may still share
a suffix with another link or NRPT rule. Each overlap identifies the
requested `Suffix`, the other link or rule by name (`Other`), and its
`Domain`. Windows reports equal or more specific rules when readable.
On Linux, the scoped backends restore a missing dedicated link or
address and refuse to configure a foreign link with the same name.
With systemd-resolved, `Install` verifies the domains after writing.

On Linux, set `SystemConfig.AllowResolvconf` to opt in to the exclusive
resolvconf fallback. It replaces the machine-wide resolver and forwards
queries outside local zones to the former upstream resolvers. Set
`OnDial` to select their physical path. Keep the local query handler
authoritative for private zones, including negative answers.

With resolvconf, abrupt termination leaves the system resolver pointing
to the stopped listener. Run
`NewSystemDNS(SystemConfig{Instance: key, AllowResolvconf: true})` followed
by `Sweep(ctx)` in the next startup or in a standalone cleanup command.
Use a bounded context. `Sweep` does not need a running DNS listener.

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

Construct a pool with `NewLoopbacks(dnsx.LoopbackConfig[K]{...})`. Use
`Assign(key)` to allocate or reactivate a keyed lease and `Keep(predicate)`
to release leases that the predicate excludes. Pass nil to release all
keyed leases. Released addresses stay reserved during the configured
hold. `Resolver()` reserves a separate address for the DNS listener.
The zero value of a key is available to `Assign` when it has a valid
binary encoding.

Persist the `LoopbackSnapshot[K]` received by `OnChange` and pass it back
as `LoopbackConfig[K].Initial` to restore addresses and release times.
The snapshot contains keyed leases in address order and the resolver
address in its own field. Use a key type whose equality survives storage and whose
binary encoding stays stable across runs. The instance and the key's
binary encoding determine the initial candidate address. Persist the
snapshot to retain the actual address selected after a collision.
The `Keep` predicate and `OnChange` run with the pool locked and must not call
pool methods. Pass the pool to `ListenLocal` in a `ListenConfig[K]`.
