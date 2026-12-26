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
- `NewSystemDNS` prepares system DNS changes on Linux, macOS, and Windows.
  Run `Sweep` before `ListenLocal`, then `Install` once the resolver is
  serving. `Sweep` removes stale registrations for this instance and
  other instances whose owners have exited. `Open` holds an exclusive
  claim until `Close`. A competing `Open` returns an error matching
  `fs.ErrExist`. The OS releases the claim on process exit. If
  opening the adapter directly, bind the address returned by `Open`.
  System registration requires port 53. Withdraw registration with
  `Close` before shutting down the listener.
- Linux uses systemd-resolved or NetworkManager with routing-domain
  support. macOS uses per-domain resolver files and the dynamic store.
  Windows uses local NRPT rules.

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

## Registering the root

After a successful `Open`, check `SupportsRoot()` on the adapter. Pass
`InstallOptions{Suffixes: []string{"."}}` to receive queries without a
more specific system rule. You can include ordinary suffixes in the same
call. An unsupported root returns `ErrRootUnsupported` and leaves the
previous registration intact. An empty list withdraws all rules.

`SystemDNS` embeds `SystemForwarder`. During global registration,
`ListenLocal` calls `Forward(ctx, wire)` for queries declined by the handler.
Answer private names locally, including negative answers. To forward
explicitly, use the same method on the open adapter. It returns the wire
reply and an error, with `ErrNoUpstream` for an empty resolver set and
`nil, nil` for inactive forwarding. The listener sends SERVFAIL on errors.

Each global registration takes an upstream snapshot before publishing
its rules. If discovery fails, the first queries wait for one shared lookup.
After two seconds (one upstream timeout), the next query starts a background
refresh and keeps using the previous snapshot. If all selected servers fail,
the query waits for a refresh and retries once only if its server list
changed. Queries try one server at a time, preferring recent successes
until the upstream list changes. `SystemConfig.Clock` controls snapshot
expiry and server timeouts.

Forwarding omits the listener and uses the original interfaces except for
loopback servers. The optional `OnDial(ctx, network, address, link)` opens
the underlying socket. Honor the supplied interface when nonempty.
Loopback servers always receive an empty link.
For systemd-resolved, the forwarder also applies the upstream port, TLS
mode and server name. Strict TLS failures never fall back to plaintext.

| Adapter | Root registration | Bare single-label address lookups |
| --- | --- | --- |
| systemd-resolved | Dedicated link with `~.` and default routing. Other links with `~.` are reported and may receive queries too. | No by default. Search domains can produce qualified queries. `ResolveUnicastSingleLabel` can enable bare queries. |
| NetworkManager | Temporary connection with `~.` under a split DNS plugin. | Follows the plugin. The caching proxy can forward bare queries unless configured to require a domain. The resolved plugin follows the preceding row. |
| resolvconf | Opt in with `AllowResolvconf`. Root requires exclusive interface support (`-x`). | Yes when the client sends the bare name, possibly after trying search domains. |
| Plain resolver file | Unsupported. | No registration. |
| Windows | Local NRPT rule. More specific rules take precedence and appear in the overlap report. Group policy can disable local rules. | The client normally appends search suffixes first. Delivery of the bare name depends on client policy. |
| macOS | Supplemental default resolver in the dynamic store. Ordinary suffixes still use resolver files. | Search domains and local discovery can handle these first. Bare delivery is not guaranteed. |

The resolvconf fallback handles all queries even for ordinary suffixes.
After abrupt termination, run `Sweep(ctx)` with the same backend options
and a bounded context before relying on system DNS. It needs no listener.
Cleanup removes owned entries and keeps current network settings, including
DHCP changes. On Linux, pending link and profile operations use `/run/dnsx`.
The resolvconf recovery record in `/var/lib/dnsx/resolvconf` survives reboot.
The macOS dynamic store resets at reboot.

## Serving queries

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
