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
  Call `Sweep` at startup with exclusive ownership of the instance key,
  `Install` after binding, and `Close` on shutdown. Linux uses a
  systemd-resolved link or a transient NetworkManager profile when its
  DNS manager supports routing domains. On Linux hosts managed by
  resolvconf, the local listener forwards names outside its zones over
  the original resolver sockets. Supply `SystemConfig.OnDial` to select
  an upstream path. macOS uses per-domain resolver files, and Windows
  uses local NRPT rules. The caller can still serve queries at the local
  listener when the system facility is unavailable.

```go
var resolver dnsx.Resolver
err := resolver.Update("office", dnsx.Zone{
    Suffix: "example.test",
    OnLookup: func(q dnsx.Question) dnsx.Answer {
        if q.Name == "build.example.test" {
            return dnsx.Answer{Addrs: []netip.Addr{netip.MustParseAddr("192.0.2.10")}}
        }
        return dnsx.Answer{Code: dnsx.RCodeNXDomain}
    },
})
```

Run the complete example with `go test -run Example`. Use administrator
permissions for system DNS changes. When binding addresses outside the
system's default loopback configuration, arrange the corresponding
interface addresses before listening.
