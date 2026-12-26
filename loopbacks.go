package dnsx

import (
	"crypto/sha256"
	"encoding"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

// ReleaseHold is the default delay before reassigning a released address.
const ReleaseHold = 24 * time.Hour

// ErrPoolExhausted reports that every loopback address is in use or held.
var ErrPoolExhausted = errors.New("dnsx: loopback pool exhausted")

type loopbackKey interface {
	comparable
	encoding.BinaryAppender
}

// Lease describes a key's assigned address. Released is zero for active leases.
type Lease[K loopbackKey] struct {
	Released time.Time
	Addr     netip.Addr
	Key      K
}

// LoopbackSnapshot holds the leases and the separate resolver reservation.
// An invalid Resolver address represents an unassigned reservation.
// Keys must compare equal to themselves and be comparable at run time.
type LoopbackSnapshot[K loopbackKey] struct {
	Resolver netip.Addr
	Leases   []Lease[K]
}

// LoopbackConfig configures a pool under 127/8. The default is 127.100/16.
// A host is responsible for making the addresses bindable on its OS.
type LoopbackConfig[K loopbackKey] struct {
	Clock timeshim.Clock
	// OnChange receives a snapshot with leases in address order. It runs
	// synchronously with the pool locked and must not call pool methods.
	OnChange func(LoopbackSnapshot[K])
	Prefix   netip.Prefix
	// Instance selects the starting point for new allocations.
	Instance string
	// Initial restores the last snapshot from OnChange. Without it, a key gets
	// the same address again unless a collision moved it. Keys must stay equal
	// and keep their binary encoding when stored.
	Initial LoopbackSnapshot[K]
	// Hold is how long a released address stays reserved. Zero uses
	// ReleaseHold.
	Hold time.Duration
}

// Loopbacks assigns stable loopback addresses to keys that implement
// encoding.BinaryAppender. Use NewLoopbacks to construct a pool. A Loopbacks
// must not be copied after first use.
type Loopbacks[K loopbackKey] struct {
	clock    timeshim.Clock
	onChange func(LoopbackSnapshot[K])
	instance string
	byKey    map[leaseKey[K]]Lease[K]
	byIP     map[netip.Addr]leaseKey[K]
	busy     map[netip.Addr]struct{}
	prefix   netip.Prefix
	hold     time.Duration
	mu       sync.Mutex
}

type leaseKey[K loopbackKey] struct {
	key      K
	resolver bool
}

func validLeaseKey[K loopbackKey](k K) bool {
	v := reflect.ValueOf(k)
	// Equal rejects keys holding NaN, which never match themselves in a map.
	if !v.Comparable() {
		return false
	}
	return reflect.ValueOf(k).Equal(v)
}

// NewLoopbacks creates a pool and restores the assignments in c.Initial.
func NewLoopbacks[K loopbackKey](c LoopbackConfig[K]) (*Loopbacks[K], error) {
	if !c.Prefix.IsValid() {
		c.Prefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 100, 0, 0}), defaultLoopbackPrefixBits)
	}
	c.Prefix = c.Prefix.Masked()
	var invalid Errors
	if !validLoopbackPrefix(c.Prefix) {
		invalid = append(invalid, &FieldError{Field: "Prefix", Err: errLoopbackPrefix})
	}
	if c.Hold < 0 {
		invalid = append(invalid, &FieldError{Field: "Hold", Err: errNegative})
	}
	if len(invalid) != 0 {
		return nil, invalid
	}
	if c.Hold == 0 {
		c.Hold = ReleaseHold
	}
	if c.Clock == nil {
		c.Clock = timeshim.Real
	}
	l := &Loopbacks[K]{
		clock: c.Clock, onChange: c.OnChange, instance: c.Instance, prefix: c.Prefix, hold: c.Hold,
		byKey: make(map[leaseKey[K]]Lease[K]), byIP: make(map[netip.Addr]leaseKey[K]),
		busy: make(map[netip.Addr]struct{}),
	}
	invalid = l.restoreSnapshot(c.Initial)
	if len(invalid) != 0 {
		return nil, invalid
	}
	return l, nil
}

func validLoopbackPrefix(p netip.Prefix) bool {
	return p.Addr().Is4() && p.Addr().IsLoopback() && p.Bits() >= 8 && p.Bits() <= 30
}

const (
	defaultLoopbackPrefixBits = 16
	ipv4Bits                  = 32
)

func (l *Loopbacks[K]) restoreSnapshot(snapshot LoopbackSnapshot[K]) Errors {
	var invalid Errors
	if a := snapshot.Resolver; a.IsValid() {
		if l.usable(a) {
			l.record(leaseKey[K]{resolver: true}, Lease[K]{Addr: a})
		} else {
			invalid = append(invalid, &FieldError{Field: "Initial.Resolver", Err: errOutsidePool})
		}
	}
	for i, r := range snapshot.Leases {
		if err := l.restore(r); err != nil {
			invalid = append(invalid, &FieldError{Field: fmt.Sprintf("Initial.Leases[%d]", i), Err: err})
		}
	}
	return invalid
}

func (l *Loopbacks[K]) usable(a netip.Addr) bool {
	return l.prefix.Contains(a) && a.Compare(l.prefix.Addr().Next()) > 0 && l.prefix.Contains(a.Next())
}

func (l *Loopbacks[K]) restore(r Lease[K]) error {
	if !validLeaseKey(r.Key) {
		return errInvalidLeaseKey
	}
	k := leaseKey[K]{key: r.Key}
	_, duplicateAddr := l.byIP[r.Addr]
	_, duplicateKey := l.byKey[k]
	switch {
	case !l.usable(r.Addr):
		return errOutsidePool
	case duplicateAddr:
		return errDuplicateAddress
	case duplicateKey:
		return errDuplicateKey
	}
	l.record(k, r)
	return nil
}

func (l *Loopbacks[K]) record(k leaseKey[K], r Lease[K]) {
	l.byKey[k], l.byIP[r.Addr] = r, k
}

// Assign returns a key's stable address or allocates an active lease.
// Keys must compare equal to themselves and be comparable at run time.
// AppendBinary must produce a stable encoding and may be called concurrently.
func (l *Loopbacks[K]) Assign(k K) (netip.Addr, error) {
	if !validLeaseKey(k) {
		return netip.Addr{}, &FieldError{Field: "Key", Err: errInvalidKey}
	}
	encoded, err := k.AppendBinary(nil)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("dnsx: encode loopback key: %w", err)
	}
	return l.assign(leaseKey[K]{key: k}, encoded)
}

func (l *Loopbacks[K]) assign(k leaseKey[K], encoded []byte) (netip.Addr, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r, ok := l.byKey[k]; ok {
		if !r.Released.IsZero() {
			r.Released = time.Time{}
			l.byKey[k] = r
			l.changed()
		}
		return r.Addr, nil
	}
	now := l.clock.Now()
	base := binary.BigEndian.Uint32(l.prefix.Addr().AsSlice())
	size := uint32(1) << (ipv4Bits - l.prefix.Bits())
	h := sha256.New()
	_, _ = h.Write([]byte(l.instance))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(encoded)
	var digest [sha256.Size]byte
	sum := h.Sum(digest[:0])
	start := uint32(binary.BigEndian.Uint16(sum))
	if size > 1<<16 {
		start = binary.BigEndian.Uint32(sum)
	}
	for i := range size {
		var raw [4]byte
		binary.BigEndian.PutUint32(raw[:], base+((start+i)&(size-1)))
		a := netip.AddrFrom4(raw)
		if !l.usable(a) {
			continue
		}
		if _, busy := l.busy[a]; busy {
			continue
		}
		if old, ok := l.byIP[a]; ok {
			r := l.byKey[old]
			if r.Released.IsZero() || now.Sub(r.Released) < l.hold {
				continue
			}
			delete(l.byKey, old)
		}
		l.record(k, Lease[K]{Key: k.key, Addr: a})
		l.changed()
		return a, nil
	}
	return netip.Addr{}, ErrPoolExhausted
}

// Resolver returns the pool's reserved DNS listener lease.
func (l *Loopbacks[K]) Resolver() (netip.Addr, error) {
	// Preserve the probe position used for the resolver reservation.
	var encoded [9]byte
	return l.assign(leaseKey[K]{resolver: true}, encoded[:])
}

// Busy excludes an address and invalidates any lease using it.
func (l *Loopbacks[K]) Busy(a netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.usable(a) {
		return
	}
	l.busy[a] = struct{}{}
	if k, ok := l.byIP[a]; ok {
		delete(l.byKey, k)
		delete(l.byIP, a)
		l.changed()
	}
}

// ReconsiderBusy clears temporary exclusions.
func (l *Loopbacks[K]) ReconsiderBusy(addrs []netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range addrs {
		delete(l.busy, a)
	}
}

// Keep releases active keyed leases for which keep returns false. A nil
// function releases all keyed leases. The function runs with the pool locked
// and must not call pool methods.
func (l *Loopbacks[K]) Keep(keep func(K) bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, changed := l.clock.Now(), false
	for k, r := range l.byKey {
		if k.resolver || !r.Released.IsZero() || (keep != nil && keep(k.key)) {
			continue
		}
		r.Released = now
		l.byKey[k] = r
		changed = true
	}
	if changed {
		l.changed()
	}
}

func (l *Loopbacks[K]) changed() {
	if l.onChange == nil {
		return
	}
	var snapshot LoopbackSnapshot[K]
	for k, r := range l.byKey {
		if k.resolver {
			snapshot.Resolver = r.Addr
		} else {
			snapshot.Leases = append(snapshot.Leases, r)
		}
	}
	slices.SortFunc(snapshot.Leases, func(a, b Lease[K]) int {
		return a.Addr.Compare(b.Addr)
	})
	l.onChange(snapshot)
}
