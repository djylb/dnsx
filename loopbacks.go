package dnsx

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/djylb/timeshim"
)

// ReleaseHold is the default delay before reassigning a released address.
const ReleaseHold = 24 * time.Hour

// ErrPoolExhausted reports that every loopback address is in use or held.
var ErrPoolExhausted = errors.New("dnsx: loopback pool exhausted")

// LeaseKey identifies a client within a group. The zero key is reserved
// for the DNS listener.
type LeaseKey struct {
	Group string
	ID    int64
}

// Lease describes an assigned address and when it was released.
type Lease struct {
	Released time.Time
	Addr     netip.Addr
	Key      LeaseKey
}

// LoopbackConfig configures a pool under 127/8. The default is 127.100/16.
// A host is responsible for making the addresses bindable on its OS.
type LoopbackConfig struct {
	Clock    timeshim.Clock
	Instance string
	Prefix   netip.Prefix
	Initial  []Lease
	Hold     time.Duration
	// OnChange receives an ordered snapshot during the operation. It must
	// return before the operation continues and must not reenter the pool.
	OnChange func([]Lease)
}

// Loopbacks assigns stable loopback addresses to keys.
type Loopbacks struct {
	cfg   LoopbackConfig
	byKey map[LeaseKey]Lease
	byIP  map[netip.Addr]LeaseKey
	busy  map[netip.Addr]struct{}
	mu    sync.Mutex
}

// NewLoopbacks restores a pool from its initial leases.
func NewLoopbacks(c LoopbackConfig) (*Loopbacks, error) {
	if !c.Prefix.IsValid() {
		c.Prefix = netip.PrefixFrom(netip.AddrFrom4([4]byte{127, 100, 0, 0}), 16)
	}
	c.Prefix = c.Prefix.Masked()
	var invalid Errors
	if !c.Prefix.Addr().Is4() || !c.Prefix.Addr().IsLoopback() || c.Prefix.Bits() < 8 || c.Prefix.Bits() > 30 {
		invalid = append(invalid, &FieldError{Field: "Prefix", Err: errors.New("must be an IPv4 loopback prefix with usable addresses")})
	}
	if c.Hold < 0 {
		invalid = append(invalid, &FieldError{Field: "Hold", Err: errors.New("must be nonnegative")})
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
	initial := c.Initial
	c.Initial = nil
	l := &Loopbacks{cfg: c, byKey: make(map[LeaseKey]Lease), byIP: make(map[netip.Addr]LeaseKey), busy: make(map[netip.Addr]struct{})}
	for i, a := range initial {
		_, duplicateAddr := l.byIP[a.Addr]
		_, duplicateKey := l.byKey[a.Key]
		var err error
		switch {
		case !l.usable(a.Addr):
			err = errors.New("address outside usable pool")
		case duplicateAddr:
			err = errors.New("duplicate address")
		case duplicateKey:
			err = errors.New("duplicate key")
		default:
			l.byKey[a.Key], l.byIP[a.Addr] = a, a.Key
		}
		if err != nil {
			invalid = append(invalid, &FieldError{Field: fmt.Sprintf("Initial[%d]", i), Err: err})
		}
	}
	if len(invalid) != 0 {
		return nil, invalid
	}
	return l, nil
}

func (l *Loopbacks) usable(a netip.Addr) bool {
	return l.cfg.Prefix.Contains(a) && a.Compare(l.cfg.Prefix.Addr().Next()) > 0 && l.cfg.Prefix.Contains(a.Next())
}

// Assign returns a key's stable address or allocates an active lease.
func (l *Loopbacks) Assign(k LeaseKey) (netip.Addr, error) {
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
	now := l.cfg.Clock.Now()
	base := binary.BigEndian.Uint32(l.cfg.Prefix.Addr().AsSlice())
	size := uint32(1) << (32 - l.cfg.Prefix.Bits())
	h := sha256.New()
	_, _ = h.Write([]byte(l.cfg.Instance))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(k.Group))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write(binary.BigEndian.AppendUint64(nil, uint64(k.ID)))
	digest := h.Sum(nil)
	start := uint32(binary.BigEndian.Uint16(digest))
	if size > 1<<16 {
		start = binary.BigEndian.Uint32(digest)
	}
	for i := uint32(0); i < size; i++ {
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
			if r.Released.IsZero() || now.Sub(r.Released) < l.cfg.Hold {
				continue
			}
			delete(l.byKey, old)
		}
		l.byKey[k], l.byIP[a] = Lease{Key: k, Addr: a}, k
		l.changed()
		return a, nil
	}
	return netip.Addr{}, ErrPoolExhausted
}

// Resolver returns the pool's reserved DNS listener lease.
func (l *Loopbacks) Resolver() (netip.Addr, error) { return l.Assign(LeaseKey{}) }

// Busy excludes an address and invalidates any lease using it.
func (l *Loopbacks) Busy(a netip.Addr) {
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
func (l *Loopbacks) ReconsiderBusy(addrs []netip.Addr) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, a := range addrs {
		delete(l.busy, a)
	}
}

// Keep releases unlisted IDs in a group.
func (l *Loopbacks) Keep(group string, ids []int64) {
	active := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		active[id] = struct{}{}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now, changed := l.cfg.Clock.Now(), false
	for k, r := range l.byKey {
		if k == (LeaseKey{}) || k.Group != group || !r.Released.IsZero() {
			continue
		}
		if _, ok := active[k.ID]; ok {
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

func (l *Loopbacks) changed() {
	if l.cfg.OnChange == nil {
		return
	}
	s := make([]Lease, 0, len(l.byKey))
	for _, r := range l.byKey {
		s = append(s, r)
	}
	slices.SortFunc(s, func(a, b Lease) int {
		return cmp.Or(cmp.Compare(a.Key.Group, b.Key.Group), cmp.Compare(a.Key.ID, b.Key.ID))
	})
	l.cfg.OnChange(s)
}
