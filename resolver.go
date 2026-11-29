package dnsx

import (
	"errors"
	"slices"
	"strings"
	"sync"
)

// Question is a DNS question.
type Question struct {
	Name string
	ID   uint16
	Type Type
}

// Answer is the result of looking up a name inside a zone.
type Answer struct {
	Records []Record
	Code    RCode
}

// Zone answers names under Suffix. A nil OnLookup returns NXDOMAIN.
type Zone struct {
	OnLookup func(Question) Answer
	Suffix   string
}

// Resolver installs local zones. The longest suffix wins. The first
// registration wins ties until it is removed. Its zero value is ready to use.
type Resolver struct {
	zones map[string]Zone
	order []string
	mu    sync.RWMutex
}

// Update replaces id's zone, or removes it if zone.Suffix is empty.
func (r *Resolver) Update(id string, zone Zone) error {
	if id == "" {
		return &FieldError{Field: "ID", Err: errors.New("must be nonempty")}
	}
	if zone.Suffix != "" {
		zone.Suffix = normalize(zone.Suffix)
		if !validName(zone.Suffix) {
			return &FieldError{Field: "Zone.Suffix", Err: errors.New("invalid DNS suffix")}
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if zone.Suffix == "" {
		delete(r.zones, id)
		r.order = slices.DeleteFunc(r.order, func(x string) bool { return x == id })
		return nil
	}
	if r.zones == nil {
		r.zones = make(map[string]Zone)
	}
	if _, ok := r.zones[id]; !ok {
		r.order = append(r.order, id)
	}
	r.zones[id] = zone
	return nil
}

func normalize(name string) string { return strings.ToLower(strings.TrimSuffix(name, ".")) }

// Owner returns the id of the first registration for suffix.
func (r *Resolver) Owner(suffix string) string {
	suffix = normalize(suffix)
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, id := range r.order {
		if r.zones[id].Suffix == suffix {
			return id
		}
	}
	return ""
}

// Suffixes returns the distinct configured suffixes in lexical order.
func (r *Resolver) Suffixes() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.zones))
	for _, z := range r.zones {
		out = append(out, z.Suffix)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Resolve answers q if its name is inside a zone. The zone apex exists
// even when its lookup function has no data for it.
func (r *Resolver) Resolve(q Question) (Answer, bool) {
	q.Name = normalize(q.Name)
	r.mu.RLock()
	var chosen Zone
	for _, id := range r.order {
		z := r.zones[id]
		if len(z.Suffix) > len(chosen.Suffix) && (q.Name == z.Suffix || strings.HasSuffix(q.Name, "."+z.Suffix)) {
			chosen = z
		}
	}
	r.mu.RUnlock()
	if chosen.Suffix == "" {
		return Answer{}, false
	}
	if !supportedQuestion(q.Type) {
		return Answer{Code: RCodeNotImp}, true
	}
	if chosen.OnLookup == nil {
		if q.Name == chosen.Suffix {
			return Answer{}, true
		}
		return Answer{Code: RCodeNXDomain}, true
	}
	return chosen.OnLookup(q), true
}

// Handle answers an applicable wire query.
func (r *Resolver) Handle(b []byte) ([]byte, bool) {
	q, code, ok := ParseQuery(b)
	if !ok {
		return nil, false
	}
	if code != RCodeOK {
		return Reply(q, code, nil), true
	}
	a, ok := r.Resolve(Question{Name: q.Name, ID: q.ID, Type: q.Type})
	if !ok {
		return nil, false
	}
	return Reply(q, a.Code, a.Records), true
}
