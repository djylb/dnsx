package dnsx

import (
	"encoding/binary"
	"errors"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RCode is a DNS response code.
type RCode uint8

// Response codes.
const (
	RCodeOK         RCode = 0
	RCodeFormErr    RCode = 1
	RCodeServFail   RCode = 2
	RCodeNXDomain   RCode = 3
	RCodeNotImp     RCode = 4
	RCodeRefused    RCode = 5
	RCodeBadVersion RCode = 16
)

// Type is a DNS record type. Unknown types retain their wire value.
type Type uint16

// Address record types.
const (
	TypeA    Type = 1
	TypeAAAA Type = 28
)

func (t Type) String() string {
	switch t {
	case TypeA:
		return "A"
	case TypeAAAA:
		return "AAAA"
	default:
		return "TYPE" + strconv.Itoa(int(t))
	}
}

// Class is a DNS record class.
type Class uint16

// ClassIN is the Internet class, the only class served by this codec.
const ClassIN Class = 1

// HeaderLen is the length of a DNS message header.
const HeaderLen = 12

// Query is a parsed DNS query.
type Query struct {
	qname []byte // the question's name as on the wire; nil when unparsed
	// Name is the question's name: lower case, dotted, no final dot.
	Name    string
	ID      uint16
	Type    Type
	udpSize uint16
	edns    bool
	rd      bool
}

// ParseQuery reads a DNS query; ok false: not one to answer (a response,
// too short); rcode != 0: answer with that code (no single IN question,
// not a standard query).
func ParseQuery(b []byte) (Query, RCode, bool) {
	if len(b) < HeaderLen {
		return Query{}, 0, false
	}
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&0x8000 != 0 {
		return Query{}, 0, false
	}
	x := Query{ID: binary.BigEndian.Uint16(b), rd: flags&0x0100 != 0, udpSize: 512}
	if (flags>>11)&0xf != 0 {
		return x, RCodeNotImp, true
	}
	if binary.BigEndian.Uint16(b[4:]) != 1 {
		return x, RCodeFormErr, true
	}
	var labels []string
	off := HeaderLen
	for {
		if off >= len(b) {
			return x, RCodeFormErr, true
		}
		n := int(b[off])
		if n == 0 {
			off++
			break
		}
		if n > 63 || off+1+n > len(b) || off+1+n-HeaderLen > 254 {
			return x, RCodeFormErr, true // also a compression pointer: never in a question
		}
		label := string(b[off+1 : off+1+n])
		// Keep a literal dot inside a label from becoming a domain separator.
		if strings.ContainsAny(label, ".\\") {
			return x, RCodeFormErr, true
		}
		labels = append(labels, label)
		off += 1 + n
	}
	if off+4 > len(b) || binary.BigEndian.Uint16(b[off+2:]) != uint16(ClassIN) {
		return x, RCodeFormErr, true
	}
	if flags&0x0200 != 0 || binary.BigEndian.Uint16(b[6:]) != 0 || binary.BigEndian.Uint16(b[8:]) != 0 {
		return x, RCodeFormErr, true
	}
	x.qname, x.Type = slices.Clone(b[HeaderLen:off]), Type(binary.BigEndian.Uint16(b[off:]))
	udpSize, version, edns, ok := queryUDPSize(b, off+4)
	if !ok {
		return x, RCodeFormErr, true
	}
	x.edns, x.udpSize = edns, udpSize
	if version != 0 {
		return x, RCodeBadVersion, true
	}
	x.Name = strings.ToLower(strings.Join(labels, "."))
	return x, RCodeOK, true
}

// Reply builds the response to x: rcode, and for success the addresses
// of the question's type (an empty answer when none fits). The question
// is echoed as asked, its case kept (0x20 randomisation).
func Reply(x Query, rc RCode, addrs []netip.Addr, ttl time.Duration) []byte {
	return reply(x, rc, addrs, ttl, math.MaxUint16)
}

// ReplyUDP bounds the response to the query's UDP limit and sets TC if needed.
// The default is 512 bytes. EDNS advertisements are clamped to 512–1232 bytes
// to reduce IP fragmentation.
func ReplyUDP(x Query, rc RCode, addrs []netip.Addr, ttl time.Duration) []byte {
	return reply(x, rc, addrs, ttl, int(max(x.udpSize, 512)))
}

func reply(x Query, rc RCode, addrs []netip.Addr, ttl time.Duration, limit int) []byte {
	b := make([]byte, HeaderLen, 512)
	binary.BigEndian.PutUint16(b, x.ID)
	flags := uint16(0x8000|0x0080) | uint16(rc&15) // QR, RA
	if x.rd {
		flags |= 0x0100
	}
	binary.BigEndian.PutUint16(b[2:], flags)
	if x.qname == nil {
		return b
	}
	binary.BigEndian.PutUint16(b[4:], 1)
	b = append(b, x.qname...)
	b = binary.BigEndian.AppendUint16(b, uint16(x.Type))
	b = binary.BigEndian.AppendUint16(b, uint16(ClassIN))
	if x.edns {
		limit -= 11
	}
	if rc != RCodeOK {
		return finishReply(x, b, rc)
	}
	secs := uint32(min(max(ttl/time.Second, 0), math.MaxUint32))
	var n uint16
	for _, a := range addrs {
		var rdata []byte
		switch {
		case x.Type == TypeA && a.Is4():
			v := a.As4()
			rdata = v[:]
		case x.Type == TypeAAAA && a.Is6() && !a.Is4In6():
			v := a.As16()
			rdata = v[:]
		default:
			continue
		}
		if len(b)+12+len(rdata) > limit {
			binary.BigEndian.PutUint16(b[2:], flags|0x0200)
			break
		}
		b = append(b, 0xc0, HeaderLen) // the question's name
		b = binary.BigEndian.AppendUint16(b, uint16(x.Type))
		b = binary.BigEndian.AppendUint16(b, uint16(ClassIN))
		b = binary.BigEndian.AppendUint32(b, secs)
		b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
		b = append(b, rdata...)
		n++
	}
	binary.BigEndian.PutUint16(b[6:], n)
	return finishReply(x, b, rc)
}

// NewQuery constructs a standard recursive IN query for an ASCII domain.
func NewQuery(q Question) ([]byte, error) {
	name := strings.TrimSuffix(q.Name, ".")
	b := make([]byte, HeaderLen, 64)
	binary.BigEndian.PutUint16(b, q.ID)
	binary.BigEndian.PutUint16(b[2:], 0x0100)
	binary.BigEndian.PutUint16(b[4:], 1)
	if name != "" {
		if !validName(name) {
			return nil, &FieldError{Field: "Name", Err: errors.New("invalid DNS name")}
		}
		for label := range strings.SplitSeq(name, ".") {
			b = append(b, byte(len(label)))
			b = append(b, label...)
		}
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(q.Type))
	return binary.BigEndian.AppendUint16(b, uint16(ClassIN)), nil
}

func validName(name string) bool {
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for _, c := range label {
			switch {
			case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
			default:
				return false
			}
		}
	}
	return true
}

func finishReply(q Query, b []byte, code RCode) []byte {
	if q.edns {
		binary.BigEndian.PutUint16(b[10:], 1)
		b = append(b, 0, 0, 41) // root owner, OPT type
		b = binary.BigEndian.AppendUint16(b, q.udpSize)
		b = binary.BigEndian.AppendUint32(b, uint32(code>>4)<<24)
		b = binary.BigEndian.AppendUint16(b, 0)
	}
	return b
}

func queryUDPSize(b []byte, off int) (size uint16, version byte, opt, ok bool) {
	size = 512
	for range binary.BigEndian.Uint16(b[10:]) {
		start := off
		next, valid := skipName(b, off)
		if !valid || len(b)-next < 10 {
			return 0, 0, false, false
		}
		off = next
		if binary.BigEndian.Uint16(b[off:]) == 41 {
			if opt || b[start] != 0 {
				return 0, 0, false, false
			}
			opt = true
			version = b[off+5]
			size = min(max(binary.BigEndian.Uint16(b[off+2:]), 512), 1232)
		}
		off += 10 + int(binary.BigEndian.Uint16(b[off+8:]))
		if off > len(b) {
			return 0, 0, false, false
		}
	}
	return size, version, opt, off == len(b)
}

func skipName(b []byte, off int) (int, bool) {
	start := off
	for off < len(b) {
		n := int(b[off])
		switch {
		case n == 0:
			return off + 1, true
		case n >= 192 && off+1 < len(b):
			pointer := (n&63)<<8 | int(b[off+1])
			return off + 2, pointer >= HeaderLen && pointer < start
		case n > 63:
			return 0, false
		}
		off += 1 + n
		if off-start > 254 {
			return 0, false
		}
	}
	return 0, false
}

// LimitUDP truncates a response exceeding the same UDP limit as ReplyUDP
// to its question and sets TC.
func LimitUDP(q, response []byte) []byte {
	x, _, ok := ParseQuery(q)
	if !ok || len(response) <= int(x.udpSize) {
		return response
	}
	b := ReplyUDP(x, RCode(binary.BigEndian.Uint16(response[2:])&15), nil, 0)
	binary.BigEndian.PutUint16(b[2:], binary.BigEndian.Uint16(b[2:])|0x0200)
	return b
}
