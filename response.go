package dnsx

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
)

// Record is an IN resource record. Name is an absolute, lower-case domain with
// a final dot. Data is RDATA in wire format, with any embedded domain names
// expanded so that the data can be encoded in another message.
type Record struct {
	Name string
	Data []byte
	TTL  time.Duration
	Type Type
}

// Response is a reply to an IN question.
type Response struct {
	Answers []Record
	// NegTTL is the negative cache lifetime from the authority SOA, if any.
	NegTTL time.Duration
	ID     uint16
	RCode  RCode
}

// ParseResponse reads a complete standard DNS response and verifies that it
// matches q. The returned records do not refer to b. Malformed, mismatched
// and truncated replies return an error matching ErrInvalid.
func ParseResponse(b []byte, q Question) (Response, error) {
	if len(b) < HeaderLen || len(b) > math.MaxUint16 {
		return Response{}, responseError("invalid message length")
	}
	id := binary.BigEndian.Uint16(b)
	flags := binary.BigEndian.Uint16(b[2:])
	const responseMask = 0xfa00 // QR, opcode, TC
	if id != q.ID || flags&responseMask != 0x8000 || binary.BigEndian.Uint16(b[4:]) != 1 {
		return Response{}, responseError("invalid header, question count or transaction ID")
	}
	var queryName [255]byte
	expected, ok := appendDomain(queryName[:0], q.Name)
	if !ok {
		return Response{}, &FieldError{Field: "Question.Name", Err: errors.New("invalid DNS name")}
	}
	name, next, ok := unpackDomain(b, HeaderLen, len(b), true)
	if !ok || len(b)-next < 4 ||
		!equalDomain(name, expected) ||
		Type(binary.BigEndian.Uint16(b[next:])) != q.Type ||
		Class(binary.BigEndian.Uint16(b[next+2:])) != ClassIN {
		return Response{}, responseError("response question does not match")
	}

	r := Response{ID: id, RCode: RCode(flags & 15)}
	off := next + 4
	hasAnswer, hasSOA := false, false
	for section := range 3 {
		for range binary.BigEndian.Uint16(b[6+2*section:]) {
			record, class, end, err := readRecord(b, off)
			if err != nil {
				return Response{}, err
			}
			off = end
			switch {
			case section == 0:
				if class != ClassIN || !supportedQuestion(record.Type) {
					return Response{}, responseError("invalid answer type or class")
				}
				r.Answers = append(r.Answers, record)
				hasAnswer = hasAnswer || record.Type == q.Type
			case section == 1 && record.Type == TypeSOA && class == ClassIN:
				minimum := binary.BigEndian.Uint32(record.Data[len(record.Data)-4:])
				ttl := min(record.TTL, time.Duration(minimum)*time.Second)
				if !hasSOA || ttl < r.NegTTL {
					r.NegTTL, hasSOA = ttl, true
				}
			}
		}
	}
	if off != len(b) {
		return Response{}, responseError("trailing data")
	}
	if r.RCode != RCodeNXDomain && (r.RCode != RCodeOK || hasAnswer) {
		r.NegTTL = 0
	}
	return r, nil
}

func responseError(s string) error { return fmt.Errorf("dnsx: response: %s: %w", s, ErrInvalid) }

func readRecord(b []byte, off int) (Record, Class, int, error) {
	name, next, ok := unpackDomain(b, off, len(b), true)
	if !ok || len(b)-next < 10 {
		return Record{}, 0, 0, responseError("invalid resource record header")
	}
	typ := Type(binary.BigEndian.Uint16(b[next:]))
	class := Class(binary.BigEndian.Uint16(b[next+2:]))
	ttl := time.Duration(binary.BigEndian.Uint32(b[next+4:])) * time.Second
	start := next + 10
	end := start + int(binary.BigEndian.Uint16(b[next+8:]))
	if end > len(b) {
		return Record{}, 0, 0, responseError("truncated resource record data")
	}
	data, ok := unpackRData(b, typ, start, end, true)
	if !ok {
		return Record{}, 0, 0, responseError("invalid resource record data")
	}
	return Record{Name: domainString(name), Type: typ, TTL: ttl, Data: data}, class, end, nil
}

// unpackRData expands names where the RR layout gives their positions. All
// other RDATA is opaque; pointer-looking bytes inside it are ordinary data.
func unpackRData(b []byte, typ Type, start, end int, compressed bool) ([]byte, bool) {
	data := b[start:end]
	prefix, names, tail := 0, 0, 0
	switch typ {
	case TypeA:
		if len(data) != 4 {
			return nil, false
		}
	case TypeAAAA:
		if len(data) != 16 {
			return nil, false
		}
	case TypeTXT:
		for off := 0; off < len(data); {
			off += 1 + int(data[off])
			if off > len(data) {
				return nil, false
			}
		}
		if len(data) == 0 {
			return nil, false
		}
	case TypeNS, TypeCNAME, TypePTR, 3, 4, 7, 8, 9, 39: // MD, MF, MB, MG, MR, DNAME
		names = 1
	case TypeSOA:
		names, tail = 2, 20
	case 14, 17: // MINFO, RP
		names = 2
	case TypeMX, 18, 21, 36: // AFSDB, RT, KX
		prefix, names = 2, 1
	case TypeSRV:
		prefix, names = 6, 1
	case 26: // PX
		prefix, names = 2, 2
	case 24, 46: // SIG, RRSIG
		prefix, names, tail = 18, 1, -1
	case 30, 47: // NXT, NSEC
		names, tail = 1, -1
	case 35: // NAPTR: order, preference, three character strings, replacement
		prefix, names = 4, 1
		for range 3 {
			if prefix >= len(data) {
				return nil, false
			}
			prefix += 1 + int(data[prefix])
		}
	case 64, 65: // SVCB, HTTPS
		prefix, names, tail = 2, 1, -1
	}
	if names == 0 {
		if compressed {
			data = slices.Clone(data)
		}
		return data, true
	}
	if prefix > len(data) {
		return nil, false
	}
	var expanded []byte
	if compressed {
		expanded = slices.Clone(data[:prefix])
	}
	off := start + prefix
	for range names {
		name, next, ok := unpackDomain(b, off, end, compressed)
		if !ok {
			return nil, false
		}
		if compressed {
			expanded = append(expanded, name...)
		}
		off = next
	}
	if tail >= 0 && end-off != tail {
		return nil, false
	}
	if !compressed {
		return data, true
	}
	return append(expanded, b[off:end]...), true
}

// unpackDomain reads a bounded wire name. Following a pointer shrinks the
// search range to bytes earlier in the message, so even pointer-only cycles
// end immediately and the uncompressed name never exceeds 255 bytes.
func unpackDomain(b []byte, off, end int, compressed bool) ([]byte, int, bool) {
	next := -1
	var name []byte
	for off < end {
		n := int(b[off])
		switch {
		case n == 0:
			if next < 0 {
				next = off + 1
			}
			return append(name, 0), next, true
		case n >= 192:
			if !compressed || off+1 >= end {
				return nil, 0, false
			}
			p := (n&63)<<8 | int(b[off+1])
			if p < HeaderLen || p >= off {
				return nil, 0, false
			}
			if next < 0 {
				next = off + 2
			}
			off, end = p, off
		case n > 63 || off+1+n >= end || len(name)+1+n >= 255:
			return nil, 0, false
		default:
			name = append(name, b[off:off+1+n]...)
			off += 1 + n
		}
	}
	return nil, 0, false
}

func domainString(wire []byte) string {
	if wire[0] == 0 {
		return "."
	}
	var name strings.Builder
	for off := 0; wire[off] != 0; {
		n := int(wire[off])
		for _, b := range wire[off+1 : off+1+n] {
			switch {
			case 'A' <= b && b <= 'Z':
				name.WriteByte(b + 'a' - 'A')
			case b <= ' ' || b >= 127 || b == '.' || b == '\\':
				name.WriteByte('\\')
				name.WriteByte('0' + b/100)
				name.WriteByte('0' + b/10%10)
				name.WriteByte('0' + b%10)
			default:
				name.WriteByte(b)
			}
		}
		name.WriteByte('.')
		off += 1 + n
	}
	return name.String()
}

func appendDomain(dst []byte, name string) ([]byte, bool) {
	start := len(dst)
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return append(dst, 0), true
	}
	for label := range strings.SplitSeq(name, ".") {
		n := len(dst)
		dst = append(dst, 0)
		for i := 0; i < len(label); i++ {
			b := label[i]
			if b == '\\' {
				if len(label)-i < 4 {
					return nil, false
				}
				a, c, d := label[i+1]-'0', label[i+2]-'0', label[i+3]-'0'
				v := int(a)*100 + int(c)*10 + int(d)
				if a > 9 || c > 9 || d > 9 || v > 255 {
					return nil, false
				}
				b = byte(v)
				i += 3
			}
			dst = append(dst, b)
			if len(dst)-n > 64 || len(dst)-start >= 255 {
				return nil, false
			}
		}
		if len(dst)-n == 1 {
			return nil, false
		}
		dst[n] = byte(len(dst) - n - 1)
	}
	return append(dst, 0), true
}

func equalDomain(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	for i, c := range a {
		if lowerASCII(c) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}
