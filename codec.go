package dnsx

import (
	"encoding/binary"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"
)

// RCode is a DNS response code, including the twelve-bit EDNS extension.
type RCode uint16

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

// Common record types.
const (
	TypeA     Type = 1
	TypeNS    Type = 2
	TypeCNAME Type = 5
	TypeSOA   Type = 6
	TypePTR   Type = 12
	TypeMX    Type = 15
	TypeTXT   Type = 16
	TypeAAAA  Type = 28
	TypeSRV   Type = 33
)

// String returns the record mnemonic or TYPE followed by the decimal code.
func (t Type) String() string {
	typeNames := [...]string{
		TypeA:     "A",
		TypeNS:    "NS",
		TypeCNAME: "CNAME",
		TypeSOA:   "SOA",
		TypePTR:   "PTR",
		TypeMX:    "MX",
		TypeTXT:   "TXT",
		TypeAAAA:  "AAAA",
		TypeSRV:   "SRV",
	}
	if int(t) < len(typeNames) && typeNames[t] != "" {
		return typeNames[t]
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// Class is a DNS record class.
type Class uint16

// ClassIN is the Internet class, the only class served by this codec.
const ClassIN Class = 1

// HeaderLen is the length of a DNS message header.
const HeaderLen = 12

const (
	initialQueryCapacity   = 64
	defaultUDPSize         = 512
	maxEDNSUDPSize         = 1232
	questionFieldsLen      = 4
	recordFieldsLen        = 10
	optRecordLen           = 1 + recordFieldsLen
	typeOPT                = 41
	typeTKEY               = 249
	typeTSIG               = 250
	typeIXFR               = 251
	typeAXFR               = 252
	typeMAILB              = 253
	typeMAILA              = 254
	typeANY                = 255
	flagResponse           = 0x8000
	flagTruncated          = 0x0200
	flagRecursionAvailable = 0x0080
	flagRecursionDesired   = 0x0100
	opcodeMask             = 0x7800
	rcodeMask              = 0xf
	rcodeBits              = 4
	extendedRCodeShift     = 24
	maxDomainTextLen       = 253
	maxDomainWireLen       = 255
	maxLabelLen            = 63
	pointerTag             = 192
	pointerLen             = 2
	byteBits               = 8
)

// Query is a parsed DNS query.
type Query struct {
	// Name is the question's name: lower case, dotted, no final dot.
	Name    string
	qname   []byte // the question's name as on the wire; nil when unparsed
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
	if flags&flagResponse != 0 {
		return Query{}, 0, false
	}
	x := Query{ID: binary.BigEndian.Uint16(b), rd: flags&flagRecursionDesired != 0, udpSize: defaultUDPSize}
	if flags&opcodeMask != 0 {
		return x, RCodeNotImp, true
	}
	if binary.BigEndian.Uint16(b[4:]) != 1 {
		return x, RCodeFormErr, true
	}
	return parseQuestion(b, x, flags)
}

func parseQuestion(b []byte, x Query, flags uint16) (Query, RCode, bool) {
	labels, off, valid := queryLabels(b)
	if !valid {
		return x, RCodeFormErr, true
	}
	if off+questionFieldsLen > len(b) || binary.BigEndian.Uint16(b[off+2:]) != uint16(ClassIN) {
		return x, RCodeFormErr, true
	}
	if flags&flagTruncated != 0 || binary.BigEndian.Uint16(b[6:]) != 0 || binary.BigEndian.Uint16(b[8:]) != 0 {
		return x, RCodeFormErr, true
	}
	x.qname, x.Type = slices.Clone(b[HeaderLen:off]), Type(binary.BigEndian.Uint16(b[off:]))
	udpSize, version, edns, ok := queryUDPSize(b, off+questionFieldsLen)
	if !ok {
		return x, RCodeFormErr, true
	}
	x.edns, x.udpSize = edns, udpSize
	if version != 0 {
		return x, RCodeBadVersion, true
	}
	x.Name = strings.ToLower(strings.Join(labels, "."))
	if !supportedQuestion(x.Type) {
		return x, RCodeNotImp, true
	}
	return x, RCodeOK, true
}

func queryLabels(b []byte) ([]string, int, bool) {
	var labels []string
	off := HeaderLen
	for {
		if off >= len(b) {
			return nil, 0, false
		}
		n := int(b[off])
		if n == 0 {
			off++
			break
		}
		if n > maxLabelLen || off+1+n > len(b) || off+1+n-HeaderLen >= maxDomainWireLen {
			return nil, 0, false // also a compression pointer: never in a question
		}
		label := string(b[off+1 : off+1+n])
		// Keep a literal dot inside a label from becoming a domain separator.
		if strings.ContainsAny(label, ".\\") {
			return nil, 0, false
		}
		labels = append(labels, label)
		off += 1 + n
	}
	return labels, off, true
}

// Reply builds a response echoing the original question. Records have IN
// class; malformed records and protocol-control records are skipped.
func Reply(x Query, rc RCode, records []Record) []byte {
	return reply(x, rc, records, math.MaxUint16)
}

// ReplyUDP bounds the response to the query's UDP limit and sets TC if needed.
// The default is 512 bytes. EDNS advertisements are clamped to 512–1232 bytes
// to reduce IP fragmentation.
func ReplyUDP(x Query, rc RCode, records []Record) []byte {
	return reply(x, rc, records, int(max(x.udpSize, defaultUDPSize)))
}

func supportedQuestion(t Type) bool {
	switch t {
	case 0, typeOPT, typeTKEY, typeTSIG, typeIXFR, typeAXFR, typeMAILB, typeMAILA, typeANY:
		return false
	default:
		return true
	}
}

func reply(x Query, rc RCode, records []Record, limit int) []byte {
	b := make([]byte, HeaderLen, defaultUDPSize)
	binary.BigEndian.PutUint16(b, x.ID)
	flags := uint16(flagResponse|flagRecursionAvailable) | uint16(rc&rcodeMask) // QR, RA
	if x.rd {
		flags |= flagRecursionDesired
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
		limit -= optRecordLen
	}
	if rc != RCodeOK {
		return finishReply(x, b, rc)
	}
	return finishReply(x, appendAnswers(b, x, records, limit, flags), rc)
}

func appendAnswers(b []byte, x Query, records []Record, limit int, flags uint16) []byte {
	var n uint16
	for i := range records {
		r := &records[i]
		if !supportedQuestion(r.Type) || len(r.Data) > math.MaxUint16 {
			continue
		}
		var scratch [maxDomainWireLen]byte
		owner, ok := appendDomain(scratch[:0], r.Name)
		if !ok {
			continue
		}
		if _, ok = unpackRData(r.Data, r.Type, 0, len(r.Data), false); !ok {
			continue
		}
		if equalDomain(owner, x.qname) {
			owner = []byte{0xc0, HeaderLen}
		}
		if len(b)+len(owner)+recordFieldsLen+len(r.Data) > limit {
			binary.BigEndian.PutUint16(b[2:], flags|flagTruncated)
			break
		}
		b = append(b, owner...)
		b = binary.BigEndian.AppendUint16(b, uint16(r.Type))
		b = binary.BigEndian.AppendUint16(b, uint16(ClassIN))
		b = binary.BigEndian.AppendUint32(b, uint32(min(max(r.TTL/time.Second, 0), math.MaxUint32)))
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.Data)&math.MaxUint16))
		b = append(b, r.Data...)
		n++
	}
	binary.BigEndian.PutUint16(b[6:], n)
	return b
}

// NewQuery constructs a standard recursive IN query for an ASCII domain.
func NewQuery(q Question) ([]byte, error) {
	name := strings.TrimSuffix(q.Name, ".")
	b := make([]byte, HeaderLen, initialQueryCapacity)
	binary.BigEndian.PutUint16(b, q.ID)
	binary.BigEndian.PutUint16(b[2:], flagRecursionDesired)
	binary.BigEndian.PutUint16(b[4:], 1)
	if name != "" {
		if !validName(name) {
			return nil, &FieldError{Field: "Name", Err: errDNSName}
		}
		for label := range strings.SplitSeq(name, ".") {
			b = append(b, byte(len(label)&maxLabelLen))
			b = append(b, label...)
		}
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(q.Type))
	return binary.BigEndian.AppendUint16(b, uint16(ClassIN)), nil
}

func validName(name string) bool {
	if len(name) > maxDomainTextLen {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if len(label) == 0 || len(label) > maxLabelLen {
			return false
		}
		if strings.ContainsFunc(label, invalidNameRune) {
			return false
		}
	}
	return true
}

func invalidNameRune(c rune) bool {
	return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_'
}

func finishReply(q Query, b []byte, code RCode) []byte {
	if q.edns {
		binary.BigEndian.PutUint16(b[10:], 1)
		b = append(b, 0, 0, typeOPT) // root owner, OPT type
		b = binary.BigEndian.AppendUint16(b, q.udpSize)
		b = binary.BigEndian.AppendUint32(b, uint32(code>>rcodeBits)<<extendedRCodeShift)
		b = binary.BigEndian.AppendUint16(b, 0)
	}
	return b
}

func queryUDPSize(b []byte, off int) (uint16, byte, bool, bool) {
	size := uint16(defaultUDPSize)
	var version byte
	var opt bool
	for range binary.BigEndian.Uint16(b[10:]) {
		start := off
		next, valid := skipName(b, off)
		if !valid || len(b)-next < recordFieldsLen {
			return 0, 0, false, false
		}
		off = next
		if binary.BigEndian.Uint16(b[off:]) == typeOPT {
			if opt || b[start] != 0 {
				return 0, 0, false, false
			}
			opt = true
			version = b[off+5]
			size = min(max(binary.BigEndian.Uint16(b[off+2:]), defaultUDPSize), maxEDNSUDPSize)
		}
		off += recordFieldsLen + int(binary.BigEndian.Uint16(b[off+8:]))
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
		case n >= pointerTag && off+1 < len(b):
			pointer := (n&maxLabelLen)<<byteBits | int(b[off+1])
			return off + pointerLen, pointer >= HeaderLen && pointer < start
		case n > maxLabelLen:
			return 0, false
		}
		off += 1 + n
		if off-start >= maxDomainWireLen {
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
	b := ReplyUDP(x, RCode(binary.BigEndian.Uint16(response[2:])&rcodeMask), nil)
	binary.BigEndian.PutUint16(b[2:], binary.BigEndian.Uint16(b[2:])|flagTruncated)
	return b
}
