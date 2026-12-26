package dnsx

import (
	"encoding/binary"
	"fmt"
	"math"
	"net"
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
	flags := binary.BigEndian.Uint16(b[2:])
	if flags&flagTruncated != 0 || !matchesResponseHeader(b, q.ID) {
		return Response{}, responseError("invalid header, question count or transaction ID")
	}
	next, err := matchResponseQuestion(b, q)
	if err != nil {
		return Response{}, err
	}
	r := Response{ID: q.ID, RCode: RCode(flags & rcodeMask)}
	return readResponseRecords(b, next+questionFieldsLen, q.Type, r)
}

// Forwarding also accepts truncated replies to trigger a TCP exchange.
func matchesResponseHeader(b []byte, id uint16) bool {
	const mask = flagResponse | opcodeMask
	return len(b) >= HeaderLen && binary.BigEndian.Uint16(b) == id &&
		binary.BigEndian.Uint16(b[2:])&mask == flagResponse && binary.BigEndian.Uint16(b[4:]) == 1
}

func responseQuestion(b []byte) ([]byte, int, bool) {
	name, next, ok := unpackDomain(b, HeaderLen, len(b), true)
	return name, next, ok && len(b)-next >= questionFieldsLen
}

func matchResponseQuestion(b []byte, q Question) (int, error) {
	var queryName [maxDomainWireLen]byte
	expected, ok := appendDomain(queryName[:0], q.Name)
	if !ok {
		return 0, &FieldError{Field: "Question.Name", Err: errDNSName}
	}
	name, next, ok := responseQuestion(b)
	if !ok || !equalDomain(name, expected) ||
		Type(binary.BigEndian.Uint16(b[next:])) != q.Type ||
		Class(binary.BigEndian.Uint16(b[next+2:])) != ClassIN {
		return 0, responseError("response question does not match")
	}

	return next, nil
}

func readResponseRecords(b []byte, off int, questionType Type, r Response) (Response, error) {
	answers, next, err := readAnswers(b, off, binary.BigEndian.Uint16(b[6:]))
	if err != nil {
		return Response{}, err
	}
	r.Answers = answers
	r.NegTTL, next, err = readAuthority(b, next, binary.BigEndian.Uint16(b[8:]))
	if err != nil {
		return Response{}, err
	}
	var extended RCode
	off, extended, err = readAdditional(b, next, binary.BigEndian.Uint16(b[10:]))
	if err != nil {
		return Response{}, err
	}
	if off != len(b) {
		return Response{}, responseError("trailing data")
	}
	r.RCode |= extended
	if r.RCode != RCodeNXDomain && (r.RCode != RCodeOK || slices.ContainsFunc(r.Answers, func(record Record) bool { return record.Type == questionType })) {
		r.NegTTL = 0
	}
	return r, nil
}

func readAnswers(b []byte, off int, count uint16) ([]Record, int, error) {
	var answers []Record
	for range count {
		record, class, next, err := readRecord(b, off)
		if err != nil {
			return nil, 0, err
		}
		if class != ClassIN || !supportedQuestion(record.Type) {
			return nil, 0, responseError("invalid answer type or class")
		}
		answers = append(answers, record)
		off = next
	}
	return answers, off, nil
}

func readAuthority(b []byte, off int, count uint16) (time.Duration, int, error) {
	var negTTL time.Duration
	hasSOA := false
	for range count {
		record, class, next, err := readRecord(b, off)
		if err != nil {
			return 0, 0, err
		}
		off = next
		if record.Type == TypeSOA && class == ClassIN {
			minimum := binary.BigEndian.Uint32(record.Data[len(record.Data)-4:])
			ttl := min(record.TTL, time.Duration(minimum)*time.Second)
			if !hasSOA || ttl < negTTL {
				negTTL, hasSOA = ttl, true
			}
		}
	}
	return negTTL, off, nil
}

func readAdditional(b []byte, off int, count uint16) (int, RCode, error) {
	var extended RCode
	seenOPT := false
	for range count {
		record, _, next, err := readRecord(b, off)
		if err != nil {
			return 0, 0, err
		}
		if record.Type == typeOPT {
			if seenOPT || record.Name != "." {
				return 0, 0, responseError("invalid OPT record")
			}
			seenOPT = true
			// readRecord represents the raw TTL field in seconds. For OPT,
			// its high byte supplies the upper eight response-code bits.
			if hi := record.TTL / time.Second >> extendedRCodeShift; hi >= 0 && hi <= 0xff {
				extended = RCode(hi) << rcodeBits
			}
		}
		off = next
	}
	return off, extended, nil
}

func responseError(s string) error { return fmt.Errorf("dnsx: response: %s: %w", s, ErrInvalid) }

func readRecord(b []byte, off int) (Record, Class, int, error) {
	name, next, ok := unpackDomain(b, off, len(b), true)
	if !ok || len(b)-next < recordFieldsLen {
		return Record{}, 0, 0, responseError("invalid resource record header")
	}
	typ := Type(binary.BigEndian.Uint16(b[next:]))
	class := Class(binary.BigEndian.Uint16(b[next+2:]))
	ttl := time.Duration(binary.BigEndian.Uint32(b[next+4:])) * time.Second
	start := next + recordFieldsLen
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

const (
	typeMD    Type = 3
	typeMF    Type = 4
	typeMB    Type = 7
	typeMG    Type = 8
	typeMR    Type = 9
	typeDNAME Type = 39
	typeMINFO Type = 14
	typeRP    Type = 17
	typeAFSDB Type = 18
	typeRT    Type = 21
	typeKX    Type = 36
	typePX    Type = 26
	typeSIG   Type = 24
	typeRRSIG Type = 46
	typeNXT   Type = 30
	typeNSEC  Type = 47
	typeNAPTR Type = 35
	typeSVCB  Type = 64
	typeHTTPS Type = 65
)

// unpackRData expands names where the RR layout gives their positions. All
// other RDATA is opaque; pointer-looking bytes inside it are ordinary data.
func unpackRData(b []byte, typ Type, start, end int, compressed bool) ([]byte, bool) {
	data := b[start:end]
	if !validPlainRData(typ, data) {
		return nil, false
	}
	layout := recordLayout(typ)
	if typ == typeNAPTR {
		layout.prefix = skipNAPTRStrings(data)
	}
	if layout.names == 0 {
		data := b[start:end]
		if compressed {
			data = slices.Clone(data)
		}
		return data, true
	}
	return expandRDataNames(b, start, end, layout, compressed)
}

func validPlainRData(typ Type, data []byte) bool {
	switch typ {
	case TypeA:
		return len(data) == net.IPv4len
	case TypeAAAA:
		return len(data) == net.IPv6len
	case TypeTXT:
		return validTextData(data)
	default:
		return true
	}
}

type rdataLayout struct{ prefix, names, tail int }

func recordLayout(typ Type) rdataLayout {
	layouts := [...]rdataLayout{
		TypeNS:    {0, 1, 0},
		TypeCNAME: {0, 1, 0},
		TypePTR:   {0, 1, 0},
		typeMD:    {0, 1, 0},
		typeMF:    {0, 1, 0},
		typeMB:    {0, 1, 0},
		typeMG:    {0, 1, 0},
		typeMR:    {0, 1, 0},
		typeDNAME: {0, 1, 0},
		TypeSOA:   {0, 2, 20},
		typeMINFO: {0, 2, 0},
		typeRP:    {0, 2, 0},
		TypeMX:    {2, 1, 0},
		typeAFSDB: {2, 1, 0},
		typeRT:    {2, 1, 0},
		typeKX:    {2, 1, 0},
		TypeSRV:   {6, 1, 0},
		typePX:    {2, 2, 0},
		typeSIG:   {18, 1, -1},
		typeRRSIG: {18, 1, -1},
		typeNXT:   {0, 1, -1},
		typeNSEC:  {0, 1, -1},
		typeNAPTR: {0, 1, 0},
		typeSVCB:  {2, 1, -1},
		typeHTTPS: {2, 1, -1},
	}
	if int(typ) >= len(layouts) {
		return rdataLayout{}
	}
	return layouts[typ]
}

func expandRDataNames(b []byte, start, end int, layout rdataLayout, compressed bool) ([]byte, bool) {
	data := b[start:end]
	prefix, names, tail := layout.prefix, layout.names, layout.tail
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

func validTextData(data []byte) bool {
	if len(data) == 0 {
		return false
	}
	off := 0
	for off < len(data) {
		off += 1 + int(data[off])
	}
	return off == len(data)
}

func skipNAPTRStrings(data []byte) int {
	const fieldsBeforeStrings = 4 // order and preference
	off := fieldsBeforeStrings
	for range 3 { // flags, services, and regexp
		if off >= len(data) {
			return len(data) + 1
		}
		off += 1 + int(data[off])
	}
	return off
}

func compressionTarget(b []byte, off, end int, compressed bool) (int, bool) {
	if !compressed || off+1 >= end {
		return 0, false
	}
	p := (int(b[off])&maxLabelLen)<<byteBits | int(b[off+1])
	return p, p >= HeaderLen && p < off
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
		case n >= pointerTag:
			p, ok := compressionTarget(b, off, end, compressed)
			if !ok {
				return nil, 0, false
			}
			if next < 0 {
				next = off + pointerLen
			}
			off, end = p, off
		case !validWireLabel(n, end-off, len(name)):
			return nil, 0, false
		default:
			name = append(name, b[off:off+1+n]...)
			off += 1 + n
		}
	}
	return nil, 0, false
}

func validWireLabel(n, remaining, used int) bool {
	return n <= maxLabelLen && 1+n < remaining && used+1+n < maxDomainWireLen
}

func domainString(wire []byte) string {
	if wire[0] == 0 {
		return "."
	}
	var name strings.Builder
	for off := 0; wire[off] != 0; {
		n := int(wire[off])
		for _, b := range wire[off+1 : off+1+n] {
			writeDomainByte(&name, b)
		}
		name.WriteByte('.')
		off += 1 + n
	}
	return name.String()
}

func writeDomainByte(name *strings.Builder, b byte) {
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
				decoded, ok := domainEscape(label[i+1:])
				if !ok {
					return nil, false
				}
				b = decoded
				i += 3
			}
			dst = append(dst, b)
			if len(dst)-n > maxLabelLen+1 || len(dst)-start >= maxDomainWireLen {
				return nil, false
			}
		}
		if len(dst)-n == 1 {
			return nil, false
		}
		dst[n] = byte((len(dst) - n - 1) & maxLabelLen)
	}
	return append(dst, 0), true
}

func domainEscape(s string) (byte, bool) {
	const escapeDigits = 3
	if len(s) < escapeDigits {
		return 0, false
	}
	a, b, c := s[0]-'0', s[1]-'0', s[2]-'0'
	v := int(a)*100 + int(b)*10 + int(c)
	if a > 9 || b > 9 || c > 9 || v > math.MaxUint8 {
		return 0, false
	}
	return byte(v & math.MaxUint8), true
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
