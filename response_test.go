package dnsx_test

import (
	"bytes"
	"embed"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/djylb/dnsx"
)

const vectorName = "eXAMPLE.tEST."

//go:embed testdata/*.wire
var wireVectors embed.FS

func wireVector(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := wireVectors.ReadFile("testdata/" + name + ".wire")
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func TestResponseVectors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, data string
		ttl        time.Duration
		typ        dnsx.Type
		code       dnsx.RCode
	}{
		{name: "a", typ: dnsx.TypeA, data: "c0000201"},
		{name: "aaaa", typ: dnsx.TypeAAAA, data: "20010db8000000000000000000000001"},
		{name: "txt", typ: dnsx.TypeTXT, data: "036e7073"},
		{name: "nodata", typ: dnsx.TypeTXT, ttl: 12 * time.Second},
		{name: "nxdomain", typ: dnsx.TypeTXT, code: dnsx.RCodeNXDomain, ttl: 12 * time.Second},
		{name: "axfr", typ: 252, code: dnsx.RCodeNotImp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			q := dnsx.Question{Name: vectorName, ID: 7, Type: tc.typ}
			b := wireVector(t, tc.name)
			got, err := dnsx.ParseResponse(b, q)
			if err != nil || got.ID != q.ID || got.RCode != tc.code || got.NegTTL != tc.ttl {
				t.Fatalf("response = %+v, %v", got, err)
			}
			checkVectorAnswer(t, q, got, tc.data)
			if tc.data != "" {
				checkVectorEncoding(t, q, got, b)
			}
		})
	}
}

func checkVectorAnswer(t *testing.T, q dnsx.Question, got dnsx.Response, data string) {
	t.Helper()
	if data == "" {
		if len(got.Answers) != 0 {
			t.Fatalf("answers = %+v", got.Answers)
		}
		return
	}
	if len(got.Answers) != 1 {
		t.Fatalf("answers = %+v", got.Answers)
	}
	a := got.Answers[0]
	if a.Name != "example.test." || a.Type != q.Type || a.TTL != 30*time.Second || hex.EncodeToString(a.Data) != data {
		t.Fatalf("answer = %+v", a)
	}
}

func checkVectorEncoding(t *testing.T, q dnsx.Question, got dnsx.Response, b []byte) {
	t.Helper()

	raw, qErr := dnsx.NewQuery(dnsx.Question{Name: "Example.Test", ID: q.ID, Type: q.Type})
	query, code, ok := dnsx.ParseQuery(raw)
	if qErr != nil || !ok || code != dnsx.RCodeOK || !bytes.Equal(dnsx.Reply(query, code, got.Answers), b) {
		t.Fatalf("response did not encode to the vector: %v, %v, %v", qErr, code, ok)
	}
}

func TestResponseCompressedRData(t *testing.T) {
	t.Parallel()
	q := dnsx.Question{Name: vectorName, ID: 7, Type: dnsx.TypeA}
	b := wireVector(t, "compressed")
	r, err := dnsx.ParseResponse(b, q)
	if err != nil {
		t.Fatal(err)
	}
	name := []byte("\x05Alias\x07Example\x04Test\x00")
	kinds := []dnsx.Type{dnsx.TypeNS, dnsx.TypeCNAME, dnsx.TypePTR, dnsx.TypeMX, dnsx.TypeSRV}
	prefixes := [][]byte{nil, nil, nil, {0, 10}, {0, 1, 0, 2, 1, 187}}
	if len(r.Answers) != len(kinds) {
		t.Fatalf("answers = %+v", r.Answers)
	}
	for i, a := range r.Answers {
		if a.Type != kinds[i] || !bytes.Equal(a.Data, append(prefixes[i], name...)) || a.Type.String() == "" {
			t.Fatalf("answer %d = %+v", i, a)
		}
	}
	checkCompressedRoundTrip(t, q, r, b)
}

func checkCompressedRoundTrip(t *testing.T, q dnsx.Question, r dnsx.Response, b []byte) {
	t.Helper()
	raw, err := dnsx.NewQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	query, _, _ := dnsx.ParseQuery(raw)
	rewritten := dnsx.Reply(query, dnsx.RCodeOK, r.Answers)
	clear(b)
	round, err := dnsx.ParseResponse(rewritten, q)
	if err != nil || !slices.EqualFunc(round.Answers, r.Answers, func(a, b dnsx.Record) bool {
		return a.Name == b.Name && a.Type == b.Type && a.TTL == b.TTL && bytes.Equal(a.Data, b.Data)
	}) {
		t.Fatalf("round trip = %+v, %v", round, err)
	}
}

func TestResponseRejectsInvalidPointersAndMismatches(t *testing.T) {
	t.Parallel()
	q := dnsx.Question{Name: vectorName, ID: 7, Type: dnsx.TypeA}
	b := wireVector(t, "compressed")
	fail := func(s []byte, question dnsx.Question) {
		t.Helper()
		if _, err := dnsx.ParseResponse(s, question); !errors.Is(err, dnsx.ErrInvalid) {
			t.Fatalf("invalid response: %v", err)
		}
	}
	for i := range b {
		fail(b[:i], q)
	}
	for _, other := range []dnsx.Question{
		{Name: q.Name, ID: q.ID + 1, Type: q.Type},
		{Name: q.Name, ID: q.ID, Type: dnsx.TypeAAAA},
		{Name: "other.test", ID: q.ID, Type: q.Type},
	} {
		fail(b, other)
	}
	_, questionEnd, _ := dnsx.UnpackDomain(b, dnsx.HeaderLen, len(b), true)
	owner := questionEnd + 4
	rdataPointer := owner + 12 + 6
	for _, target := range []int{rdataPointer, 0x3fff} {
		bad := slices.Clone(b)
		binary.BigEndian.PutUint16(bad[rdataPointer:], 0xc000|uint16(target&math.MaxUint16))
		fail(bad, q)
	}
	tc := slices.Clone(b)
	tc[2] |= 2
	fail(tc, q)
	nonIN := slices.Clone(b)
	binary.BigEndian.PutUint16(nonIN[questionEnd+2:], 3)
	fail(nonIN, q)
}

func TestLocalZoneRecords(t *testing.T) {
	t.Parallel()
	r := new(dnsx.Resolver)
	if err := r.Update("zone", dnsx.Zone{Suffix: "example.test", OnLookup: func(q dnsx.Question) dnsx.Answer {
		return dnsx.Answer{Records: []dnsx.Record{{Name: q.Name + ".", Type: q.Type, Data: []byte{1, 'x'}}}}
	}}); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []dnsx.Type{dnsx.TypeTXT, 65280, 41, 251, 252, 255} {
		q := dnsx.Question{Name: vectorName, ID: 7, Type: typ}
		raw, err := dnsx.NewQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		reply, ok := r.Handle(raw)
		if !ok {
			t.Fatalf("query type %v was ignored", typ)
		}
		got, err := dnsx.ParseResponse(reply, q)
		if err != nil {
			t.Fatal(err)
		}
		checkLocalZoneAnswer(t, typ, got)
	}
}

func checkLocalZoneAnswer(t *testing.T, typ dnsx.Type, got dnsx.Response) {
	t.Helper()
	if dnsx.SupportedQuestion(typ) {
		if got.RCode != dnsx.RCodeOK || len(got.Answers) != 1 || got.Answers[0].Type != typ {
			t.Fatalf("type %v: %+v", typ, got)
		}
	} else if got.RCode != dnsx.RCodeNotImp || len(got.Answers) != 0 {
		t.Fatalf("control type %v: %+v", typ, got)
	}
}

func FuzzParseResponse(f *testing.F) {
	for _, name := range []string{"a", "aaaa", "txt", "nodata", "nxdomain", "axfr", "compressed"} {
		b := wireVector(f, name)
		qtype := binary.BigEndian.Uint16(b[26:])
		f.Add(b, qtype)
	}
	f.Fuzz(func(t *testing.T, b []byte, qtype uint16) {
		q := dnsx.Question{Name: vectorName, ID: 7, Type: dnsx.Type(qtype)}
		if _, err := dnsx.ParseResponse(b, q); err != nil && !errors.Is(err, dnsx.ErrInvalid) {
			t.Fatal(err)
		}
	})
}
