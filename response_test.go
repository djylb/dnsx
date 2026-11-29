package dnsx

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

const vectorName = "eXAMPLE.tEST."

func wireVector(tb testing.TB, name string) []byte {
	tb.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name+".wire"))
	if err != nil {
		tb.Fatal(err)
	}
	return b
}

func TestResponseVectors(t *testing.T) {
	for _, tc := range []struct {
		name, data string
		ttl        time.Duration
		typ        Type
		code       RCode
	}{
		{name: "a", typ: TypeA, data: "c0000201"},
		{name: "aaaa", typ: TypeAAAA, data: "20010db8000000000000000000000001"},
		{name: "txt", typ: TypeTXT, data: "036e7073"},
		{name: "nodata", typ: TypeTXT, ttl: 12 * time.Second},
		{name: "nxdomain", typ: TypeTXT, code: RCodeNXDomain, ttl: 12 * time.Second},
		{name: "axfr", typ: 252, code: RCodeNotImp},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := Question{Name: vectorName, ID: 7, Type: tc.typ}
			b := wireVector(t, tc.name)
			got, err := ParseResponse(b, q)
			if err != nil || got.ID != q.ID || got.RCode != tc.code || got.NegTTL != tc.ttl {
				t.Fatalf("response = %+v, %v", got, err)
			}
			if tc.data == "" {
				if len(got.Answers) != 0 {
					t.Fatalf("answers = %+v", got.Answers)
				}
				return
			}
			if len(got.Answers) != 1 {
				t.Fatalf("answers = %+v", got.Answers)
			}
			a := got.Answers[0]
			if a.Name != "example.test." || a.Type != tc.typ || a.TTL != 30*time.Second || hex.EncodeToString(a.Data) != tc.data {
				t.Fatalf("answer = %+v", a)
			}
			raw, qErr := NewQuery(Question{Name: "Example.Test", ID: q.ID, Type: q.Type})
			query, code, ok := ParseQuery(raw)
			if qErr != nil || !ok || code != RCodeOK || !bytes.Equal(Reply(query, code, got.Answers), b) {
				t.Fatalf("response did not encode to the vector: %v, %v, %v", qErr, code, ok)
			}
		})
	}
}

func TestResponseCompressedRData(t *testing.T) {
	q := Question{Name: vectorName, ID: 7, Type: TypeA}
	b := wireVector(t, "compressed")
	r, err := ParseResponse(b, q)
	if err != nil {
		t.Fatal(err)
	}
	name := []byte("\x05Alias\x07Example\x04Test\x00")
	kinds := []Type{TypeNS, TypeCNAME, TypePTR, TypeMX, TypeSRV}
	prefixes := [][]byte{nil, nil, nil, {0, 10}, {0, 1, 0, 2, 1, 187}}
	if len(r.Answers) != len(kinds) {
		t.Fatalf("answers = %+v", r.Answers)
	}
	for i, a := range r.Answers {
		if a.Type != kinds[i] || !bytes.Equal(a.Data, append(prefixes[i], name...)) || a.Type.String() == "" {
			t.Fatalf("answer %d = %+v", i, a)
		}
	}
	raw, err := NewQuery(q)
	if err != nil {
		t.Fatal(err)
	}
	query, _, _ := ParseQuery(raw)
	rewritten := Reply(query, RCodeOK, r.Answers)
	clear(b)
	round, err := ParseResponse(rewritten, q)
	if err != nil || !slices.EqualFunc(round.Answers, r.Answers, func(a, b Record) bool {
		return a.Name == b.Name && a.Type == b.Type && a.TTL == b.TTL && bytes.Equal(a.Data, b.Data)
	}) {
		t.Fatalf("round trip = %+v, %v", round, err)
	}
}

func TestResponseRejectsInvalidPointersAndMismatches(t *testing.T) {
	q := Question{Name: vectorName, ID: 7, Type: TypeA}
	b := wireVector(t, "compressed")
	fail := func(s []byte, question Question) {
		t.Helper()
		if _, err := ParseResponse(s, question); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid response: %v", err)
		}
	}
	for i := range len(b) {
		fail(b[:i], q)
	}
	for _, other := range []Question{
		{Name: q.Name, ID: q.ID + 1, Type: q.Type},
		{Name: q.Name, ID: q.ID, Type: TypeAAAA},
		{Name: "other.test", ID: q.ID, Type: q.Type},
	} {
		fail(b, other)
	}
	_, questionEnd, _ := unpackDomain(b, HeaderLen, len(b), true)
	owner := questionEnd + 4
	rdataPointer := owner + 12 + 6
	for _, target := range []int{rdataPointer, 0x3fff} {
		bad := slices.Clone(b)
		binary.BigEndian.PutUint16(bad[rdataPointer:], 0xc000|uint16(target))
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
	r := new(Resolver)
	if err := r.Update("zone", Zone{Suffix: "example.test", OnLookup: func(q Question) Answer {
		return Answer{Records: []Record{{Name: q.Name + ".", Type: q.Type, Data: []byte{1, 'x'}}}}
	}}); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []Type{TypeTXT, 65280, 41, 251, 252, 255} {
		q := Question{Name: vectorName, ID: 7, Type: typ}
		raw, err := NewQuery(q)
		if err != nil {
			t.Fatal(err)
		}
		reply, ok := r.Handle(raw)
		if !ok {
			t.Fatalf("query type %v was ignored", typ)
		}
		got, err := ParseResponse(reply, q)
		if err != nil {
			t.Fatal(err)
		}
		if supportedQuestion(typ) {
			if got.RCode != RCodeOK || len(got.Answers) != 1 || got.Answers[0].Type != typ {
				t.Fatalf("type %v: %+v", typ, got)
			}
		} else if got.RCode != RCodeNotImp || len(got.Answers) != 0 {
			t.Fatalf("control type %v: %+v", typ, got)
		}
	}
}

func FuzzParseResponse(f *testing.F) {
	for _, name := range []string{"a", "aaaa", "txt", "nodata", "nxdomain", "axfr", "compressed"} {
		b := wireVector(f, name)
		qtype := binary.BigEndian.Uint16(b[26:])
		f.Add(b, qtype)
	}
	f.Fuzz(func(t *testing.T, b []byte, qtype uint16) {
		q := Question{Name: vectorName, ID: 7, Type: Type(qtype)}
		if _, err := ParseResponse(b, q); err != nil && !errors.Is(err, ErrInvalid) {
			t.Fatal(err)
		}
	})
}
