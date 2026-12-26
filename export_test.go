package dnsx

import "strings"

func QueryUDPSize(q Query) uint16 { return q.udpSize }

func UnpackDomain(b []byte, off, end int, compressed bool) ([]byte, int, bool) {
	return unpackDomain(b, off, end, compressed)
}

func SupportedQuestion(t Type) bool { return supportedQuestion(t) }

func NewResolverFilesSystem(dir, mark string) *System {
	return &System{driver: newResolverFiles(dir, strings.TrimSuffix(mark, "\n")), claim: func(string) (func(), error) { return func() {}, nil }}
}

func InstanceTag(instance string) string { return instanceTag(instance) }
