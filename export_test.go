package dnsx

func QueryUDPSize(q Query) uint16 { return q.udpSize }

func UnpackDomain(b []byte, off, end int, compressed bool) ([]byte, int, bool) {
	return unpackDomain(b, off, end, compressed)
}

func SupportedQuestion(t Type) bool { return supportedQuestion(t) }

func NewResolverFilesSystem(dir, mark string) *System {
	return &System{driver: &resolverFiles{dir: dir, mark: mark}}
}
