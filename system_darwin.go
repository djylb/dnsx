package dnsx

func newSystemDNS(c SystemConfig) (*System, error) {
	tag := instanceTag(c.Instance)
	return &System{driver: newResolverFiles("/etc/resolver", resolverMarker+tag)}, nil
}
