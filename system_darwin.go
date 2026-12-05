package dnsx

func newSystemDNS(c SystemConfig) (*System, error) {
	tag := instanceTag(c.Instance)
	return &System{driver: &resolverFiles{dir: "/etc/resolver", mark: "# dnsx:" + tag + "\n"}}, nil
}
