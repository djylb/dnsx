package dnsx

func newSystemDNS(c SystemConfig) (SystemDNS, error) {
	tag, _ := instanceTag(c.Instance)
	return &resolverFiles{dir: "/etc/resolver", mark: "# dnsx:" + tag + "\n"}, nil
}
