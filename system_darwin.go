package dnsx

func newSystemDNS(c SystemConfig) (systemDriver, error) {
	tag, _ := instanceTag(c.Instance)
	return &resolverFiles{dir: "/etc/resolver", mark: "# dnsx:" + tag + "\n"}, nil
}
