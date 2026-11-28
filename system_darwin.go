package dnsx

func newSystemDNS(instance string) (SystemDNS, error) {
	tag, _ := instanceTag(instance)
	return &resolverFiles{dir: "/etc/resolver", mark: "# dnsx:" + tag + "\n"}, nil
}
