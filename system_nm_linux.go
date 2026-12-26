package dnsx

import "context"

func newNetworkManager(instance string) *networkManagerDNS {
	d := newLinux(instance)
	return &networkManagerDNS{
		pending:   linuxIntents("profiles"),
		listLinks: listDNSLinks, link: d.name, addr: d.addr,
		run: func(ctx context.Context, args ...string) ([]byte, error) {
			return command(ctx, nil, "nmcli", args...)
		},
	}
}
