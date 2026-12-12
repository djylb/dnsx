package dnsx

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const dummyKind = "dummy"

type dnsLink struct {
	name, kind, alias string
	addrs             []netip.Addr
	index             int32
}

func (l dnsLink) owned() bool {
	tag, ok := strings.CutPrefix(l.name, "dx")
	if !ok || !validTag(tag) || l.kind != dummyKind || (l.alias != "" && l.alias != "tunx:dummy:"+l.name) {
		return false
	}
	return dnsAddresses(l.addrs)
}

func dnsLinkAddress(host byte) netip.Addr {
	return netip.AddrFrom4([4]byte{169, 254, 53, host})
}

func dnsAddresses(addrs []netip.Addr) bool {
	const poolBits = 24
	pool := netip.PrefixFrom(dnsLinkAddress(0), poolBits)
	hasIPv4 := false
	for _, addr := range addrs {
		if addr.Is6() && !addr.Is4In6() && addr.IsLinkLocalUnicast() {
			continue
		}
		if !addr.Is4() || !pool.Contains(addr) {
			return false
		}
		hasIPv4 = true
	}
	return hasIPv4
}

func listDNSLinks() ([]dnsLink, error) {
	links, err := routeDump(unix.RTM_GETLINK)
	if err != nil {
		return nil, err
	}
	addresses, err := routeDump(unix.RTM_GETADDR)
	if err != nil {
		return nil, err
	}
	return parseLinks(links, addresses)
}

func routeDump(request int) ([]syscall.NetlinkMessage, error) {
	b, err := syscall.NetlinkRIB(request, unix.AF_UNSPEC)
	if err != nil {
		return nil, fmt.Errorf("dump routes: %w", err)
	}
	msgs, err := syscall.ParseNetlinkMessage(b)
	if err != nil {
		return nil, fmt.Errorf("parse netlink dump: %w", err)
	}
	// A partial address dump could hide an address outside the DNS pool.
	for _, msg := range msgs {
		if msg.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
			return nil, unix.EINTR
		}
		if msg.Header.Type == unix.NLMSG_DONE && len(msg.Data) >= binary.Size(int32(0)) && binary.NativeEndian.Uint32(msg.Data) != 0 {
			return nil, unix.EIO
		}
	}
	return msgs, nil
}

func parseLinks(links, addresses []syscall.NetlinkMessage) ([]dnsLink, error) {
	addrs, err := linkAddresses(addresses)
	if err != nil {
		return nil, err
	}
	var result []dnsLink
	for _, msg := range links {
		if msg.Header.Type != unix.RTM_NEWLINK {
			continue
		}
		link, parseErr := parseLink(msg)
		if parseErr != nil {
			return nil, parseErr
		}
		if link.index <= 0 {
			return nil, unix.EINVAL
		}
		link.addrs = addrs[uint32(link.index)]
		result = append(result, link)
	}
	return result, nil
}

func linkAddresses(addresses []syscall.NetlinkMessage) (map[uint32][]netip.Addr, error) {
	addrs := make(map[uint32][]netip.Addr)
	for _, msg := range addresses {
		if msg.Header.Type != unix.RTM_NEWADDR {
			continue
		}
		var info unix.IfAddrmsg
		if _, err := binary.Decode(msg.Data, binary.NativeEndian, &info); err != nil {
			return nil, fmt.Errorf("decode address: %w", err)
		}
		if info.Family != unix.AF_INET && info.Family != unix.AF_INET6 {
			continue
		}
		attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
		if err != nil {
			return nil, fmt.Errorf("parse address attributes: %w", err)
		}
		for _, a := range attrs {
			switch a.Attr.Type {
			case unix.IFA_LOCAL, unix.IFA_ADDRESS:
				addr, ok := netip.AddrFromSlice(a.Value)
				if !ok {
					return nil, unix.EINVAL
				}
				addrs[info.Index] = append(addrs[info.Index], addr)
			}
		}
	}
	return addrs, nil
}

func parseLink(msg syscall.NetlinkMessage) (dnsLink, error) {
	var info unix.IfInfomsg
	if _, err := binary.Decode(msg.Data, binary.NativeEndian, &info); err != nil {
		return dnsLink{}, fmt.Errorf("decode link: %w", err)
	}
	attrs, err := syscall.ParseNetlinkRouteAttr(&msg)
	if err != nil {
		return dnsLink{}, fmt.Errorf("parse link attributes: %w", err)
	}
	link := dnsLink{index: info.Index}
	for _, a := range attrs {
		switch a.Attr.Type &^ unix.NLA_F_NESTED {
		case unix.IFLA_IFNAME:
			link.name = strings.TrimSuffix(string(a.Value), "\x00")
		case unix.IFLA_IFALIAS:
			link.alias = strings.TrimSuffix(string(a.Value), "\x00")
		case unix.IFLA_LINKINFO:
			link.kind = linkKind(a.Value)
		}
	}
	return link, nil
}

func linkKind(data []byte) string {
	for len(data) >= unix.SizeofRtAttr {
		size := int(binary.NativeEndian.Uint16(data))
		if size < unix.SizeofRtAttr || size > len(data) {
			break
		}
		if binary.NativeEndian.Uint16(data[2:]) == unix.IFLA_INFO_KIND {
			return strings.TrimSuffix(string(data[unix.SizeofRtAttr:size]), "\x00")
		}
		const mask = unix.RTA_ALIGNTO - 1
		data = data[min((size+mask)&^mask, len(data)):]
	}
	return ""
}

// Delete only the inspected index. RemoveDummy matches every link with
// the alias and cannot remove older links without an alias.
func deleteDNSLink(index int32) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return fmt.Errorf("open route socket: %w", err)
	}
	defer func() { _ = unix.Close(fd) }()
	request := struct {
		Header unix.NlMsghdr
		Link   unix.IfInfomsg
	}{
		Header: unix.NlMsghdr{Len: unix.NLMSG_HDRLEN + unix.SizeofIfInfomsg, Type: unix.RTM_DELLINK, Flags: unix.NLM_F_REQUEST | unix.NLM_F_ACK, Seq: 1},
		Link:   unix.IfInfomsg{Index: index},
	}
	b, err := binary.Append(nil, binary.NativeEndian, request)
	if err != nil {
		return fmt.Errorf("encode link deletion: %w", err)
	}
	if err = unix.Sendto(fd, b, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("send link deletion: %w", err)
	}
	return deleteAck(fd, request.Header.Seq)
}

func deleteAck(fd int, seq uint32) error {
	var reply struct {
		Header unix.NlMsghdr
		Error  unix.NlMsgerr
	}
	buf := make([]byte, binary.Size(reply))
	n, from, err := unix.Recvfrom(fd, buf, 0)
	if err != nil {
		return fmt.Errorf("receive link deletion reply: %w", err)
	}
	if _, err := binary.Decode(buf[:n], binary.NativeEndian, &reply); err != nil {
		return fmt.Errorf("decode link deletion reply: %w", err)
	}
	sender, ok := from.(*unix.SockaddrNetlink)
	if !ok || sender.Pid != 0 || reply.Header.Seq != seq || reply.Header.Type != unix.NLMSG_ERROR {
		return unix.EPROTO
	}
	if code := reply.Error.Error; code != 0 && code != -int32(unix.ENODEV) {
		if code > 0 {
			return unix.EPROTO
		}
		return fmt.Errorf("delete link: %w", unix.Errno(-int64(code)))
	}
	return nil
}
