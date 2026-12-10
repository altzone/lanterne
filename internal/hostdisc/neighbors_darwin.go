//go:build darwin

package hostdisc

import (
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/net/route"
)

// Neighbors lit la table ARP du noyau par sysctl (comme « arp -an »), sans
// droit particulier. Les entrées encore incomplètes (question ARP sans
// réponse) n'ont pas d'adresse MAC et sont écartées.
func Neighbors() []Neighbor {
	rib, err := route.FetchRIB(syscall.AF_INET, syscall.NET_RT_FLAGS, syscall.RTF_LLINFO)
	if err != nil {
		return nil
	}
	msgs, err := route.ParseRIB(syscall.NET_RT_FLAGS, rib)
	if err != nil {
		return nil
	}
	var out []Neighbor
	for _, m := range msgs {
		if n, ok := neighborOf(m); ok {
			out = append(out, n)
		}
	}
	return out
}

func neighborOf(m route.Message) (Neighbor, bool) {
	rm, ok := m.(*route.RouteMessage)
	if !ok || len(rm.Addrs) <= syscall.RTAX_GATEWAY {
		return Neighbor{}, false
	}
	dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
	if !ok {
		return Neighbor{}, false
	}
	ll, ok := rm.Addrs[syscall.RTAX_GATEWAY].(*route.LinkAddr)
	if !ok || len(ll.Addr) != 6 {
		return Neighbor{}, false
	}
	mac := strings.ToUpper(net.HardwareAddr(ll.Addr).String())
	if mac == "00:00:00:00:00:00" || mac == "FF:FF:FF:FF:FF:FF" {
		return Neighbor{}, false
	}
	ip := netip.AddrFrom4(dst.IP)
	if ip.IsMulticast() || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return Neighbor{}, false
	}
	n := Neighbor{IP: ip, MAC: mac, Index: ll.Index}
	if n.Index == 0 {
		n.Index = rm.Index
	}
	return n, true
}
