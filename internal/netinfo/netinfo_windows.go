//go:build windows

package netinfo

import (
	"net"
	"os"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/altzone/lanterne/internal/model"
)

func sockaddrIPv4(sa windows.SocketAddress) net.IP {
	if sa.Sockaddr == nil || sa.SockaddrLength < int32(unsafe.Sizeof(syscall.RawSockaddrInet4{})) {
		return nil
	}
	if sa.Sockaddr.Addr.Family != windows.AF_INET {
		return nil
	}
	p := (*syscall.RawSockaddrInet4)(unsafe.Pointer(sa.Sockaddr))
	return net.IPv4(p.Addr[0], p.Addr[1], p.Addr[2], p.Addr[3])
}

// Networks liste les interfaces actives ayant une adresse IPv4.
func Networks() ([]model.Network, error) {
	const flags = windows.GAA_FLAG_INCLUDE_PREFIX | windows.GAA_FLAG_INCLUDE_GATEWAYS
	size := uint32(16 * 1024)
	var buf []byte
	for i := 0; i < 4; i++ {
		buf = make([]byte, size)
		err := windows.GetAdaptersAddresses(windows.AF_INET, flags, 0, (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])), &size)
		if err == nil {
			break
		}
		if err != windows.ERROR_BUFFER_OVERFLOW {
			return nil, os.NewSyscallError("GetAdaptersAddresses", err)
		}
	}
	var out []model.Network
	var metrics []uint32
	for aa := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0])); aa != nil; aa = aa.Next {
		if aa.OperStatus != windows.IfOperStatusUp || aa.IfType == windows.IF_TYPE_SOFTWARE_LOOPBACK {
			continue
		}
		name := windows.UTF16PtrToString(aa.FriendlyName)
		desc := windows.UTF16PtrToString(aa.Description)
		var mac string
		if n := aa.PhysicalAddressLength; n == 6 {
			mac = strings.ToUpper(net.HardwareAddr(aa.PhysicalAddress[:n]).String())
		}
		var gw string
		for g := aa.FirstGatewayAddress; g != nil; g = g.Next {
			if ip := sockaddrIPv4(g.Address); ip != nil && !ip.IsUnspecified() {
				gw = ip.String()
				break
			}
		}
		var dns []string
		for d := aa.FirstDnsServerAddress; d != nil; d = d.Next {
			if ip := sockaddrIPv4(d.Address); ip != nil {
				dns = append(dns, ip.String())
			}
		}
		var dhcp string
		if ip := sockaddrIPv4(aa.Dhcpv4Server); ip != nil && !ip.IsUnspecified() {
			dhcp = ip.String()
		}
		kind := kindOf(aa.IfType, name+" "+desc)
		for ua := aa.FirstUnicastAddress; ua != nil; ua = ua.Next {
			ip := sockaddrIPv4(ua.Address)
			if ip == nil || ip.IsLoopback() {
				continue
			}
			// Adresse automatique 169.254.x.x : gardée sur une vraie carte
			// (portable relié en direct à un appareil sans DHCP), ignorée
			// sur les cartes virtuelles, qui en portent presque toutes.
			if ip.IsLinkLocalUnicast() && (!physical(kind) || mac == "") {
				continue
			}
			n := model.Network{
				Name: name, Description: desc, Index: int(aa.IfIndex),
				Kind: kind, MAC: mac,
				IP: ip.String(), PrefixLen: int(ua.OnLinkPrefixLength),
				Gateway: gw, DNS: dns, DHCPServer: dhcp,
			}
			out = append(out, n)
			metrics = append(metrics, aa.Ipv4Metric)
		}
	}
	if i := pickDefault(out, metrics); i >= 0 {
		out[i].IsDefault = true
	}
	return finish(out), nil
}

func kindOf(ifType uint32, label string) string {
	l := strings.ToLower(label)
	for _, k := range []string{"wireguard", "openvpn", "vpn", "tailscale", "zerotier", "fortinet", "anyconnect", "globalprotect", "tap-windows", "wintun"} {
		if strings.Contains(l, k) {
			return "vpn"
		}
	}
	for _, k := range []string{"virtual", "hyper-v", "vmware", "virtualbox", "vethernet", "wsl", "docker", "loopback", "bluetooth"} {
		if strings.Contains(l, k) {
			return "virtual"
		}
	}
	switch ifType {
	case windows.IF_TYPE_IEEE80211:
		return "wifi"
	case windows.IF_TYPE_ETHERNET_CSMACD:
		return "ethernet"
	case windows.IF_TYPE_PPP, windows.IF_TYPE_TUNNEL:
		return "vpn"
	case 53: // IF_TYPE_PROP_VIRTUAL
		return "virtual"
	}
	return "other"
}
