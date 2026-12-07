//go:build !windows

package netinfo

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Networks liste les interfaces actives ayant une adresse IPv4 (Linux et
// autres Unix ; sert au développement et aux tests).
func Networks() ([]model.Network, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gws := defaultGateways()
	dns := resolvers()
	var out []model.Network
	for _, ifc := range ifaces {
		if ifc.Flags&net.FlagUp == 0 || ifc.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, _ := ifc.Addrs()
		for _, a := range addrs {
			ipn, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipn.IP.To4()
			if ip == nil || ip.IsLinkLocalUnicast() {
				continue
			}
			ones, _ := ipn.Mask.Size()
			n := model.Network{
				Name: ifc.Name, Index: ifc.Index, Kind: kindOf(ifc.Name),
				IP: ip.String(), PrefixLen: ones, DNS: dns,
			}
			if len(ifc.HardwareAddr) == 6 {
				n.MAC = strings.ToUpper(ifc.HardwareAddr.String())
			}
			if gw, ok := gws[ifc.Name]; ok {
				n.Gateway = gw
				n.IsDefault = true
			}
			out = append(out, n)
		}
	}
	// Une seule interface par défaut.
	seen := false
	for i := range out {
		if out[i].IsDefault {
			if seen {
				out[i].IsDefault = false
			}
			seen = true
		}
	}
	return finish(out), nil
}

func kindOf(name string) string {
	switch {
	case strings.HasPrefix(name, "wl"):
		return "wifi"
	case strings.HasPrefix(name, "en"), strings.HasPrefix(name, "eth"):
		return "ethernet"
	case strings.HasPrefix(name, "tun"), strings.HasPrefix(name, "tap"), strings.HasPrefix(name, "wg"), strings.HasPrefix(name, "ppp"):
		return "vpn"
	case strings.HasPrefix(name, "docker"), strings.HasPrefix(name, "br-"), strings.HasPrefix(name, "veth"), strings.HasPrefix(name, "virbr"):
		return "virtual"
	}
	return "other"
}

// defaultGateways lit /proc/net/route : interface → passerelle par défaut.
func defaultGateways() map[string]string {
	out := map[string]string{}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // en-tête
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 || fs[1] != "00000000" {
			continue
		}
		v, err := strconv.ParseUint(fs[2], 16, 32)
		if err != nil || v == 0 {
			continue
		}
		b := make([]byte, 4)
		binary.LittleEndian.PutUint32(b, uint32(v))
		if _, dup := out[fs[0]]; !dup {
			out[fs[0]] = net.IP(b).String()
		}
	}
	return out
}

func resolvers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 2 && fs[0] == "nameserver" && net.ParseIP(fs[1]).To4() != nil {
			out = append(out, fs[1])
		}
	}
	return out
}
