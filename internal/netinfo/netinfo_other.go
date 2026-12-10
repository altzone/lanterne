//go:build !windows

package netinfo

import (
	"bufio"
	"net"
	"os"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Networks liste les interfaces actives ayant une adresse IPv4 (macOS ;
// Linux et autres Unix pour le développement et les tests).
func Networks() ([]model.Network, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	gws, primary := defaultGateways()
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
				Name: ifc.Name, Index: ifc.Index, Kind: kindOf(ifc.Name), Description: describe(ifc.Name),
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
	// Une seule interface par défaut : celle de la route par défaut du
	// système quand il la désigne, sinon la première.
	if primary != "" {
		for i := range out {
			if out[i].IsDefault && out[i].Name != primary {
				out[i].IsDefault = false
			}
		}
	}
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
