//go:build linux

package hostdisc

import (
	"bufio"
	"net"
	"net/netip"
	"os"
	"strings"
)

// Neighbors lit la table de voisinage du noyau (/proc/net/arp).
func Neighbors() []Neighbor {
	var out []Neighbor
	f, err := os.Open("/proc/net/arp")
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Scan() // en-tête
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) < 4 || fs[2] == "0x0" || fs[3] == "00:00:00:00:00:00" {
			continue
		}
		ip, err := netip.ParseAddr(fs[0])
		if err != nil {
			continue
		}
		n := Neighbor{IP: ip, MAC: strings.ToUpper(fs[3])}
		if len(fs) >= 6 {
			if ifc, err := net.InterfaceByName(fs[5]); err == nil {
				n.Index = ifc.Index
			}
		}
		out = append(out, n)
	}
	return out
}
