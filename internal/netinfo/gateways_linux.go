//go:build linux

package netinfo

import (
	"bufio"
	"encoding/binary"
	"net"
	"os"
	"strconv"
	"strings"
)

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

// describe n'a rien à ajouter au nom de l'interface sous Linux.
func describe(string) string { return "" }

// defaultGateways lit /proc/net/route : interface → passerelle par défaut.
// Linux ne désigne pas d'interface principale.
func defaultGateways() (map[string]string, string) {
	out := map[string]string{}
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return out, ""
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
	return out, ""
}
