//go:build darwin

package netinfo

import (
	"bufio"
	"bytes"
	"context"
	"net"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/net/route"
)

// defaultGateways lit la table de routage du noyau (sysctl, sans droit
// particulier) : interface → passerelle par défaut. La seconde valeur nomme
// l'interface de la route par défaut générale ; macOS en garde d'autres,
// propres à une interface (RTF_IFSCOPE), pour chaque réseau connecté.
func defaultGateways() (map[string]string, string) {
	out := map[string]string{}
	rib, err := route.FetchRIB(syscall.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return out, ""
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return out, ""
	}
	primary := ""
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&syscall.RTF_GATEWAY == 0 || rm.Flags&syscall.RTF_UP == 0 {
			continue
		}
		if name, gw, ok := defaultRoute(rm); ok {
			if _, dup := out[name]; !dup {
				out[name] = gw
			}
			if primary == "" && rm.Flags&syscall.RTF_IFSCOPE == 0 {
				primary = name
			}
		}
	}
	return out, primary
}

// defaultRoute reconnaît une route par défaut IPv4 et rend son interface et
// sa passerelle.
func defaultRoute(rm *route.RouteMessage) (string, string, bool) {
	if len(rm.Addrs) <= syscall.RTAX_NETMASK {
		return "", "", false
	}
	dst, ok := rm.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
	if !ok || dst.IP != [4]byte{} {
		return "", "", false
	}
	// Le masque d'une route par défaut est absent ou nul.
	if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok && mask.IP != [4]byte{} {
		return "", "", false
	}
	gw, ok := rm.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr)
	if !ok || gw.IP == [4]byte{} {
		return "", "", false
	}
	ifc, err := net.InterfaceByIndex(rm.Index)
	if err != nil {
		return "", "", false
	}
	return ifc.Name, net.IP(gw.IP[:]).String(), true
}

var (
	portsOnce sync.Once
	ports     map[string]string // interface (en0) → port matériel (Wi-Fi)
)

// hardwarePorts demande à macOS le port matériel de chaque interface : en0
// est le Wi-Fi d'un MacBook mais l'Ethernet d'un Mac mini.
func hardwarePorts() map[string]string {
	portsOnce.Do(func() {
		ports = map[string]string{}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/sbin/networksetup", "-listallhardwareports").Output()
		if err != nil {
			return
		}
		ports = parseHardwarePorts(out)
	})
	return ports
}

// parseHardwarePorts lit la sortie de « networksetup -listallhardwareports ».
func parseHardwarePorts(out []byte) map[string]string {
	res := map[string]string{}
	port := ""
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if v, ok := strings.CutPrefix(line, "Hardware Port:"); ok {
			port = strings.TrimSpace(v)
		} else if v, ok := strings.CutPrefix(line, "Device:"); ok && port != "" {
			res[strings.TrimSpace(v)] = port
			port = ""
		}
	}
	return res
}

func describe(name string) string { return hardwarePorts()[name] }

func kindOf(name string) string {
	return kindFrom(name, hardwarePorts()[name])
}

func kindFrom(name, port string) string {
	p := strings.ToLower(port)
	switch {
	case strings.Contains(p, "wi-fi"), strings.Contains(p, "airport"):
		return "wifi"
	case strings.Contains(p, "ethernet"), strings.Contains(p, "lan"), strings.Contains(p, "thunderbolt"):
		return "ethernet"
	case strings.HasPrefix(name, "utun"), strings.HasPrefix(name, "ipsec"), strings.HasPrefix(name, "ppp"),
		strings.HasPrefix(name, "tun"), strings.HasPrefix(name, "tap"), strings.HasPrefix(name, "wg"):
		return "vpn"
	case strings.HasPrefix(name, "bridge"), strings.HasPrefix(name, "vmenet"), strings.HasPrefix(name, "vnic"),
		strings.HasPrefix(name, "awdl"), strings.HasPrefix(name, "llw"), strings.HasPrefix(name, "anpi"):
		return "virtual"
	case strings.HasPrefix(name, "en"):
		return "ethernet"
	}
	return "other"
}
