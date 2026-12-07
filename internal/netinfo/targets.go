// Package netinfo décrit les interfaces réseau locales et analyse les cibles
// de scan saisies par l'utilisateur.
package netinfo

import (
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// MaxTargets plafonne le nombre d'adresses d'un scan.
const MaxTargets = 1 << 16

// ParseTargets transforme "192.168.1.0/24, 10.0.0.1-10.0.0.50, 10.0.0.1-50,
// 172.16.0.5" en liste d'adresses IPv4 uniques et triées. Pour un bloc CIDR
// plus large que /31, l'adresse de réseau et celle de diffusion sont exclues.
func ParseTargets(spec string) ([]netip.Addr, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\t' })
	if len(fields) == 0 {
		return nil, fmt.Errorf("aucune cible")
	}
	seen := map[netip.Addr]struct{}{}
	add := func(a netip.Addr) error {
		if len(seen) >= MaxTargets {
			return fmt.Errorf("trop d'adresses (maximum %d)", MaxTargets)
		}
		seen[a] = struct{}{}
		return nil
	}
	for _, f := range fields {
		switch {
		case strings.Contains(f, "/"):
			p, err := netip.ParsePrefix(f)
			if err != nil || !p.Addr().Is4() {
				return nil, fmt.Errorf("bloc invalide : %s", f)
			}
			p = p.Masked()
			first, last := prefixBounds(p)
			if p.Bits() < 31 {
				first++
				last--
			}
			if uint64(last)-uint64(first)+1 > MaxTargets {
				return nil, fmt.Errorf("bloc trop grand : %s (maximum /16)", f)
			}
			for v := first; v <= last; v++ {
				if err := add(u32Addr(v)); err != nil {
					return nil, err
				}
				if v == ^uint32(0) {
					break
				}
			}
		case isRange(f):
			parts := strings.SplitN(f, "-", 2)
			a, err := netip.ParseAddr(parts[0])
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("plage invalide : %s", f)
			}
			var b netip.Addr
			if n, err := strconv.Atoi(parts[1]); err == nil && n >= 0 && n <= 255 {
				// Forme courte : 10.0.0.1-50
				o := a.As4()
				o[3] = byte(n)
				b = netip.AddrFrom4(o)
			} else {
				b, err = netip.ParseAddr(parts[1])
				if err != nil || !b.Is4() {
					return nil, fmt.Errorf("plage invalide : %s", f)
				}
			}
			first, last := addrU32(a), addrU32(b)
			if last < first {
				return nil, fmt.Errorf("plage inversée : %s", f)
			}
			if uint64(last)-uint64(first)+1 > MaxTargets {
				return nil, fmt.Errorf("plage trop grande : %s", f)
			}
			for v := first; v <= last; v++ {
				if err := add(u32Addr(v)); err != nil {
					return nil, err
				}
				if v == ^uint32(0) {
					break
				}
			}
		default:
			a, err := netip.ParseAddr(f)
			if err != nil {
				// Nom d'hôte : résolution IPv4.
				ips, lerr := net.LookupIP(f)
				if lerr != nil {
					return nil, fmt.Errorf("cible invalide : %s", f)
				}
				found := false
				for _, ip := range ips {
					if v4 := ip.To4(); v4 != nil {
						if err := add(netip.AddrFrom4([4]byte(v4))); err != nil {
							return nil, err
						}
						found = true
					}
				}
				if !found {
					return nil, fmt.Errorf("pas d'adresse IPv4 pour %s", f)
				}
				continue
			}
			if !a.Is4() {
				return nil, fmt.Errorf("IPv6 non pris en charge pour le scan : %s", f)
			}
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	out := make([]netip.Addr, 0, len(seen))
	for a := range seen {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out, nil
}

func addrU32(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func u32Addr(v uint32) netip.Addr {
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func prefixBounds(p netip.Prefix) (first, last uint32) {
	first = addrU32(p.Addr())
	host := uint32(0)
	if p.Bits() < 32 {
		host = ^uint32(0) >> uint(p.Bits())
	}
	return first, first | host
}

// FindNetwork retourne l'interface locale dont le sous-réseau contient
// l'adresse, ou nil.
func FindNetwork(nets []model.Network, a netip.Addr) *model.Network {
	for i := range nets {
		p, err := netip.ParsePrefix(nets[i].CIDR)
		if err == nil && p.Contains(a) {
			return &nets[i]
		}
	}
	return nil
}

// Default retourne l'interface à proposer par défaut : celle qui porte la
// route par défaut, sinon la première interface physique.
func Default(nets []model.Network) *model.Network {
	for i := range nets {
		if nets[i].IsDefault {
			return &nets[i]
		}
	}
	for i := range nets {
		if physical(nets[i].Kind) && !linkLocal(nets[i].IP) {
			return &nets[i]
		}
	}
	if len(nets) > 0 {
		return &nets[0]
	}
	return nil
}

func physical(kind string) bool { return kind == "ethernet" || kind == "wifi" }

// linkLocal dit si l'adresse est une adresse automatique 169.254.x.x, celle
// qu'une carte se donne quand aucun serveur DHCP ne répond.
func linkLocal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.IsLinkLocalUnicast()
}

// pickDefault choisit, parmi les interfaces qui ont une passerelle, celle à
// proposer par défaut ; -1 s'il n'y en a pas. metrics[i] est la métrique de
// route de nets[i] (la plus petite l'emporte, à genre égal).
//
// Une carte Ethernet ou Wi-Fi passe avant un VPN, même quand celui-ci a posé
// une route par défaut de plus petite métrique : le réseau à inventorier est
// celui où le poste est branché, pas celui de l'entreprise au bout du
// tunnel. Une carte virtuelle n'est retenue que faute de carte physique
// (commutateur externe Hyper-V, qui porte alors le réseau principal).
func pickDefault(nets []model.Network, metrics []uint32) int {
	rank := func(kind string) int {
		switch {
		case physical(kind):
			return 0
		case kind == "vpn":
			return 3
		case kind == "virtual":
			return 2
		}
		return 1
	}
	best := -1
	for i := range nets {
		if nets[i].Gateway == "" {
			continue
		}
		if best < 0 {
			best = i
			continue
		}
		ri, rb := rank(nets[i].Kind), rank(nets[best].Kind)
		if ri < rb || (ri == rb && metrics[i] < metrics[best]) {
			best = i
		}
	}
	return best
}

// finish complète les champs dérivés et trie : route par défaut d'abord,
// puis interfaces physiques, puis le reste.
func finish(nets []model.Network) []model.Network {
	for i := range nets {
		n := &nets[i]
		if p, err := netip.ParsePrefix(n.IP + "/" + strconv.Itoa(n.PrefixLen)); err == nil {
			n.CIDR = p.Masked().String()
			n.ScanCIDR = n.CIDR
			bits := 32 - p.Bits()
			switch {
			case bits <= 1:
				n.Hosts = 1 << uint(bits)
			case bits > 16:
				// Plus de 65 536 adresses : un balayage n'en finirait pas
				// et serait refusé. On propose le /24 du poste ; le
				// sous-réseau entier reste lisible dans CIDR.
				n.ScanCIDR = netip.PrefixFrom(p.Addr(), 24).Masked().String()
				n.Hosts = 254
			default:
				n.Hosts = (1 << uint(bits)) - 2
			}
		}
	}
	rank := func(n model.Network) int {
		switch {
		case n.IsDefault:
			return 0
		case linkLocal(n.IP):
			return 4
		case physical(n.Kind):
			return 1
		case n.Kind == "vpn":
			return 2
		}
		return 3
	}
	sort.SliceStable(nets, func(i, j int) bool { return rank(nets[i]) < rank(nets[j]) })
	return nets
}

// isRange dit si un champ a la forme d'une plage (« 10.0.0.1-50 »). Un nom
// d'hôte contient souvent un tiret lui aussi (« DESKTOP-7K2QH1P ») : seul ce
// qui précède le tiret, s'il est une adresse IPv4, fait une plage.
func isRange(f string) bool {
	head, _, ok := strings.Cut(f, "-")
	if !ok {
		return false
	}
	a, err := netip.ParseAddr(head)
	return err == nil && a.Is4()
}
