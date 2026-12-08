package discovery

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Routeurs redondants et routage dynamique, entendus sur le lien.
//
// HSRP et GLBP (Cisco) s'annoncent en UDP vers un groupe multicast : une
// simple écoute, sans droit particulier, dit quels routeurs se partagent
// l'adresse de la passerelle, lequel la tient et avec quelle priorité. RIP
// fait de même pour ses routes, et répond en plus à une demande.
//
// VRRP, CARP, OSPF, EIGRP et IS-IS ne passent pas par UDP : ils ne
// s'entendent pas ainsi. VRRP et CARP se reconnaissent à l'adresse MAC du
// routeur virtuel (paquet oui) ; les autres se lisent en SNMP.

var (
	hsrpPort = 1985
	glbpPort = 3222
	ripPort  = 520

	hsrpGroups = []net.IP{net.IPv4(224, 0, 0, 2), net.IPv4(224, 0, 0, 102)}
	glbpGroup  = net.IPv4(224, 0, 0, 102)
	ripGroup   = net.IPv4(224, 0, 0, 9)
)

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "hsrp", Name: "HSRP (routeurs redondants Cisco)", Transport: "multicast"},
		order: 60,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "hsrp",
				listenPort: hsrpPort,
				groups:     hsrpGroups,
				parse: func(_ *session, data []byte, src *net.UDPAddr) []Finding {
					return parseHSRP(data, src.IP)
				},
			}
			return p.discover(ctx, s)
		},
	})
	register(&protocol{
		info:  ProtocolInfo{ID: "glbp", Name: "GLBP (routeurs redondants Cisco)", Transport: "multicast"},
		order: 61,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "glbp",
				listenPort: glbpPort,
				groups:     []net.IP{glbpGroup},
				parse: func(_ *session, data []byte, src *net.UDPAddr) []Finding {
					return parseGLBP(data, src.IP)
				},
			}
			return p.discover(ctx, s)
		},
	})
	register(&protocol{
		info:  ProtocolInfo{ID: "rip", Name: "RIP (routage dynamique)", Transport: "multicast"},
		order: 62,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "rip",
				listenPort: ripPort,
				groups:     []net.IP{ripGroup},
				queries: func(s *session) []udpQuery {
					dst := &net.UDPAddr{IP: ripGroup, Port: ripPort}
					return []udpQuery{{payload: RIPRequest(), dsts: s.dsts("rip", dst)}}
				},
				parse: func(_ *session, data []byte, src *net.UDPAddr) []Finding {
					return parseRIP(data, src.IP)
				},
			}
			return p.discover(ctx, s)
		},
	})
}

// redundancyFinding rédige l'observation d'un routeur membre d'un groupe de
// redondance, et celle de l'adresse virtuelle quand ce routeur la tient.
// Les états gardent leur nom d'origine (Active, Standby...) : c'est celui
// que montrent les équipements et que cherchent les administrateurs.
func redundancyFinding(proto, label string, src net.IP, group int, state string, active bool, priority int, vip string, extra map[string]string) []Finding {
	ip := ipv4String(src)
	if ip == "" {
		return nil
	}
	fields := map[string]string{"group": strconv.Itoa(group), "priority": strconv.Itoa(priority)}
	if state != "" {
		fields["state"] = state
	}
	if vip != "" {
		fields["virtualIP"] = vip
	}
	for k, v := range extra {
		if v != "" {
			fields[k] = v
		}
	}
	summary := fmt.Sprintf("%s group %d", label, group)
	if state != "" {
		summary += " · " + state
	}
	summary += fmt.Sprintf(" · priority %d", priority)
	if vip != "" {
		summary += " · VIP " + vip
	}
	name := fmt.Sprintf("%s group %d", label, group)
	vd := model.VendorDiscovery{Protocol: proto, Name: name, Capabilities: []string{"router"}, Fields: fields}
	out := []Finding{{
		Protocol: proto,
		IP:       ip,
		Summary:  summary,
		Detail:   copyMap(fields),
		apply: func(d *model.Device) {
			d.AddSource(proto)
			upsertAnnouncement(d, vd)
		},
	}}
	if active && vip != "" && vip != ip {
		vfields := map[string]string{"group": strconv.Itoa(group), "role": "virtual IP", "activeRouter": ip}
		vvd := model.VendorDiscovery{Protocol: proto, Name: name, Capabilities: []string{"router"}, Fields: vfields}
		out = append(out, Finding{
			Protocol: proto,
			IP:       vip,
			Summary:  fmt.Sprintf("%s group %d · virtual IP · active router %s", label, group, ip),
			Detail:   copyMap(vfields),
			apply: func(d *model.Device) {
				d.AddSource(proto)
				upsertAnnouncement(d, vvd)
			},
		})
	}
	return out
}

// parseHSRP analyse un message HSRP, version 1 ou 2.
func parseHSRP(data []byte, src net.IP) []Finding {
	// Version 1 : vingt octets fixes, le premier (version) à zéro.
	if len(data) >= 20 && data[0] == 0 {
		if data[1] > 2 { // 0 hello, 1 coup, 2 resign ; 3 = annonce d'un routeur passif
			return nil
		}
		states := map[byte]string{0: "Initial", 1: "Learn", 2: "Listen", 4: "Speak", 8: "Standby", 16: "Active"}
		state := states[data[2]]
		vip := ipv4String(net.IP(data[16:20]))
		if vip == "0.0.0.0" {
			vip = ""
		}
		return redundancyFinding("hsrp", "HSRP", src, int(data[6]), state, data[2] == 16, int(data[5]), vip, nil)
	}
	// Version 2 : suite de TLV ; le type 1 (état du groupe) fait 40 octets.
	var out []Finding
	for len(data) >= 2 {
		typ, l := data[0], int(data[1])
		if len(data) < 2+l {
			break
		}
		val := data[2 : 2+l]
		data = data[2+l:]
		if typ != 1 || l < 40 || val[0] != 2 || val[1] > 2 {
			continue
		}
		states := map[byte]string{0: "Disabled", 1: "Init", 2: "Learn", 3: "Listen", 4: "Speak", 5: "Standby", 6: "Active"}
		group := int(binary.BigEndian.Uint16(val[4:6]))
		priority := int(binary.BigEndian.Uint32(val[12:16]))
		vip := ""
		if val[3] == 4 {
			if vip = ipv4String(net.IP(val[24:28])); vip == "0.0.0.0" {
				vip = ""
			}
		} else if val[3] == 6 {
			vip = net.IP(val[24:40]).String()
		}
		extra := map[string]string{"version": "2", "identifier": formatMAC(val[6:12])}
		out = append(out, redundancyFinding("hsrp", "HSRP", src, group, states[val[2]], val[2] == 6, priority, vip, extra)...)
	}
	return out
}

// parseGLBP analyse un message GLBP : un en-tête de douze octets, puis des
// TLV. Seul le « hello » (type 1) décrit la passerelle virtuelle.
func parseGLBP(data []byte, src net.IP) []Finding {
	if len(data) < 12 || data[0] != 1 {
		return nil
	}
	group := int(binary.BigEndian.Uint16(data[2:4]) & 0x03FF)
	owner := formatMAC(data[6:12])
	rest := data[12:]
	for len(rest) >= 2 {
		typ, l := rest[0], int(rest[1])
		if l < 2 || len(rest) < l {
			break
		}
		val := rest[2:l]
		rest = rest[l:]
		if typ != 1 || len(val) < 22 {
			continue
		}
		states := map[byte]string{4: "Listen", 8: "Speak", 16: "Standby", 32: "Active"}
		vip := ""
		if val[20] == 1 && val[21] == 4 && len(val) >= 26 {
			if vip = ipv4String(net.IP(val[22:26])); vip == "0.0.0.0" {
				vip = ""
			}
		}
		extra := map[string]string{"identifier": owner}
		return redundancyFinding("glbp", "GLBP", src, group, states[val[1]], val[1] == 32, int(val[3]), vip, extra)
	}
	return nil
}

// RIPRequest est la demande de table complète de RIP v2 (RFC 2453, § 3.9.1) :
// une seule entrée, famille 0, métrique 16. Un routeur y répond directement
// à l'émetteur. C'est une lecture : elle n'annonce aucune route.
func RIPRequest() []byte {
	pkt := make([]byte, 24)
	pkt[0], pkt[1] = 1, 2
	pkt[23] = 16
	return pkt
}

// RIPRoutes lit les routes d'une réponse RIP ; ok est faux si le datagramme
// n'en est pas une.
func RIPRoutes(data []byte) (version int, routes []string, ok bool) {
	if len(data) < 4 || data[0] != 2 || (data[1] != 1 && data[1] != 2) || (len(data)-4)%20 != 0 {
		return 0, nil, false
	}
	version = int(data[1])
	for e := data[4:]; len(e) >= 20; e = e[20:] {
		if binary.BigEndian.Uint16(e[0:2]) != 2 { // 0xFFFF = authentification
			continue
		}
		metric := binary.BigEndian.Uint32(e[16:20])
		if metric == 0 || metric > 16 {
			return 0, nil, false
		}
		dst := net.IP(e[4:8])
		bits := 0
		if version == 2 {
			ones, size := net.IPMask(e[8:12]).Size()
			if size == 0 {
				continue // masque non contigu
			}
			bits = ones
		} else {
			bits = classfulBits(dst)
		}
		route := fmt.Sprintf("%s/%d", dst, bits)
		if dst.Equal(net.IPv4zero) && bits == 0 {
			route = "default"
		}
		if metric == 16 {
			route += " (unreachable)"
		} else {
			route += fmt.Sprintf(" (%d)", metric)
		}
		routes = append(routes, route)
	}
	return version, routes, true
}

// classfulBits donne le masque implicite d'une route RIP v1.
func classfulBits(ip net.IP) int {
	ip = ip.To4()
	switch {
	case ip == nil || ip.Equal(net.IPv4zero):
		return 0
	case ip[0] < 128:
		return 8
	case ip[0] < 192:
		return 16
	}
	return 24
}

// ripMaxListed borne le nombre de routes recopiées dans la fiche.
const ripMaxListed = 24

// parseRIP analyse une annonce ou une réponse RIP.
func parseRIP(data []byte, src net.IP) []Finding {
	version, routes, ok := RIPRoutes(data)
	ip := ipv4String(src)
	if !ok || ip == "" {
		return nil
	}
	label := "RIP v" + strconv.Itoa(version)
	listed := routes
	if len(listed) > ripMaxListed {
		listed = append(append([]string(nil), listed[:ripMaxListed]...), "…")
	}
	fields := map[string]string{"routeCount": strconv.Itoa(len(routes))}
	if len(listed) > 0 {
		fields["routes"] = strings.Join(listed, ", ")
	}
	vd := model.VendorDiscovery{Protocol: "rip", Name: label, Capabilities: []string{"router"}, Fields: fields}
	return []Finding{{
		Protocol: "rip",
		IP:       ip,
		// Le résumé ne porte pas le détail des routes : il sert aussi de clé
		// d'anti-répétition, et une table peut arriver en plusieurs paquets.
		Summary: label + " · route advertisements",
		Detail:  copyMap(fields),
		apply: func(d *model.Device) {
			d.AddSource("rip")
			upsertAnnouncement(d, vd)
		},
	}}
}
