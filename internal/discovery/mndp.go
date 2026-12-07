package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// MNDP : MikroTik Neighbor Discovery Protocol. Les équipements RouterOS et
// SwOS s'annoncent en broadcast sur UDP 5678 ; un datagramme de quatre octets
// nuls les fait répondre immédiatement.

var mndpPort = 5678

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "mndp", Name: "MikroTik (MNDP)", Transport: "broadcast"},
		order: 50,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "mndp",
				listenPort: mndpPort,
				bindPort:   mndpPort,
				queries: func(s *session) []udpQuery {
					return []udpQuery{{payload: []byte{0, 0, 0, 0}, dsts: s.dsts("mndp", s.broadcastAddrs(mndpPort)...)}}
				},
				parse: func(s *session, data []byte, src *net.UDPAddr) []Finding {
					if f, ok := parseMNDP(data, src.IP, s.localPortName()); ok {
						return []Finding{f}
					}
					return nil
				},
			}
			return p.discover(ctx, s)
		},
	})
}

// Types de TLV MNDP.
const (
	mndpMAC        = 1
	mndpIdentity   = 5
	mndpVersion    = 7
	mndpPlatform   = 8
	mndpUptime     = 10
	mndpSoftwareID = 11
	mndpBoard      = 12
	mndpUnpack     = 14
	mndpIPv6       = 15
	mndpInterface  = 16
	mndpIPv4       = 17
)

// parseMNDP analyse une annonce MNDP.
func parseMNDP(data []byte, srcIP net.IP, localPort string) (Finding, bool) {
	if len(data) < 8 {
		return Finding{}, false // requête (4 octets) ou paquet tronqué
	}
	vd := model.VendorDiscovery{Protocol: "mndp", Fields: map[string]string{}}
	var ifName, tlvIP, ipv6 string
	tlv16(data[4:], func(typ uint16, val []byte) {
		switch typ {
		case mndpMAC:
			vd.MAC = formatMAC(val)
		case mndpIdentity:
			vd.Name = cleanString(string(val), 120)
		case mndpVersion:
			vd.Version = cleanString(string(val), 80)
		case mndpPlatform:
			vd.Platform = cleanString(string(val), 80)
		case mndpUptime:
			if len(val) == 4 {
				vd.Fields["uptime"] = strconv.FormatUint(uint64(binary.LittleEndian.Uint32(val)), 10)
			}
		case mndpSoftwareID:
			vd.Fields["softwareId"] = cleanString(string(val), 40)
		case mndpBoard:
			vd.Model = cleanString(string(val), 80)
		case mndpUnpack:
			if len(val) == 1 {
				vd.Fields["unpack"] = strconv.Itoa(int(val[0]))
			}
		case mndpIPv6:
			if len(val) == net.IPv6len {
				ipv6 = net.IP(val).String()
				vd.Fields["ipv6"] = ipv6
			}
		case mndpInterface:
			ifName = cleanString(string(val), 64)
			vd.Fields["interface"] = ifName
		case mndpIPv4:
			if len(val) == net.IPv4len {
				tlvIP = ipv4String(net.IP(val))
			}
		}
	})
	if vd.MAC == "" && vd.Name == "" && vd.Model == "" {
		return Finding{}, false
	}
	ip := ipv4String(srcIP)
	if ip == "" {
		ip = tlvIP // équipement sans adresse sur ce lien : source 0.0.0.0
	}
	if ip != "" {
		vd.Fields["ip"] = ip
	}
	if len(vd.Fields) == 0 {
		vd.Fields = nil
	}

	osName := mndpOS(vd.Model, vd.Version)
	isMikroTik := vd.Platform == "" || strings.EqualFold(vd.Platform, "MikroTik")
	summary := "MNDP"
	for _, part := range []string{vd.Name, vd.Model, osName + " " + vd.Version} {
		if part = strings.TrimSpace(part); part != "" {
			summary += " " + part
		}
	}
	detail := map[string]string{}
	for k, v := range map[string]string{"identity": vd.Name, "board": vd.Model, "version": vd.Version, "platform": vd.Platform, "interface": ifName, "mac": vd.MAC} {
		if v != "" {
			detail[k] = v
		}
	}
	nb := &model.Neighbor{
		Protocol: "mndp", Source: "udp", LocalPort: localPort,
		ChassisID: vd.MAC, PortID: ifName, SysName: vd.Name, Platform: vd.Model, Version: vd.Version, MAC: vd.MAC,
	}
	if ip != "" {
		nb.MgmtIPs = []string{ip}
	}
	return Finding{
		Protocol: "mndp",
		IP:       ip,
		MAC:      vd.MAC,
		Summary:  summary,
		Detail:   detail,
		Neighbor: nb,
		apply: func(d *model.Device) {
			d.AddSource("mndp")
			upsertAnnouncement(d, vd)
			d.AddName("mndp", vd.Name)
			setMAC(d, vd.MAC)
			if ipv6 != "" {
				addIPv6(d, ipv6)
			}
			setIfEmpty(&d.Model, vd.Model)
			if isMikroTik {
				setIfEmpty(&d.Vendor, "MikroTik")
				if d.OS == "" {
					d.OS = osName
					setIfEmpty(&d.OSDetail, vd.Version)
				}
				setIfEmpty(&d.Firmware, vd.Version)
			}
		},
	}, true
}

// mndpOS distingue RouterOS de SwOS (commutateurs CSS, RB250/RB260, ou CRS
// démarrés sous SwOS) d'après la carte et le format de version.
func mndpOS(board, version string) string {
	b := strings.ToUpper(board)
	if strings.HasPrefix(b, "CSS") || strings.HasPrefix(b, "RB260") || strings.HasPrefix(b, "RB250") {
		return "SwOS"
	}
	if version != "" && !strings.Contains(version, "(") && (strings.HasPrefix(version, "1.") || strings.HasPrefix(version, "2.")) {
		return "SwOS"
	}
	return "RouterOS"
}
