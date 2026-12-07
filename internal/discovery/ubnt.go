package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Découverte Ubiquiti (airMAX, UniFi, EdgeMAX) sur UDP 10001. La requête v1
// (01 00 00 00) et la requête v2 (02 08 00 00) sont envoyées en broadcast et
// vers le groupe 233.89.188.1 ; les équipements répondent en unicast, et les
// UniFi s'annoncent aussi spontanément.

var ubntPort = 10001

var ubntGroup = net.IPv4(233, 89, 188, 1)

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "ubnt", Name: "Ubiquiti Discovery", Transport: "broadcast"},
		order: 60,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "ubnt",
				listenPort: ubntPort,
				groups:     []net.IP{ubntGroup},
				queries: func(s *session) []udpQuery {
					dsts := s.dsts("ubnt", append(s.broadcastAddrs(ubntPort), &net.UDPAddr{IP: ubntGroup, Port: ubntPort})...)
					return []udpQuery{
						{payload: []byte{0x01, 0x00, 0x00, 0x00}, dsts: dsts},
						{payload: []byte{0x02, 0x08, 0x00, 0x00}, dsts: dsts},
					}
				},
				parse: func(s *session, data []byte, src *net.UDPAddr) []Finding {
					if f, ok := parseUBNT(data, src.IP, s.localPortName()); ok {
						return []Finding{f}
					}
					return nil
				},
			}
			return p.discover(ctx, s)
		},
	})
}

// parseUBNT analyse une réponse ou une annonce Ubiquiti (v1 ou v2).
func parseUBNT(data []byte, srcIP net.IP, localPort string) (Finding, bool) {
	if len(data) < 7 || (data[0] != 1 && data[0] != 2) {
		return Finding{}, false
	}
	body := data[4:]
	if l := int(binary.BigEndian.Uint16(data[2:4])); l < len(body) {
		body = body[:l]
	}
	vd := model.VendorDiscovery{Protocol: "ubnt", Platform: "Ubiquiti", Fields: map[string]string{}}
	var firmware, shortModel, fullModel string
	var ips []string
	for n := 0; len(body) >= 3 && n < 128; n++ {
		typ := body[0]
		l := int(binary.BigEndian.Uint16(body[1:3]))
		body = body[3:]
		if l > len(body) {
			break
		}
		val := body[:l]
		body = body[l:]
		switch typ {
		case 0x01:
			if vd.MAC == "" {
				vd.MAC = formatMAC(val)
			}
		case 0x02:
			if len(val) == 10 {
				if vd.MAC == "" {
					vd.MAC = formatMAC(val[:6])
				}
				ips = appendUnique(ips, 8, ipv4String(net.IP(val[6:10])))
			}
		case 0x03:
			firmware = cleanString(string(val), 120)
		case 0x0a:
			if len(val) == 4 {
				vd.Fields["uptime"] = strconv.FormatUint(uint64(binary.BigEndian.Uint32(val)), 10)
			}
		case 0x0b:
			vd.Name = cleanString(string(val), 120)
		case 0x0c:
			shortModel = cleanString(string(val), 80)
		case 0x0d:
			if e := cleanString(string(val), 64); e != "" {
				vd.Fields["essid"] = e
			}
		case 0x0e:
			if len(val) == 1 {
				vd.Fields["wmode"] = strconv.Itoa(int(val[0]))
			}
		case 0x13:
			if vd.MAC == "" {
				vd.MAC = formatMAC(val)
			}
		case 0x14, 0x15:
			if m := cleanString(string(val), 80); m != "" && fullModel == "" {
				fullModel = m
			}
		case 0x16:
			vd.Version = cleanString(string(val), 80)
		}
	}
	if vd.MAC == "" && vd.Name == "" && firmware == "" && shortModel == "" && fullModel == "" {
		return Finding{}, false
	}
	vd.Model = fullModel
	if vd.Model == "" {
		vd.Model = shortModel
	} else if shortModel != "" && shortModel != fullModel {
		vd.Fields["platform"] = shortModel
	}
	if firmware != "" {
		vd.Fields["firmware"] = firmware
		if vd.Version == "" {
			vd.Version = firmware
		}
	}
	ip := ipv4String(srcIP)
	if ip == "" && len(ips) > 0 {
		ip = ips[0]
	}
	if len(ips) > 0 {
		vd.Fields["ips"] = strings.Join(ips, ",")
	}
	if len(vd.Fields) == 0 {
		vd.Fields = nil
	}

	summary := "Ubiquiti"
	for _, part := range []string{vd.Name, vd.Model, vd.Version} {
		if part != "" {
			summary += " " + part
		}
	}
	detail := map[string]string{}
	for k, v := range map[string]string{"hostname": vd.Name, "model": vd.Model, "version": vd.Version, "mac": vd.MAC, "essid": vd.Fields["essid"]} {
		if v != "" {
			detail[k] = v
		}
	}
	nb := &model.Neighbor{
		Protocol: "ubnt", Source: "udp", LocalPort: localPort,
		ChassisID: vd.MAC, SysName: vd.Name, Platform: vd.Model, Version: vd.Version, MAC: vd.MAC,
		MgmtIPs: appendUnique(nil, 8, append([]string{ip}, ips...)...),
	}
	return Finding{
		Protocol: "ubnt",
		IP:       ip,
		MAC:      vd.MAC,
		Summary:  summary,
		Detail:   detail,
		Neighbor: nb,
		apply: func(d *model.Device) {
			d.AddSource("ubnt")
			upsertAnnouncement(d, vd)
			d.AddName("ubnt", vd.Name)
			setMAC(d, vd.MAC)
			setIfEmpty(&d.Vendor, "Ubiquiti")
			setIfEmpty(&d.Model, vd.Model)
			setIfEmpty(&d.Firmware, vd.Version)
		},
	}, true
}
