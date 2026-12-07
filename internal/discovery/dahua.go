package discovery

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"net"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Découverte Dahua (DHDiscover) sur UDP 37810 : en-tête binaire « DHIP » de
// 32 octets suivi d'un document JSON. Les équipements répondent en unicast.

var dahuaPort = 37810

var dahuaGroup = net.IPv4(239, 255, 255, 251)

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "dahua", Name: "Dahua (DHDiscover)", Transport: "broadcast"},
		order: 80,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id: "dahua",
				queries: func(s *session) []udpQuery {
					dsts := s.dsts("dahua", append(s.broadcastAddrs(dahuaPort), &net.UDPAddr{IP: dahuaGroup, Port: dahuaPort})...)
					return []udpQuery{{payload: dahuaRequest(), dsts: dsts}}
				},
				parse: func(s *session, data []byte, src *net.UDPAddr) []Finding {
					if f, ok := parseDahua(data, src.IP); ok {
						return []Finding{f}
					}
					return nil
				},
			}
			return p.discover(ctx, s)
		},
	})
}

// dahuaPacket place un corps JSON derrière l'en-tête DHIP.
func dahuaPacket(body []byte) []byte {
	h := make([]byte, 32, 32+len(body))
	h[0] = 0x20
	copy(h[4:8], "DHIP")
	binary.LittleEndian.PutUint32(h[16:20], uint32(len(body)))
	binary.LittleEndian.PutUint32(h[24:28], uint32(len(body)))
	return append(h, body...)
}

func dahuaRequest() []byte {
	return dahuaPacket([]byte(`{ "method" : "DHDiscover.search", "params" : { "mac" : "", "uni" : 1 } }` + "\n"))
}

type dahuaReply struct {
	MAC    string `json:"mac"`
	Method string `json:"method"`
	Params struct {
		DeviceInfo struct {
			DeviceClass string          `json:"DeviceClass"`
			DeviceType  string          `json:"DeviceType"`
			MachineName string          `json:"MachineName"`
			SerialNo    string          `json:"SerialNo"`
			Vendor      string          `json:"Vendor"`
			Version     string          `json:"Version"`
			Port        json.RawMessage `json:"Port"`
			HTTPPort    json.RawMessage `json:"HttpPort"`
			IPv4Address struct {
				IPAddress      string `json:"IPAddress"`
				DefaultGateway string `json:"DefaultGateway"`
				SubnetMask     string `json:"SubnetMask"`
			} `json:"IPv4Address"`
		} `json:"deviceInfo"`
	} `json:"params"`
}

// parseDahua analyse une réponse DHDiscover.
func parseDahua(data []byte, srcIP net.IP) (Finding, bool) {
	if len(data) < 34 || !bytes.Equal(data[4:8], []byte("DHIP")) {
		return Finding{}, false
	}
	body := data[32:]
	if i := bytes.IndexByte(body, '{'); i >= 0 {
		body = body[i:]
	} else {
		return Finding{}, false
	}
	body = bytes.TrimRight(body, "\x00\r\n ")
	var r dahuaReply
	if err := json.Unmarshal(body, &r); err != nil {
		return Finding{}, false
	}
	info := &r.Params.DeviceInfo
	if r.Method == "DHDiscover.search" || (r.MAC == "" && info.DeviceType == "" && info.SerialNo == "") {
		return Finding{}, false // notre propre requête, ou réponse vide
	}
	vd := model.VendorDiscovery{
		Protocol: "dahua",
		Name:     cleanString(info.MachineName, 120),
		Model:    cleanString(info.DeviceType, 80),
		Platform: cleanString(info.Vendor, 80),
		Version:  cleanString(info.Version, 80),
		MAC:      normalizeMAC(r.MAC),
		Fields:   map[string]string{},
	}
	if vd.Platform == "" || strings.EqualFold(vd.Platform, "General") {
		vd.Platform = "Dahua" // matériel Dahua vendu sans marque
	}
	serial := cleanString(info.SerialNo, 80)
	for k, v := range map[string]string{
		"serial": serial, "deviceClass": cleanString(info.DeviceClass, 40),
		"httpPort": jsonNumber(info.HTTPPort), "port": jsonNumber(info.Port),
		"gateway": cleanString(info.IPv4Address.DefaultGateway, 40), "mask": cleanString(info.IPv4Address.SubnetMask, 40),
	} {
		if v != "" {
			vd.Fields[k] = v
		}
	}
	ip := ipv4String(net.ParseIP(info.IPv4Address.IPAddress))
	if ip == "" {
		ip = ipv4String(srcIP)
	}
	if ip != "" {
		vd.Fields["ip"] = ip
	}
	vendor := vd.Platform
	summary := "DHDiscover"
	for _, part := range []string{vd.Name, vd.Model, vd.Version} {
		if part != "" {
			summary += " " + part
		}
	}
	detail := map[string]string{}
	for k, v := range map[string]string{"name": vd.Name, "model": vd.Model, "version": vd.Version, "mac": vd.MAC, "serial": serial, "class": vd.Fields["deviceClass"]} {
		if v != "" {
			detail[k] = v
		}
	}
	return Finding{
		Protocol: "dahua",
		IP:       ip,
		MAC:      vd.MAC,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("dahua")
			upsertAnnouncement(d, vd)
			d.AddName("dahua", vd.Name)
			setMAC(d, vd.MAC)
			setIfEmpty(&d.Vendor, vendor)
			setIfEmpty(&d.Model, vd.Model)
			setIfEmpty(&d.Firmware, vd.Version)
			setIfEmpty(&d.Serial, serial)
		},
	}, true
}

// jsonNumber rend un nombre JSON (ou une chaîne numérique) en texte.
func jsonNumber(raw json.RawMessage) string {
	s := string(bytes.Trim(raw, `" `))
	if s == "" || s == "null" {
		return ""
	}
	if _, err := strconv.ParseFloat(s, 64); err != nil {
		return ""
	}
	return s
}
