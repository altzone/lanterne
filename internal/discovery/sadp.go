package discovery

import (
	"bytes"
	"context"
	"encoding/xml"
	"io"
	"net"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// SADP : découverte des caméras et enregistreurs Hikvision (et marques
// dérivées). Sonde XML envoyée au groupe 239.255.255.250:37020 ; les
// équipements répondent sur ce même groupe, y compris quand leur adresse IP
// n'appartient pas au sous-réseau local.

var sadpPort = 37020

var sadpGroup = net.IPv4(239, 255, 255, 250)

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "sadp", Name: "Hikvision (SADP)", Transport: "multicast"},
		order: 70,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "sadp",
				listenPort: sadpPort,
				groups:     []net.IP{sadpGroup},
				bindPort:   sadpPort,
				queries: func(s *session) []udpQuery {
					probe := `<?xml version="1.0" encoding="utf-8"?><Probe><Uuid>` + strings.ToUpper(newUUID()) + `</Uuid><Types>inquiry</Types></Probe>`
					return []udpQuery{{payload: []byte(probe), dsts: s.dsts("sadp", &net.UDPAddr{IP: sadpGroup, Port: sadpPort})}}
				},
				parse: func(s *session, data []byte, src *net.UDPAddr) []Finding {
					if f, ok := parseSADP(data, src.IP); ok {
						return []Finding{f}
					}
					return nil
				},
			}
			return p.discover(ctx, s)
		},
	})
}

// xmlLeaves lit un petit document XML et retourne le texte de chaque élément
// feuille, indexé par son nom local. Retourne aussi le nom de la racine.
func xmlLeaves(data []byte, max int) (root string, leaves map[string]string) {
	if len(data) > 64<<10 {
		data = data[:64<<10]
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	leaves = map[string]string{}
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > 32 {
				return root, leaves
			}
			if root == "" {
				root = t.Name.Local
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) < 2 || len(leaves) >= max {
				continue
			}
			text := cleanString(string(t), 200)
			if text == "" {
				continue
			}
			name := stack[len(stack)-1]
			if _, dup := leaves[name]; !dup {
				leaves[name] = text
			}
		}
	}
	return root, leaves
}

// parseSADP analyse une réponse SADP (<ProbeMatch>).
func parseSADP(data []byte, srcIP net.IP) (Finding, bool) {
	root, v := xmlLeaves(data, 64)
	if root != "ProbeMatch" && root != "Hello" {
		return Finding{}, false
	}
	vd := model.VendorDiscovery{
		Protocol: "sadp",
		Platform: "Hikvision",
		Model:    v["DeviceDescription"],
		Version:  v["SoftwareVersion"],
		MAC:      normalizeMAC(v["MAC"]),
		Fields:   map[string]string{},
	}
	for field, key := range map[string]string{
		"serial": "DeviceSN", "deviceType": "DeviceType", "httpPort": "HttpPort", "commandPort": "CommandPort",
		"activated": "Activated", "dhcp": "DHCP", "gateway": "IPv4Gateway", "mask": "IPv4SubnetMask",
		"bootTime": "BootTime", "dspVersion": "DSPVersion", "digitalChannels": "DigitalChannelNum",
	} {
		if val := v[key]; val != "" {
			vd.Fields[field] = val
		}
	}
	if vd.MAC == "" && vd.Model == "" && len(vd.Fields) == 0 {
		return Finding{}, false
	}
	// L'adresse annoncée fait foi : une caméra en configuration d'usine
	// répond depuis une IP hors du sous-réseau.
	ip := ipv4String(net.ParseIP(v["IPv4Address"]))
	if ip == "" {
		ip = ipv4String(srcIP)
	}
	if ip != "" {
		vd.Fields["ip"] = ip
	}
	serial := vd.Fields["serial"]
	summary := "SADP"
	for _, part := range []string{vd.Model, vd.Version} {
		if part != "" {
			summary += " " + part
		}
	}
	detail := map[string]string{}
	for k, val := range map[string]string{"model": vd.Model, "version": vd.Version, "mac": vd.MAC, "serial": serial, "activated": vd.Fields["activated"]} {
		if val != "" {
			detail[k] = val
		}
	}
	return Finding{
		Protocol: "sadp",
		IP:       ip,
		MAC:      vd.MAC,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("sadp")
			upsertAnnouncement(d, vd)
			setMAC(d, vd.MAC)
			setIfEmpty(&d.Vendor, "Hikvision")
			setIfEmpty(&d.Model, vd.Model)
			setIfEmpty(&d.Firmware, vd.Version)
			setIfEmpty(&d.Serial, serial)
		},
	}, true
}
