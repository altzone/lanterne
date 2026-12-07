package discovery

import (
	"context"
	"encoding/json"
	"net"

	"github.com/altzone/lanterne/internal/model"
)

// TP-Link Kasa (prises, ampoules, interrupteurs connectés) : requête JSON
// « get_sysinfo » chiffrée par un XOR à clé glissante, en broadcast sur UDP
// 9999. Chaque équipement répond en unicast avec sa fiche.

var kasaPort = 9999

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "kasa", Name: "TP-Link Kasa", Transport: "broadcast"},
		order: 90,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id: "kasa",
				queries: func(s *session) []udpQuery {
					return []udpQuery{{
						payload: kasaCrypt([]byte(`{"system":{"get_sysinfo":{}}}`), true),
						dsts:    s.dsts("kasa", s.broadcastAddrs(kasaPort)...),
					}}
				},
				parse: func(s *session, data []byte, src *net.UDPAddr) []Finding {
					if f, ok := parseKasa(data, src.IP); ok {
						return []Finding{f}
					}
					return nil
				},
			}
			return p.discover(ctx, s)
		},
	})
}

// kasaCrypt applique le XOR à clé glissante de Kasa (clé initiale 171).
func kasaCrypt(in []byte, encrypt bool) []byte {
	out := make([]byte, len(in))
	key := byte(171)
	for i, c := range in {
		out[i] = c ^ key
		if encrypt {
			key = out[i]
		} else {
			key = c
		}
	}
	return out
}

type kasaReply struct {
	System struct {
		Sysinfo struct {
			Alias    string          `json:"alias"`
			Model    string          `json:"model"`
			DevName  string          `json:"dev_name"`
			Type     string          `json:"type"`
			MicType  string          `json:"mic_type"`
			SwVer    string          `json:"sw_ver"`
			HwVer    string          `json:"hw_ver"`
			MAC      string          `json:"mac"`
			MicMAC   string          `json:"mic_mac"`
			DeviceID string          `json:"deviceId"`
			RSSI     json.RawMessage `json:"rssi"`
		} `json:"get_sysinfo"`
	} `json:"system"`
}

// parseKasa analyse une réponse get_sysinfo.
func parseKasa(data []byte, srcIP net.IP) (Finding, bool) {
	if len(data) < 16 || len(data) > 8192 {
		return Finding{}, false
	}
	plain := kasaCrypt(data, false)
	if plain[0] != '{' {
		return Finding{}, false
	}
	var r kasaReply
	if err := json.Unmarshal(plain, &r); err != nil {
		return Finding{}, false
	}
	si := &r.System.Sysinfo
	if si.Model == "" && si.Alias == "" && si.DeviceID == "" {
		return Finding{}, false
	}
	mac := normalizeMAC(si.MAC)
	if mac == "" {
		mac = normalizeMAC(si.MicMAC)
	}
	kind := si.Type
	if kind == "" {
		kind = si.MicType
	}
	vd := model.VendorDiscovery{
		Protocol: "kasa",
		Name:     cleanString(si.Alias, 120),
		Model:    cleanString(si.Model, 80),
		Platform: "TP-Link Kasa",
		Version:  cleanString(si.SwVer, 80),
		MAC:      mac,
		Fields:   map[string]string{},
	}
	for k, v := range map[string]string{
		"type": cleanString(kind, 60), "devName": cleanString(si.DevName, 120),
		"hwVer": cleanString(si.HwVer, 40), "deviceId": cleanString(si.DeviceID, 80), "rssi": jsonNumber(si.RSSI),
	} {
		if v != "" {
			vd.Fields[k] = v
		}
	}
	ip := ipv4String(srcIP)
	summary := "Kasa"
	for _, part := range []string{vd.Name, vd.Model, vd.Fields["devName"]} {
		if part != "" {
			summary += " " + part
		}
	}
	detail := map[string]string{}
	for k, v := range map[string]string{"alias": vd.Name, "model": vd.Model, "type": vd.Fields["type"], "version": vd.Version, "mac": mac} {
		if v != "" {
			detail[k] = v
		}
	}
	return Finding{
		Protocol: "kasa",
		IP:       ip,
		MAC:      mac,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("kasa")
			upsertAnnouncement(d, vd)
			d.AddName("kasa", vd.Name)
			setMAC(d, mac)
			setIfEmpty(&d.Vendor, "TP-Link")
			setIfEmpty(&d.Model, vd.Model)
			setIfEmpty(&d.Firmware, vd.Version)
		},
	}, true
}
