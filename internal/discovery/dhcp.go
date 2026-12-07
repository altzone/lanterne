package discovery

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Écoute passive DHCP : les demandes des clients (DISCOVER, REQUEST, INFORM)
// partent en broadcast vers le port 67 et portent le nom d'hôte, la classe
// constructeur et la liste de paramètres demandés. C'est la meilleure source
// pour identifier un téléphone qui masque sa MAC : il s'annonce à chaque
// connexion au réseau. Aucune trame n'est émise.

var dhcpPort = 67

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "dhcp", Name: "DHCP (écoute des demandes)", Transport: "broadcast"},
		order: 100,
		discover: func(ctx context.Context, s *session) error {
			p := &udpProto{
				id:         "dhcp",
				listenPort: dhcpPort,
				exclusive:  true,
				parse: func(s *session, data []byte, src *net.UDPAddr) []Finding {
					if f, ok := parseDHCP(data, src.IP); ok {
						return []Finding{f}
					}
					return nil
				},
			}
			return p.discover(ctx, s)
		},
	})
}

var dhcpMessageTypes = map[byte]string{1: "discover", 3: "request", 4: "decline", 7: "release", 8: "inform"}

// parseDHCP analyse une demande DHCP émise par un client.
func parseDHCP(data []byte, srcIP net.IP) (Finding, bool) {
	if len(data) < 241 || data[0] != 1 || data[1] != 1 || data[2] != 6 {
		return Finding{}, false
	}
	if binary.BigEndian.Uint32(data[236:240]) != 0x63825363 {
		return Finding{}, false
	}
	mac := formatMAC(data[28:34])
	if mac == "" {
		return Finding{}, false
	}
	ciaddr := ipv4String(net.IP(data[12:16]))
	var (
		hostname, vendorClass, requested, params, clientID, fqdn string
		msgType                                                  byte
	)
	opts := data[240:]
	for n := 0; len(opts) >= 1 && n < 128; n++ {
		code := opts[0]
		if code == 0 {
			opts = opts[1:]
			continue
		}
		if code == 255 || len(opts) < 2 {
			break
		}
		l := int(opts[1])
		if 2+l > len(opts) {
			break
		}
		val := opts[2 : 2+l]
		opts = opts[2+l:]
		switch code {
		case 12:
			hostname = cleanString(string(val), 120)
		case 50:
			if l == 4 {
				requested = ipv4String(net.IP(val))
			}
		case 53:
			if l == 1 {
				msgType = val[0]
			}
		case 55:
			parts := make([]string, 0, l)
			for _, c := range val {
				parts = append(parts, strconv.Itoa(int(c)))
			}
			params = strings.Join(parts, ",")
		case 60:
			vendorClass = cleanString(string(val), 120)
		case 61:
			if l <= 32 {
				clientID = hex.EncodeToString(val)
			}
		case 81:
			if l > 3 {
				fqdn = cleanString(strings.TrimSuffix(string(val[3:]), "."), 200)
			}
		}
	}
	kind, known := dhcpMessageTypes[msgType]
	if !known {
		return Finding{}, false
	}
	if hostname == "" && fqdn != "" && !strings.ContainsAny(fqdn, "\x00\x01\x02\x03\x04\x05\x06\x07\x08") {
		hostname = fqdn
	}
	// Adresse du client : celle qu'il utilise déjà, sinon celle qu'il demande
	// à (re)prendre. Un DISCOVER n'engage à rien : pas d'adresse.
	ip := ciaddr
	if ip == "" {
		ip = ipv4String(srcIP)
	}
	if ip == "" && msgType == 3 {
		ip = requested
	}

	vd := model.VendorDiscovery{Protocol: "dhcp", Name: hostname, Platform: vendorClass, MAC: mac, Fields: map[string]string{"messageType": kind}}
	for k, v := range map[string]string{"params": params, "requestedIp": requested, "clientId": clientID, "fingerprint": dhcpFingerprint(params, vendorClass)} {
		if v != "" {
			vd.Fields[k] = v
		}
	}
	osName, osDetail := dhcpOS(vendorClass)

	summary := "DHCP " + strings.ToUpper(kind)
	if hostname != "" {
		summary += " " + hostname
	}
	if vendorClass != "" {
		summary += " (" + vendorClass + ")"
	}
	detail := map[string]string{"type": kind, "mac": mac}
	for k, v := range map[string]string{"hostname": hostname, "vendorClass": vendorClass, "requestedIp": requested, "params": params} {
		if v != "" {
			detail[k] = v
		}
	}
	return Finding{
		Protocol: "dhcp",
		IP:       ip,
		MAC:      mac,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("dhcp")
			upsertAnnouncement(d, vd)
			d.AddName("dhcp", hostname)
			setMAC(d, mac)
			if d.OS == "" && osName != "" {
				d.OS = osName
				setIfEmpty(&d.OSDetail, osDetail)
			}
		},
	}, true
}

// dhcpOS déduit le système des classes constructeur sans ambiguïté.
func dhcpOS(vendorClass string) (name, detail string) {
	low := strings.ToLower(vendorClass)
	switch {
	case strings.HasPrefix(low, "android-dhcp-"):
		return "Android", "Android " + vendorClass[len("android-dhcp-"):]
	case strings.HasPrefix(low, "msft "):
		return "Windows", ""
	}
	return "", ""
}

// dhcpFingerprint reconnaît quelques listes de paramètres caractéristiques.
// Le classifieur dispose de la liste brute dans Fields["params"].
func dhcpFingerprint(params, vendorClass string) string {
	low := strings.ToLower(vendorClass)
	switch {
	case strings.HasPrefix(low, "android-dhcp-"):
		return "android"
	case strings.HasPrefix(low, "msft "):
		return "windows"
	case strings.HasPrefix(low, "dhcpcd") || strings.HasPrefix(low, "udhcp"):
		return "linux"
	case strings.HasPrefix(params, "1,121,3,6,15,108,114,119,252") || strings.HasPrefix(params, "1,121,3,6,15,119,252"):
		return "apple"
	}
	return ""
}
