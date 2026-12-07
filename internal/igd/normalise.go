package igd

import (
	"net/netip"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// normalise remplit les champs normalisés de GatewayInfo à partir des valeurs
// lues sur les services connus. Retourne les services de connexion, le
// meilleur en tête, pour la lecture des redirections de ports.
func (r *reader) normalise(svcs []*service) []*service {
	info := r.info

	// Connexion WAN : s'il y en a plusieurs (IP et PPP, lien de secours...),
	// celle qui est établie l'emporte.
	var conns []*service
	best, bestScore := -1, -1
	for _, s := range svcs {
		if s.rank != rankConn {
			continue
		}
		score := 0
		if strings.EqualFold(s.value("GetStatusInfo", "NewConnectionStatus"), "Connected") {
			score += 2
		}
		if publicIP(s.value("GetExternalIPAddress", "NewExternalIPAddress")) != "" {
			score++
		}
		if score > bestScore {
			best, bestScore = len(conns), score
		}
		conns = append(conns, s)
	}
	if best > 0 {
		conns[0], conns[best] = conns[best], conns[0]
	}
	if len(conns) > 0 {
		s := conns[0]
		info.ExternalIP = publicIP(s.value("GetExternalIPAddress", "NewExternalIPAddress"))
		info.ConnectionStatus = clean(s.value("GetStatusInfo", "NewConnectionStatus"), 64)
		if e := clean(s.value("GetStatusInfo", "NewLastConnectionError"), 64); !strings.EqualFold(e, "ERROR_NONE") {
			info.LastError = e
		}
		info.UptimeSeconds = parseInt(s.value("GetStatusInfo", "NewUptime"))
		info.ConnectionType = clean(s.value("GetConnectionTypeInfo", "NewConnectionType"), 64)
		info.NATEnabled = parseBool(s.value("GetNATRSIPStatus", "NewNATEnabled"))
	}

	// Lien physique : le premier qui est « Up », sinon le premier renseigné.
	var link *service
	for _, s := range svcs {
		if s.rank != rankLink || len(s.out.Values) == 0 {
			continue
		}
		if link == nil {
			link = s
		}
		if strings.EqualFold(s.value("GetCommonLinkProperties", "NewPhysicalLinkStatus"), "Up") {
			link = s
			break
		}
	}
	if link != nil {
		info.WANAccessType = clean(link.value("GetCommonLinkProperties", "NewWANAccessType"), 64)
		info.LinkStatus = clean(link.value("GetCommonLinkProperties", "NewPhysicalLinkStatus"), 64)
		info.UpstreamBps = parseInt(link.value("GetCommonLinkProperties", "NewLayer1UpstreamMaxBitRate"))
		info.DownstreamBps = parseInt(link.value("GetCommonLinkProperties", "NewLayer1DownstreamMaxBitRate"))
		info.BytesSent = parseUint(link.value("GetTotalBytesSent", "NewTotalBytesSent"))
		info.BytesReceived = parseUint(link.value("GetTotalBytesReceived", "NewTotalBytesReceived"))
	}

	for _, s := range svcs {
		switch s.rank {
		case rankLAN:
			if len(info.DNSServers) == 0 {
				info.DNSServers = parseAddrList(s.value("GetDNSServers", "NewDNSServers"))
			}
		case rankFw:
			if info.FirewallEnabled == nil {
				info.FirewallEnabled = parseBool(s.value("GetFirewallStatus", "FirewallEnabled"))
				info.InboundPinholeAllowed = parseBool(s.value("GetFirewallStatus", "InboundPinholeAllowed"))
			}
		}
	}
	return conns
}

// mappingFrom range une entrée de GetGenericPortMappingEntry.
func mappingFrom(args []outArg) model.PortMapping {
	proto := strings.ToUpper(clean(arg(args, "NewProtocol"), 8))
	enabled := parseBool(arg(args, "NewEnabled"))
	return model.PortMapping{
		Protocol:       proto,
		ExternalPort:   parsePort(arg(args, "NewExternalPort")),
		InternalClient: clean(arg(args, "NewInternalClient"), 64),
		InternalPort:   parsePort(arg(args, "NewInternalPort")),
		Description:    clean(arg(args, "NewPortMappingDescription"), 128),
		Enabled:        enabled != nil && *enabled,
		RemoteHost:     clean(arg(args, "NewRemoteHost"), 64),
		LeaseSeconds:   parseInt(arg(args, "NewLeaseDuration")),
	}
}

// publicIP valide une adresse externe ; « 0.0.0.0 » (pas de connexion) et
// toute valeur illisible donnent une chaîne vide.
func publicIP(s string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil || a.IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
}

// parseAddrList lit une liste d'adresses séparées par des virgules ou des blancs.
func parseAddrList(s string) []string {
	var out []string
	for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == ' ' }) {
		if a := publicIP(f); a != "" && len(out) < 8 {
			out = append(out, a)
		}
	}
	return out
}

func parseBool(s string) *bool {
	var v bool
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on":
		v = true
	case "0", "false", "no", "off":
	default:
		return nil
	}
	return &v
}

// parseInt lit un entier positif ; toute autre valeur donne 0.
func parseInt(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func parseUint(s string) uint64 {
	n, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0
	}
	return n
}

func parsePort(s string) int {
	n := parseInt(s)
	if n > 65535 {
		return 0
	}
	return int(n)
}
