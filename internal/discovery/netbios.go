package discovery

import (
	"context"
	"encoding/binary"
	"net"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// NetBIOS : requête d'état de nœud (NBSTAT, RFC 1002 §4.2.17) en unicast sur
// UDP 137. La réponse donne la table de noms de la machine et son adresse MAC,
// ce qui fonctionne aussi à travers un routeur.

var netbiosPort = 137

const netbiosTimeout = 900 * time.Millisecond

func init() {
	register(&protocol{
		info:  ProtocolInfo{ID: "netbios", Name: "NetBIOS (NBSTAT)", Transport: "unicast"},
		order: 40,
		probe: netbiosProbe,
	})
}

// nbstatRequest construit la requête d'état de nœud pour le nom joker "*".
func nbstatRequest(txid uint16) []byte {
	req := make([]byte, 0, 50)
	req = binary.BigEndian.AppendUint16(req, txid)
	req = append(req, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00)
	// Nom "*" complété par des octets nuls, en encodage de premier niveau.
	req = append(req, 0x20, 'C', 'K')
	for i := 0; i < 30; i++ {
		req = append(req, 'A')
	}
	req = append(req, 0x00, 0x00, 0x21, 0x00, 0x01)
	return req
}

func netbiosProbe(ctx context.Context, s *session, ip net.IP) {
	conn, err := s.openSocket(ctx, 0, false)
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	txid := uint16(time.Now().UnixNano())
	dst := &net.UDPAddr{IP: ip, Port: netbiosPort}
	req := nbstatRequest(txid)
	buf := make([]byte, 2048)
	// Deux essais : la réponse UDP se perd parfois.
	for attempt := 0; attempt < 2 && ctx.Err() == nil; attempt++ {
		if _, err := conn.WriteToUDP(req, dst); err != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(netbiosTimeout / 2))
		for {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				break
			}
			if src == nil || !src.IP.Equal(ip) {
				continue
			}
			info, ok := parseNBSTAT(buf[:n], txid)
			if !ok {
				continue
			}
			s.emit(netbiosFinding(ip.String(), info))
			return
		}
	}
}

// parseNBSTAT analyse une réponse d'état de nœud.
func parseNBSTAT(data []byte, txid uint16) (model.NetBIOSInfo, bool) {
	var info model.NetBIOSInfo
	if len(data) < 12 || binary.BigEndian.Uint16(data[0:2]) != txid {
		return info, false
	}
	flags := binary.BigEndian.Uint16(data[2:4])
	if flags&0x8000 == 0 || flags&0x000f != 0 { // pas une réponse, ou code d'erreur
		return info, false
	}
	if binary.BigEndian.Uint16(data[6:8]) == 0 {
		return info, false
	}
	// Saute les éventuelles questions puis le nom de l'enregistrement réponse.
	off := 12
	for q := int(binary.BigEndian.Uint16(data[4:6])); q > 0; q-- {
		if off = skipNBName(data, off); off < 0 || off+4 > len(data) {
			return info, false
		}
		off += 4
	}
	if off = skipNBName(data, off); off < 0 || off+10 > len(data) {
		return info, false
	}
	if binary.BigEndian.Uint16(data[off:off+2]) != 0x0021 {
		return info, false
	}
	rdlen := int(binary.BigEndian.Uint16(data[off+8 : off+10]))
	off += 10
	if rdlen < 1 || off+rdlen > len(data) {
		// Certaines piles annoncent une longueur fausse : on borne au paquet.
		rdlen = len(data) - off
		if rdlen < 1 {
			return info, false
		}
	}
	rdata := data[off : off+rdlen]
	count := int(rdata[0])
	pos := 1
	for i := 0; i < count; i++ {
		if pos+18 > len(rdata) {
			return info, false
		}
		entry := rdata[pos : pos+18]
		pos += 18
		suffix := int(entry[15])
		nflags := binary.BigEndian.Uint16(entry[16:18])
		group := nflags&0x8000 != 0
		name := nbName(entry[:15])
		if name == "" {
			continue
		}
		info.Names = append(info.Names, model.NetBIOSName{Name: name, Suffix: suffix, Group: group})
		switch {
		case suffix == 0x00 && !group && info.Name == "":
			info.Name = name
		case suffix == 0x00 && group && info.Workgroup == "":
			info.Workgroup = name
		case suffix == 0x20 && !group:
			info.FileServer = true
		case suffix == 0x1c && group:
			info.DomainController = true
		case suffix == 0x1d && !group:
			info.MasterBrowser = true
		case suffix == 0x01 && group && strings.Contains(name, "MSBROWSE"):
			info.MasterBrowser = true
		}
	}
	if info.Name == "" {
		// Pas d'entrée 0x00 unique (Samba minimal) : on prend le serveur de fichiers.
		for _, n := range info.Names {
			if n.Suffix == 0x20 && !n.Group {
				info.Name = n.Name
				break
			}
		}
	}
	if pos+6 <= len(rdata) {
		info.MAC = formatMAC(rdata[pos : pos+6])
	}
	return info, len(info.Names) > 0
}

// skipNBName saute un nom encodé (suite d'étiquettes ou pointeur de
// compression) et retourne le décalage suivant, ou -1.
func skipNBName(data []byte, off int) int {
	for steps := 0; steps < 16; steps++ {
		if off >= len(data) {
			return -1
		}
		l := int(data[off])
		switch {
		case l == 0:
			return off + 1
		case l&0xc0 == 0xc0:
			if off+2 > len(data) {
				return -1
			}
			return off + 2
		default:
			off += 1 + l
		}
	}
	return -1
}

// nbName convertit les 15 octets d'un nom NetBIOS en texte affichable.
func nbName(b []byte) string {
	r := make([]rune, 0, len(b))
	for _, c := range b {
		switch {
		case c == 0:
			c = ' '
		case c < 0x20 || c == 0x7f:
			continue
		}
		r = append(r, rune(c)) // page de codes OEM lue comme du Latin-1
	}
	return strings.TrimSpace(string(r))
}

// netbiosFinding construit l'observation NetBIOS d'un hôte.
func netbiosFinding(ip string, info model.NetBIOSInfo) Finding {
	info.Names = append([]model.NetBIOSName(nil), info.Names...)
	summary := "NBSTAT"
	if info.Name != "" {
		summary += " " + info.Name
	}
	if info.Workgroup != "" {
		summary += " [" + info.Workgroup + "]"
	}
	detail := map[string]string{}
	if info.Name != "" {
		detail["name"] = info.Name
	}
	if info.Workgroup != "" {
		detail["workgroup"] = info.Workgroup
	}
	if info.MAC != "" {
		detail["mac"] = info.MAC
	}
	var roles []string
	if info.FileServer {
		roles = append(roles, "file-server")
	}
	if info.DomainController {
		roles = append(roles, "domain-controller")
	}
	if info.MasterBrowser {
		roles = append(roles, "master-browser")
	}
	if len(roles) > 0 {
		detail["roles"] = strings.Join(roles, ",")
	}
	return Finding{
		Protocol: "netbios",
		IP:       ip,
		MAC:      info.MAC,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("netbios")
			cp := info
			cp.Names = append([]model.NetBIOSName(nil), info.Names...)
			d.NetBIOS = &cp
			d.AddName("netbios", info.Name)
			setMAC(d, info.MAC)
		},
	}
}
