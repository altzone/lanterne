package discovery

import (
	"encoding/binary"
	"encoding/hex"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/altzone/lanterne/internal/model"
)

// Analyse des trames de niveau 2 : LLDP (IEEE 802.1AB), CDP (Cisco) et ARP.
// Les analyseurs sont en Go pur et indépendants de la capture : ils reçoivent
// une trame Ethernet complète et ne paniquent jamais sur une trame tronquée.

const (
	etherTypeARP  = 0x0806
	etherTypeVLAN = 0x8100
	etherTypeQinQ = 0x88a8
	etherTypeLLDP = 0x88cc
)

// parseL2Frame analyse une trame Ethernet et retourne les observations
// qu'elle contient. localPort est le nom de l'interface de capture.
func parseL2Frame(frame []byte, localPort string) []Finding {
	if len(frame) < 14 {
		return nil
	}
	src := frame[6:12]
	etherType := binary.BigEndian.Uint16(frame[12:14])
	payload := frame[14:]
	for i := 0; i < 2 && (etherType == etherTypeVLAN || etherType == etherTypeQinQ); i++ {
		if len(payload) < 4 {
			return nil
		}
		etherType = binary.BigEndian.Uint16(payload[2:4])
		payload = payload[4:]
	}
	switch {
	case etherType == etherTypeLLDP:
		if f, ok := parseLLDP(payload, src, localPort); ok {
			return []Finding{f}
		}
	case etherType == etherTypeARP:
		if f, ok := parseARP(payload); ok {
			return []Finding{f}
		}
	case etherType <= 1500:
		// Trame 802.3 : le champ est une longueur, suivie d'un en-tête LLC/SNAP.
		if int(etherType) < len(payload) {
			payload = payload[:etherType]
		}
		if len(payload) >= 8 && payload[0] == 0xaa && payload[1] == 0xaa && payload[2] == 0x03 &&
			payload[3] == 0x00 && payload[4] == 0x00 && payload[5] == 0x0c &&
			payload[6] == 0x20 && payload[7] == 0x00 {
			if f, ok := parseCDP(payload[8:], src, localPort); ok {
				return []Finding{f}
			}
		}
	}
	return nil
}

// lldpCapNames : bits de capacités LLDP, du poids faible au poids fort.
var lldpCapNames = []string{"other", "repeater", "bridge", "wlan-ap", "router", "phone", "docsis", "station"}

// parseLLDP analyse une LLDPDU (charge utile de la trame, sans l'en-tête
// Ethernet). srcMAC est l'adresse source de la trame.
func parseLLDP(pdu, srcMAC []byte, localPort string) (Finding, bool) {
	nb := model.Neighbor{Protocol: "lldp", Source: "capture", LocalPort: localPort}
	var (
		chassisMAC                            string
		medManufacturer, medModel, medSerial  string
		medFirmware, medSoftware, medHardware string
		sysCaps, enabledCaps                  uint16
		seenChassis                           bool
		ipv6                                  []string
	)
	for n := 0; len(pdu) >= 2 && n < 256; n++ {
		hdr := binary.BigEndian.Uint16(pdu[0:2])
		typ, l := int(hdr>>9), int(hdr&0x01ff)
		pdu = pdu[2:]
		if l > len(pdu) {
			break
		}
		val := pdu[:l]
		pdu = pdu[l:]
		if typ == 0 {
			break
		}
		switch typ {
		case 1: // Chassis ID
			if len(val) < 2 {
				continue
			}
			seenChassis = true
			nb.ChassisID = lldpID(val[0] == 4, val[0] == 5, val[1:])
			if val[0] == 4 {
				chassisMAC = formatMAC(val[1:])
			}
		case 2: // Port ID
			if len(val) < 2 {
				continue
			}
			nb.PortID = lldpID(val[0] == 3, val[0] == 4, val[1:])
		case 4:
			nb.PortDescr = cleanString(string(val), 200)
		case 5:
			nb.SysName = cleanString(string(val), 200)
		case 6:
			nb.SysDescr = cleanString(string(val), 400)
		case 7:
			if len(val) >= 4 {
				sysCaps = binary.BigEndian.Uint16(val[0:2])
				enabledCaps = binary.BigEndian.Uint16(val[2:4])
			}
		case 8: // Management address
			if len(val) < 2 {
				continue
			}
			al := int(val[0])
			if al < 2 || 1+al > len(val) {
				continue
			}
			addr := val[2 : 1+al]
			switch {
			case val[1] == 1 && len(addr) == 4:
				nb.MgmtIPs = appendUnique(nb.MgmtIPs, 8, ipv4String(net.IP(addr)))
			case val[1] == 2 && len(addr) == 16:
				ipv6 = appendUnique(ipv6, 4, net.IP(addr).String())
			}
		case 127: // TLV propre à une organisation
			if len(val) < 4 {
				continue
			}
			oui := uint32(val[0])<<16 | uint32(val[1])<<8 | uint32(val[2])
			sub, data := val[3], val[4:]
			switch oui {
			case 0x0080c2: // IEEE 802.1
				if sub == 1 && len(data) >= 2 {
					nb.VLAN = int(binary.BigEndian.Uint16(data[0:2]))
				}
			case 0x0012bb: // LLDP-MED (TIA) : inventaire matériel
				text := cleanString(string(data), 120)
				switch sub {
				case 5:
					medHardware = text
				case 6:
					medFirmware = text
				case 7:
					medSoftware = text
				case 8:
					medSerial = text
				case 9:
					medManufacturer = text
				case 10:
					medModel = text
				}
			}
		}
	}
	if !seenChassis {
		return Finding{}, false
	}
	caps := enabledCaps
	if caps == 0 {
		caps = sysCaps
	}
	for i, name := range lldpCapNames {
		if caps&(1<<uint(i)) != 0 && name != "other" {
			nb.Capabilities = append(nb.Capabilities, name)
		}
	}
	nb.MAC = chassisMAC
	if nb.MAC == "" {
		nb.MAC = formatMAC(srcMAC)
	}
	nb.Platform = medModel
	nb.Version = medSoftware
	if nb.Version == "" {
		nb.Version = medFirmware
	}

	ip := ""
	if len(nb.MgmtIPs) > 0 {
		ip = nb.MgmtIPs[0]
	}
	vd := model.VendorDiscovery{
		Protocol: "lldp", Name: nb.SysName, Model: medModel, Platform: medManufacturer, Version: nb.Version,
		MAC: nb.MAC, Capabilities: append([]string(nil), nb.Capabilities...), Fields: map[string]string{},
	}
	for k, v := range map[string]string{
		"chassisId": nb.ChassisID, "portId": nb.PortID, "portDescr": nb.PortDescr, "sysDescr": nb.SysDescr,
		"mgmtIps": strings.Join(nb.MgmtIPs, ","), "serial": medSerial, "hardwareRev": medHardware, "firmwareRev": medFirmware,
	} {
		if v != "" {
			vd.Fields[k] = v
		}
	}
	if nb.VLAN != 0 {
		vd.Fields["vlan"] = strconv.Itoa(nb.VLAN)
	}

	summary := "LLDP"
	if nb.SysName != "" {
		summary += " " + nb.SysName
	} else {
		summary += " " + nb.ChassisID
	}
	if nb.PortID != "" {
		summary += " port " + nb.PortID
	}
	if len(nb.Capabilities) > 0 {
		summary += " (" + strings.Join(nb.Capabilities, ",") + ")"
	}
	detail := copyMap(vd.Fields)
	if detail == nil {
		detail = map[string]string{}
	}
	if nb.SysName != "" {
		detail["sysName"] = nb.SysName
	}
	if len(nb.Capabilities) > 0 {
		detail["capabilities"] = strings.Join(nb.Capabilities, ",")
	}
	nbCopy := nb
	return Finding{
		Protocol: "lldp",
		IP:       ip,
		MAC:      nb.MAC,
		Summary:  summary,
		Detail:   detail,
		Neighbor: &nbCopy,
		apply: func(d *model.Device) {
			d.AddSource("lldp")
			upsertAnnouncement(d, vd)
			d.AddName("lldp", nb.SysName)
			setMAC(d, nb.MAC)
			addIPv6(d, ipv6...)
			// L'inventaire LLDP-MED est renseigné par le constructeur.
			setIfEmpty(&d.Vendor, medManufacturer)
			setIfEmpty(&d.Model, medModel)
			setIfEmpty(&d.Serial, medSerial)
			setIfEmpty(&d.Firmware, nb.Version)
		},
	}, true
}

// lldpID rend un identifiant de châssis ou de port : MAC, adresse réseau,
// texte, ou à défaut hexadécimal.
func lldpID(isMAC, isNetAddr bool, id []byte) string {
	switch {
	case isMAC && len(id) == 6:
		if m := formatMAC(id); m != "" {
			return m
		}
	case isNetAddr && len(id) == 5 && id[0] == 1:
		return net.IP(id[1:5]).String()
	case isNetAddr && len(id) == 17 && id[0] == 2:
		return net.IP(id[1:17]).String()
	}
	if utf8.Valid(id) && isPrintable(id) {
		return cleanString(string(id), 200)
	}
	if len(id) > 32 {
		id = id[:32]
	}
	return hex.EncodeToString(id)
}

func isPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// cdpCaps : bits de capacités CDP et leur nom normalisé.
var cdpCaps = []struct {
	bit  uint32
	name string
}{
	{0x01, "router"}, {0x02, "bridge"}, {0x04, "bridge"}, {0x08, "bridge"},
	{0x10, "station"}, {0x40, "repeater"}, {0x80, "phone"},
}

// parseCDP analyse un paquet CDP (après l'en-tête LLC/SNAP).
func parseCDP(pkt, srcMAC []byte, localPort string) (Finding, bool) {
	if len(pkt) < 8 || pkt[0] < 1 || pkt[0] > 2 {
		return Finding{}, false
	}
	nb := model.Neighbor{Protocol: "cdp", Source: "capture", LocalPort: localPort, MAC: formatMAC(srcMAC)}
	var software, vtp, duplex string
	var ipv6 []string
	seen := false
	data := pkt[4:]
	for n := 0; len(data) >= 4 && n < 128; n++ {
		typ := binary.BigEndian.Uint16(data[0:2])
		l := int(binary.BigEndian.Uint16(data[2:4]))
		if l < 4 || l > len(data) {
			break
		}
		val := data[4:l]
		data = data[l:]
		switch typ {
		case 0x0001:
			nb.SysName = cleanString(string(val), 200)
			nb.ChassisID = nb.SysName
			seen = true
		case 0x0002, 0x0016:
			v4, v6 := cdpAddresses(val)
			nb.MgmtIPs = appendUnique(nb.MgmtIPs, 8, v4...)
			ipv6 = appendUnique(ipv6, 4, v6...)
		case 0x0003:
			nb.PortID = cleanString(string(val), 200)
		case 0x0004:
			if len(val) >= 4 {
				c := binary.BigEndian.Uint32(val[0:4])
				for _, cc := range cdpCaps {
					if c&cc.bit != 0 {
						nb.Capabilities = appendUnique(nb.Capabilities, 16, cc.name)
					}
				}
			}
		case 0x0005:
			software = cleanString(string(val), 400)
		case 0x0006:
			nb.Platform = cleanString(string(val), 120)
			seen = true
		case 0x0009:
			vtp = cleanString(string(val), 64)
		case 0x000a:
			if len(val) >= 2 {
				nb.VLAN = int(binary.BigEndian.Uint16(val[0:2]))
			}
		case 0x000b:
			if len(val) >= 1 {
				if val[0] == 1 {
					duplex = "full"
				} else {
					duplex = "half"
				}
			}
		}
	}
	if !seen {
		return Finding{}, false
	}
	nb.SysDescr = software
	nb.Version = cdpVersion(software)

	ip := ""
	if len(nb.MgmtIPs) > 0 {
		ip = nb.MgmtIPs[0]
	}
	vd := model.VendorDiscovery{
		Protocol: "cdp", Name: nb.SysName, Model: nb.Platform, Version: nb.Version, MAC: nb.MAC,
		Capabilities: append([]string(nil), nb.Capabilities...), Fields: map[string]string{},
	}
	for k, v := range map[string]string{
		"portId": nb.PortID, "software": software, "vtpDomain": vtp, "duplex": duplex, "mgmtIps": strings.Join(nb.MgmtIPs, ","),
	} {
		if v != "" {
			vd.Fields[k] = v
		}
	}
	if nb.VLAN != 0 {
		vd.Fields["nativeVlan"] = strconv.Itoa(nb.VLAN)
	}
	// CDP est aussi émis par d'autres constructeurs (MikroTik, VMware...) avec
	// une plateforme générique : on ne reprend constructeur et modèle que pour
	// du matériel Cisco ("cisco WS-C3750G-24TS").
	vendor, hwModel := "", ""
	if len(nb.Platform) > 6 && strings.EqualFold(nb.Platform[:6], "cisco ") {
		vendor, hwModel = "Cisco", strings.TrimSpace(nb.Platform[6:])
	}

	summary := "CDP"
	for _, part := range []string{nb.SysName, nb.Platform} {
		if part != "" {
			summary += " " + part
		}
	}
	if nb.PortID != "" {
		summary += " port " + nb.PortID
	}
	detail := copyMap(vd.Fields)
	if detail == nil {
		detail = map[string]string{}
	}
	delete(detail, "software")
	for k, v := range map[string]string{"deviceId": nb.SysName, "platform": nb.Platform, "version": nb.Version, "capabilities": strings.Join(nb.Capabilities, ",")} {
		if v != "" {
			detail[k] = v
		}
	}
	nbCopy := nb
	return Finding{
		Protocol: "cdp",
		IP:       ip,
		MAC:      nb.MAC,
		Summary:  summary,
		Detail:   detail,
		Neighbor: &nbCopy,
		apply: func(d *model.Device) {
			d.AddSource("cdp")
			upsertAnnouncement(d, vd)
			d.AddName("cdp", nb.SysName)
			setMAC(d, nb.MAC)
			addIPv6(d, ipv6...)
			setIfEmpty(&d.Vendor, vendor)
			setIfEmpty(&d.Model, hwModel)
		},
	}, true
}

// cdpAddresses décode la liste d'adresses d'un TLV CDP.
func cdpAddresses(val []byte) (v4, v6 []string) {
	if len(val) < 4 {
		return nil, nil
	}
	count := binary.BigEndian.Uint32(val[0:4])
	p := val[4:]
	for i := uint32(0); i < count && i < 16; i++ {
		if len(p) < 2 {
			break
		}
		ptype, plen := p[0], int(p[1])
		if len(p) < 2+plen+2 {
			break
		}
		proto := p[2 : 2+plen]
		alen := int(binary.BigEndian.Uint16(p[2+plen : 4+plen]))
		if len(p) < 4+plen+alen {
			break
		}
		addr := p[4+plen : 4+plen+alen]
		p = p[4+plen+alen:]
		switch {
		case ptype == 1 && plen == 1 && proto[0] == 0xcc && alen == 4:
			v4 = appendUnique(v4, 8, ipv4String(net.IP(addr)))
		case ptype == 2 && plen == 8 && alen == 16 && proto[6] == 0x86 && proto[7] == 0xdd:
			v6 = appendUnique(v6, 4, net.IP(addr).String())
		}
	}
	return v4, v6
}

// cdpVersion extrait un numéro de version lisible du champ logiciel CDP
// ("Cisco IOS Software, ... Version 15.2(4)E10, RELEASE SOFTWARE").
func cdpVersion(software string) string {
	if software == "" {
		return ""
	}
	if i := strings.Index(software, "Version "); i >= 0 {
		v := software[i+len("Version "):]
		if j := strings.IndexAny(v, ", \n"); j > 0 {
			v = v[:j]
		}
		return cleanString(v, 60)
	}
	if len(software) <= 40 && !strings.ContainsAny(software, "\n") {
		return software
	}
	return ""
}

// parseARP analyse un paquet ARP IPv4/Ethernet et rapporte l'émetteur.
func parseARP(pkt []byte) (Finding, bool) {
	if len(pkt) < 28 {
		return Finding{}, false
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != 1 || binary.BigEndian.Uint16(pkt[2:4]) != 0x0800 || pkt[4] != 6 || pkt[5] != 4 {
		return Finding{}, false
	}
	op := binary.BigEndian.Uint16(pkt[6:8])
	if op != 1 && op != 2 {
		return Finding{}, false
	}
	mac := formatMAC(pkt[8:14])
	ip := ipv4String(net.IP(pkt[14:18]))
	if mac == "" || ip == "" || pkt[8]&0x01 != 0 {
		return Finding{}, false // sonde ARP (IP nulle) ou adresse de groupe
	}
	return Finding{
		Protocol: "arp",
		IP:       ip,
		MAC:      mac,
		Summary:  "ARP " + ip + " → " + mac,
		Detail:   map[string]string{"mac": mac},
		apply: func(d *model.Device) {
			d.AddSource("arp")
			setMAC(d, mac)
		},
	}, true
}
