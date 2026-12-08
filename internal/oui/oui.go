// Package oui analyse les adresses MAC : constructeur (registre IEEE
// embarqué), adresses privées/aléatoires, plages de machines virtuelles et
// adresses spéciales.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/altzone/lanterne/internal/model"
)

//go:embed data/oui.txt.gz
var raw []byte

var (
	once sync.Once
	ma24 map[uint32]string // MA-L : 24 bits
	ma28 map[uint32]string // MA-M : 28 bits
	ma36 map[uint64]string // MA-S : 36 bits
)

func load() {
	ma24 = make(map[uint32]string, 42000)
	ma28 = make(map[uint32]string, 7000)
	ma36 = make(map[uint64]string, 8000)
	zr, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		return
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		line := sc.Text()
		i := strings.IndexByte(line, '\t')
		if i < 0 {
			continue
		}
		v, err := strconv.ParseUint(line[:i], 16, 64)
		if err != nil {
			continue
		}
		name := line[i+1:]
		switch i {
		case 6:
			ma24[uint32(v)] = name
		case 7:
			ma28[uint32(v)] = name
		case 9:
			ma36[v] = name
		}
	}
}

// Count retourne le nombre de préfixes connus (utile pour l'écran À propos).
func Count() int {
	once.Do(load)
	return len(ma24) + len(ma28) + len(ma36)
}

// Registrants retourne les raisons sociales distinctes du registre et le
// nombre de préfixes de chacune (contrôle de la base de connaissances).
func Registrants() map[string]int {
	once.Do(load)
	out := make(map[string]int, 32000)
	for _, n := range ma24 {
		out[n]++
	}
	for _, n := range ma28 {
		out[n]++
	}
	for _, n := range ma36 {
		out[n]++
	}
	return out
}

// Normalize met une adresse MAC au format AA:BB:CC:DD:EE:FF. Retourne "" si
// elle est invalide ou nulle.
func Normalize(mac string) string {
	hw := parse(mac)
	if hw == nil {
		return ""
	}
	return strings.ToUpper(hw.String())
}

func parse(mac string) net.HardwareAddr {
	mac = strings.TrimSpace(mac)
	if mac == "" {
		return nil
	}
	hw, err := net.ParseMAC(mac)
	if err != nil {
		// Formats sans séparateur (AABBCCDDEEFF) ou à séparateurs irréguliers.
		clean := strings.Map(func(r rune) rune {
			switch {
			case r >= '0' && r <= '9', r >= 'a' && r <= 'f', r >= 'A' && r <= 'F':
				return r
			}
			return -1
		}, mac)
		if len(clean) != 12 {
			return nil
		}
		hw = make(net.HardwareAddr, 6)
		for i := 0; i < 6; i++ {
			b, err := strconv.ParseUint(clean[i*2:i*2+2], 16, 8)
			if err != nil {
				return nil
			}
			hw[i] = byte(b)
		}
	}
	if len(hw) != 6 {
		return nil
	}
	zero, ff := true, true
	for _, b := range hw {
		if b != 0 {
			zero = false
		}
		if b != 0xff {
			ff = false
		}
	}
	if zero || ff {
		return nil
	}
	return hw
}

// Lookup retourne le nom de l'organisation IEEE propriétaire du préfixe, ou
// "" s'il est inconnu. Le préfixe le plus long l'emporte (MA-S, MA-M, MA-L).
func Lookup(mac string) string {
	hw := parse(mac)
	if hw == nil {
		return ""
	}
	return lookup(hw)
}

func lookup(hw net.HardwareAddr) string {
	once.Do(load)
	v := uint64(hw[0])<<40 | uint64(hw[1])<<32 | uint64(hw[2])<<24 | uint64(hw[3])<<16 | uint64(hw[4])<<8 | uint64(hw[5])
	if n, ok := ma36[v>>12]; ok {
		return n
	}
	if n, ok := ma28[uint32(v>>20)]; ok {
		return n
	}
	return ma24[uint32(v>>24)]
}

// virtualRange associe un préfixe de 24 bits à une plateforme de virtualisation.
var virtualRanges = map[uint32]string{
	0x005056: "VMware", 0x000C29: "VMware", 0x000569: "VMware", 0x001C14: "VMware",
	0x00155D: "Hyper-V", 0x0003FF: "Hyper-V", 0x001DD8: "Hyper-V",
	0x080027: "VirtualBox", 0x0A0027: "VirtualBox",
	0x525400: "QEMU/KVM",
	0x00163E: "Xen",
	0x001C42: "Parallels",
	0xBC2411: "Proxmox",
	0x506B8D: "Nutanix AHV",
	0x001A4A: "oVirt/RHV",
	0xFA163E: "OpenStack",
	0x589CFC: "bhyve",
	0x001851: "Virtuozzo",
	0x42010A: "Google Cloud",
	0x02420A: "Docker", 0x0242AC: "Docker", 0x0242C0: "Docker",
}

// special décrit des adresses réservées qui ne désignent pas une carte.
type special struct {
	prefix []byte
	note   string
}

var specials = []special{
	{[]byte{0x02, 0x00, 0x4C, 0x4F, 0x4F, 0x50}, "Adaptateur de bouclage Microsoft"},
	{[]byte{0x00, 0x00, 0x5E, 0x00, 0x53}, "Adresse de documentation"},
}

// VirtualRouter reconnaît l'adresse MAC d'un routeur virtuel : l'adresse que
// se partagent plusieurs routeurs redondants, et que porte celui qui est
// actif. Elle suffit à dire quel protocole est en place et sous quel numéro
// de groupe, sans rien écouter.
//
// CARP (pfSense, OPNsense, OpenBSD) emploie exactement les adresses de VRRP :
// les deux ne se distinguent pas par l'adresse MAC.
func VirtualRouter(mac string) (protocol string, group int, ok bool) {
	hw := parse(mac)
	if hw == nil {
		return "", 0, false
	}
	return virtualRouter(hw)
}

func virtualRouter(hw []byte) (protocol string, group int, ok bool) {
	switch {
	case bytes.HasPrefix(hw, []byte{0x00, 0x00, 0x5E, 0x00, 0x01}):
		return "VRRP", int(hw[5]), true
	case bytes.HasPrefix(hw, []byte{0x00, 0x00, 0x5E, 0x00, 0x02}):
		return "VRRP IPv6", int(hw[5]), true
	case bytes.HasPrefix(hw, []byte{0x00, 0x00, 0x0C, 0x07, 0xAC}):
		return "HSRP", int(hw[5]), true
	case bytes.HasPrefix(hw, []byte{0x00, 0x00, 0x0C, 0x9F}) && hw[4]&0xF0 == 0xF0:
		return "HSRP v2", int(hw[4]&0x0F)<<8 | int(hw[5]), true
	case bytes.HasPrefix(hw, []byte{0x00, 0x05, 0x73, 0xA0}) && hw[4]&0xF0 == 0x00:
		return "HSRP IPv6", int(hw[4]&0x0F)<<8 | int(hw[5]), true
	case bytes.HasPrefix(hw, []byte{0x00, 0x07, 0xB4}) && hw[3]&0xFC == 0x00:
		// 0007.b40X.XXYY : groupe sur dix bits, puis numéro de transmetteur.
		return "GLBP", int(hw[3]&0x03)<<8 | int(hw[4]), true
	}
	return "", 0, false
}

// virtualRouterNote rédige la remarque affichée pour un routeur virtuel.
func virtualRouterNote(protocol string, group int) string {
	name := protocol
	if protocol == "VRRP" {
		name = "VRRP ou CARP"
	}
	return fmt.Sprintf("%s : adresse d'un routeur virtuel, groupe %d", name, group)
}

// Analyze déduit tout ce qu'on peut savoir d'une adresse MAC. Retourne nil
// si l'adresse est invalide.
func Analyze(mac string) *model.MACInfo {
	hw := parse(mac)
	if hw == nil {
		return nil
	}
	info := &model.MACInfo{Kind: model.MACUniversal}
	p24 := uint32(hw[0])<<16 | uint32(hw[1])<<8 | uint32(hw[2])
	info.LocallyAdministered = hw[0]&0x02 != 0

	if proto, group, ok := virtualRouter(hw); ok {
		info.Kind = model.MACSpecial
		info.Redundancy = proto
		info.Group = &group
		info.Note = virtualRouterNote(proto, group)
		info.Vendor = lookup(hw)
		return info
	}
	for _, s := range specials {
		if bytes.HasPrefix(hw, s.prefix) {
			info.Kind = model.MACSpecial
			info.Note = s.note
			info.Vendor = lookup(hw)
			return info
		}
	}
	if hw[0]&0x01 != 0 {
		info.Kind = model.MACSpecial
		info.Note = "Adresse de groupe (multicast)"
		return info
	}
	if v, ok := virtualRanges[p24]; ok {
		info.Kind = model.MACVirtual
		info.Virtual = v
		info.Vendor = lookup(hw)
		return info
	}
	// Docker attribue 02:42:xx:xx:xx:xx à ses conteneurs et à ses ponts.
	if hw[0] == 0x02 && hw[1] == 0x42 {
		info.Kind = model.MACVirtual
		info.Virtual = "Docker"
		return info
	}
	if info.LocallyAdministered {
		// Adresse administrée localement : ni constructeur ni plage connue.
		// C'est le cas des adresses Wi-Fi privées d'iOS, d'Android et de
		// Windows, tirées au hasard pour chaque réseau.
		info.Kind = model.MACRandom
		// Certains équipements (répéteurs, Wi-Fi Direct, SSID secondaires)
		// dérivent une adresse locale de leur adresse d'usine en levant ce
		// seul bit : si l'adresse d'origine a un constructeur, on le signale.
		orig := make(net.HardwareAddr, 6)
		copy(orig, hw)
		orig[0] &^= 0x02
		if v := lookup(orig); v != "" {
			info.Note = "derived:" + ShortName(v)
		}
		return info
	}
	info.Vendor = lookup(hw)
	return info
}

var (
	suffixRe = regexp.MustCompile(`(?i)[\s,.]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|l\.l\.c|gmbh|ag|sa|s\.a|s\.a\.s|sas|srl|s\.r\.l|spa|s\.p\.a|bv|b\.v|nv|ab|oy|as|a/s|kg|plc|pte|pty|pvt|kk|k\.k|co\.,?\s*ltd|international|intl|technologies|technology|tech|electronics|electronic|communications|communication|systems|industrial|industries|group|holdings?|trading|mobile|devices?|networks?|solutions|enterprises?|manufacturing|digital|\(.*\))\.?$`)
	spaceRe  = regexp.MustCompile(`\s+`)
)

// Noms courts imposés pour les constructeurs les plus fréquents, dont la
// raison sociale est longue ou peu parlante (comparaison sur le début du nom).
var shortOverrides = []struct{ contains, short string }{
	{"hewlett packard enterprise", "HPE"},
	{"hewlett packard", "HP"},
	{"hp inc", "HP"},
	{"hon hai precision", "Foxconn"},
	{"cloud network technology", "Foxconn"},
	{"samsung electro", "Samsung"},
	{"lg electronics", "LG"},
	{"lg innotek", "LG"},
	{"huawei", "Huawei"},
	{"xiaomi", "Xiaomi"},
	{"tp-link", "TP-Link"},
	{"tp link", "TP-Link"},
	{"asustek", "ASUS"},
	{"routerboard", "MikroTik"},
	{"mikrotik", "MikroTik"},
	{"ubiquiti", "Ubiquiti"},
	{"raspberry pi", "Raspberry Pi"},
	{"espressif", "Espressif"},
	{"intel corporate", "Intel"},
	{"murata manufacturing", "Murata"},
	{"azurewave", "AzureWave"},
	{"liteon", "Lite-On"},
	{"lite-on", "Lite-On"},
	{"sagemcom", "Sagemcom"},
	{"technicolor", "Technicolor"},
	{"arcadyan", "Arcadyan"},
	{"freebox", "Freebox"},
	{"avm ", "AVM"},
	{"avm audiovisuelles", "AVM"},
	{"zte corporation", "ZTE"},
	{"cisco meraki", "Cisco Meraki"},
	{"cisco systems", "Cisco"},
	{"cisco spvtg", "Cisco"},
	{"juniper", "Juniper"},
	{"fortinet", "Fortinet"},
	{"palo alto", "Palo Alto"},
	{"aruba", "Aruba"},
	{"ruckus", "Ruckus"},
	{"netgear", "Netgear"},
	{"d-link", "D-Link"},
	{"zyxel", "Zyxel"},
	{"synology", "Synology"},
	{"qnap", "QNAP"},
	{"western digital", "Western Digital"},
	{"hangzhou hikvision", "Hikvision"},
	{"zhejiang dahua", "Dahua"},
	{"axis communications", "Axis"},
	{"sony interactive", "Sony PlayStation"},
	{"nintendo", "Nintendo"},
	{"microsoft", "Microsoft"},
	{"amazon technologies", "Amazon"},
	{"google", "Google"},
	{"apple", "Apple"},
	{"sonos", "Sonos"},
	{"bose", "Bose"},
	{"roku", "Roku"},
	{"brother industries", "Brother"},
	{"seiko epson", "Epson"},
	{"canon", "Canon"},
	{"kyocera", "Kyocera"},
	{"ricoh", "Ricoh"},
	{"xerox", "Xerox"},
	{"lexmark", "Lexmark"},
	{"konica minolta", "Konica Minolta"},
	{"yealink", "Yealink"},
	{"polycom", "Polycom"},
	{"grandstream", "Grandstream"},
	{"snom", "Snom"},
	{"american power conversion", "APC"},
	{"schneider electric", "Schneider Electric"},
	{"dell", "Dell"},
	{"lenovo", "Lenovo"},
	{"super micro", "Supermicro"},
	{"vmware", "VMware"},
	{"shenzhen tuya", "Tuya"},
	{"tuya smart", "Tuya"},
	{"allterco", "Shelly"},
	{"shelly", "Shelly"},
	{"signify", "Philips Hue"},
	{"philips lighting", "Philips Hue"},
	{"texas instruments", "Texas Instruments"},
	{"realtek", "Realtek"},
	{"broadcom", "Broadcom"},
	{"qualcomm", "Qualcomm"},
	{"mediatek", "MediaTek"},
	{"motorola mobility", "Motorola"},
	{"oneplus", "OnePlus"},
	{"guangdong oppo", "OPPO"},
	{"vivo mobile", "vivo"},
	{"nokia", "Nokia"},
	{"proxmox", "Proxmox"},
	{"tesla", "Tesla"},
	{"giga-byte", "Gigabyte"},
	{"micro-star", "MSI"},
}

// Marques reconnues où qu'elles apparaissent dans la raison sociale.
var anywhereOverrides = []struct{ contains, short string }{
	{"hewlett packard enterprise", "HPE"},
	{"xiaomi", "Xiaomi"},
	{"hikvision", "Hikvision"},
	{"dahua", "Dahua"},
	{"tuya", "Tuya"},
	{"espressif", "Espressif"},
}

// ShortName réduit une raison sociale à un nom de marque lisible :
// "Samsung Electronics Co.,Ltd" devient "Samsung".
func ShortName(vendor string) string {
	v := strings.TrimSpace(vendor)
	if v == "" {
		return ""
	}
	low := strings.ToLower(v)
	for _, o := range anywhereOverrides {
		if strings.Contains(low, o.contains) {
			return o.short
		}
	}
	for _, o := range shortOverrides {
		if strings.HasPrefix(low, o.contains) {
			return o.short
		}
	}
	for i := 0; i < 4; i++ {
		n := suffixRe.ReplaceAllString(v, "")
		if n == v || n == "" {
			break
		}
		v = n
	}
	v = strings.Trim(spaceRe.ReplaceAllString(v, " "), " ,.")
	// Raisons sociales tout en capitales : casse de titre pour la lisibilité,
	// sauf sigles courts.
	if len(v) > 4 && v == strings.ToUpper(v) {
		words := strings.Fields(strings.ToLower(v))
		for i, w := range words {
			if len(w) > 0 {
				words[i] = strings.ToUpper(w[:1]) + w[1:]
			}
		}
		v = strings.Join(words, " ")
	}
	return v
}
