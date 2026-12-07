// Package classify déduit le type d'un équipement, son système et son
// meilleur nom d'affichage en croisant tous les indices collectés.
package classify

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/kb"
	m "github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/oui"
)

// evidence est un indice en faveur d'un type. Les indices d'une même famille
// ne se cumulent pas (seul le plus fort compte) ; les familles se combinent.
type evidence struct {
	typ    string
	score  int    // 0-100
	family string // "text","host","mdns","upnp","wsd","netbios","snmp","ports","vendor","mac","role","ttl","nmap","neighbor","shares","gateway","kb","recog","learned"
	reason string // "famille|détail", traduit par l'interface
}

type collector struct {
	ev     []evidence
	os     string
	osRank int
	vendor string
	model  string // modèle tiré d'une empreinte, faute de mieux
}

func (c *collector) add(typ string, score int, family, detail string) {
	if typ == "" || score <= 0 {
		return
	}
	if score > 97 {
		score = 97
	}
	c.ev = append(c.ev, evidence{typ, score, family, family + "|" + detail})
}

// setOS retient le système le mieux établi (rang le plus élevé).
func (c *collector) setOS(os string, rank int) {
	if os != "" && rank > c.osRank {
		c.os, c.osRank = os, rank
	}
}

// softwareAgents : numéros d'entreprise d'agents SNMP logiciels, qui ne
// disent rien du constructeur du matériel (Net-SNMP, UCD-SNMP, Microsoft).
var softwareAgents = map[int]bool{8072: true, 2021: true, 311: true}

// Apply met à jour les champs déduits de la fiche : MACInfo, Vendor, Name,
// OS, Model, Type, TypeConfidence, TypeReasons. Les champs déjà renseignés
// par une source faisant autorité ne sont pas écrasés.
func Apply(d *m.Device) {
	// --- Adresse MAC ---
	if d.MAC != "" {
		d.MACInfo = oui.Analyze(d.MAC)
	} else {
		d.MACInfo = nil
	}
	macVendor := ""
	if d.MACInfo != nil {
		macVendor = oui.ShortName(d.MACInfo.Vendor)
	}

	c := &collector{}
	texts := gatherTexts(d)
	for _, t := range texts {
		matchText(c, t)
	}
	names := hostNames(d)
	for _, n := range names {
		matchHost(c, n)
	}
	fromMDNS(c, d)
	fromUPnP(c, d)
	fromWSD(c, d)
	fromNetBIOS(c, d)
	fromSNMP(c, d)
	fromPorts(c, d)
	fromNmap(c, d)
	fromNeighbors(c, d)
	fromShares(c, d)
	fromGateway(c, d)
	fromKB(c, d)

	// --- Constructeur ---
	registrant := ""
	if d.MACInfo != nil {
		registrant = d.MACInfo.Vendor
	}
	var known kb.VendorInfo
	var isKnown bool
	if registrant != "" {
		known, isKnown = kb.Vendor(registrant)
	}
	if macVendor != "" {
		d.Vendor = macVendor
		// La base connaît parfois un nom plus court que la raison sociale :
		// « Meross » pour « Chengdu Meross Technology ».
		if isKnown && known.Brand != "" && len(known.Brand) < len(macVendor) && kb.BrandIn(known.Brand, registrant) {
			d.Vendor = known.Brand
		}
	} else if d.Vendor == "" || d.MACInfo == nil {
		if v := vendorFromOther(d, c); v != "" {
			d.Vendor = v
		}
	}
	if !isKnown && d.Vendor != "" {
		known, isKnown = kb.Vendor(d.Vendor)
	}
	// Une adresse de machine virtuelle porte le nom de l'hyperviseur, pas
	// celui d'un fabricant d'appareils : le constructeur n'y dit rien du type.
	if d.MACInfo != nil && d.MACInfo.Kind == m.MACVirtual {
		isKnown = false
	}
	if isKnown {
		detail := d.Vendor
		if known.Brand != "" && !kb.BrandIn(known.Brand, detail) {
			detail += " (" + known.Brand + ")"
		}
		c.add(known.Type, known.Score, "vendor", detail)
		if known.Alt != "" {
			c.add(known.Alt, known.AltScore, "vendor", detail)
		}
	}

	// --- Nature de la MAC ---
	if d.MACInfo != nil {
		switch d.MACInfo.Kind {
		case m.MACRandom:
			// Une MAC privée est le plus souvent celle d'un téléphone, d'une
			// tablette ou d'un portable en Wi-Fi.
			c.add(m.TypePhone, 30, "mac", "random")
		case m.MACVirtual:
			c.add(m.TypeVM, 45, "mac", d.MACInfo.Virtual)
		}
	}

	// --- Rôle et réponse ICMP ---
	if d.IsGateway {
		c.add(m.TypeRouter, 62, "role", "gateway")
	}
	switch {
	case d.TTL > 128:
		c.add(m.TypeRouter, 10, "ttl", strconv.Itoa(d.TTL))
	case d.TTL > 64:
		c.setOS("Windows", 1)
		c.add(m.TypeComputer, 12, "ttl", strconv.Itoa(d.TTL))
	}

	// --- Décision ---
	typ, conf, reasons := decide(c.ev)
	if d.IsSelf {
		typ, conf = m.TypeComputer, 100
		reasons = append([]string{"role|self"}, reasons...)
	}
	if d.Meta != nil && d.Meta.TypeOverride != "" {
		typ, conf = d.Meta.TypeOverride, 100
		reasons = append([]string{"role|user"}, reasons...)
	}
	d.Type, d.TypeConfidence, d.TypeReasons = typ, conf, reasons

	// --- Système ---
	inferOS(c, d)
	if c.os != "" && (d.OS == "" || c.osRank >= 5) {
		d.OS = c.os
	}

	// --- Modèle ---
	if d.Model == "" {
		d.Model = modelOf(d)
	}
	if d.Model == "" {
		d.Model = c.model
	}

	// --- Nom ---
	d.Name = bestName(d)
}

// fromKB interroge la base de connaissances : règles croisant plusieurs
// signaux, empreintes de bannières, règles apprises de l'utilisateur.
func fromKB(c *collector, d *m.Device) {
	known := d.Model
	if known == "" {
		known = modelOf(d)
	}
	for _, h := range kb.Lookup(d, known) {
		if h.Type != "" {
			c.add(h.Type, h.Score, h.Family, h.Detail)
		}
		if h.Vendor != "" && c.vendor == "" {
			c.vendor = h.Vendor
		}
		if h.Model != "" && c.model == "" {
			c.model = h.Model
		}
		if h.OS != "" {
			c.setOS(h.OS, 3)
		}
	}
}

// decide combine les indices : maximum par famille, puis « OU bruité » entre
// familles pour chaque type.
func decide(ev []evidence) (string, int, []string) {
	if len(ev) == 0 {
		return m.TypeUnknown, 0, nil
	}
	type key struct{ typ, family string }
	best := map[key]evidence{}
	for _, e := range ev {
		k := key{e.typ, e.family}
		if cur, ok := best[k]; !ok || e.score > cur.score {
			best[k] = e
		}
	}
	miss := map[string]float64{}
	for k, e := range best {
		if _, ok := miss[k.typ]; !ok {
			miss[k.typ] = 1
		}
		miss[k.typ] *= 1 - float64(e.score)/100
	}
	type cand struct {
		typ string
		p   float64
	}
	var cands []cand
	for t, q := range miss {
		cands = append(cands, cand{t, 1 - q})
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].p != cands[j].p {
			return cands[i].p > cands[j].p
		}
		return cands[i].typ < cands[j].typ
	})
	top := cands[0]
	conf := int(math.Round(top.p * 100))
	if len(cands) > 1 && top.p-cands[1].p < 0.10 {
		conf -= 12 // deux hypothèses presque à égalité
	}
	if conf < 0 {
		conf = 0
	}
	var winning []evidence
	for k, e := range best {
		if k.typ == top.typ {
			winning = append(winning, e)
		}
	}
	sort.Slice(winning, func(i, j int) bool {
		if winning[i].score != winning[j].score {
			return winning[i].score > winning[j].score
		}
		return winning[i].reason < winning[j].reason
	})
	var reasons []string
	for i, e := range winning {
		if i >= 6 {
			break
		}
		reasons = append(reasons, e.reason)
	}
	if conf < 25 {
		return m.TypeUnknown, conf, reasons
	}
	return top.typ, conf, reasons
}

// text est un texte libre à confronter aux signatures.
type text struct {
	s      string
	source string  // étiquette affichée dans la raison
	weight float64 // fiabilité de la source (0-1)
}

func gatherTexts(d *m.Device) []text {
	var out []text
	add := func(s, source string, w float64) {
		s = strings.TrimSpace(s)
		if s != "" {
			out = append(out, text{s, source, w})
		}
	}
	if s := d.SNMP; s != nil {
		add(s.SysDescr, "snmp", 1)
		add(s.Model, "snmp", 0.95)
		if s.Printer != nil {
			add(s.Printer.Model, "snmp", 0.95)
		}
	}
	for _, u := range d.UPnP {
		add(u.FriendlyName, "upnp", 0.8)
		add(strings.TrimSpace(u.Manufacturer+" "+u.ModelName+" "+u.ModelNumber), "upnp", 0.95)
		add(u.ModelDescription, "upnp", 0.9)
		add(u.Server, "upnp", 0.7)
	}
	for _, s := range d.MDNS {
		for _, k := range []string{"model", "md", "am", "rpmd", "ty", "product", "usb_mdl", "mdl", "manufacturer", "usb_mfg", "fn"} {
			if v := s.TXT[k]; v != "" {
				add(v, "mdns", 0.95)
			}
		}
		add(s.Instance, "mdns", 0.6)
	}
	if w := d.WSD; w != nil {
		add(strings.TrimSpace(w.Manufacturer+" "+w.ModelName), "wsd", 0.95)
		add(w.FriendlyName, "wsd", 0.8)
	}
	for _, a := range d.Announcements {
		add(strings.TrimSpace(a.Platform+" "+a.Model), a.Protocol, 0.95)
	}
	for i := range d.Ports {
		p := &d.Ports[i]
		add(p.Product, "service", 0.85)
		if p.HTTP != nil {
			add(p.HTTP.Title, "http", 0.9)
			add(p.HTTP.Server, "http", 0.75)
			add(p.HTTP.AuthRealm, "http", 0.85)
			add(p.HTTP.Generator, "http", 0.7)
		}
		if p.Banner != "" && p.HTTP == nil {
			add(p.Banner, "banner", 0.7)
		}
		for _, k := range []string{"pjl.id", "ipp.model", "rtsp.server", "smb.os", "upnp.model"} {
			add(p.Extra[k], "service", 0.9)
		}
	}
	for _, r := range d.TLS {
		if r.Cert != nil {
			add(r.Cert.Subject, "tls", 0.6)
			add(r.Cert.Issuer, "tls", 0.45)
		}
	}
	if d.Shares != nil {
		// Type de machine annoncé par le serveur AFP : « Macmini9,1 ».
		add(d.Shares.Machine, "shares", 0.9)
	}
	if d.Model != "" {
		add(d.Model, "model", 0.9)
	}
	if d.OSDetail != "" {
		add(d.OSDetail, "os", 0.8)
	}
	if d.Nmap != nil {
		add(d.Nmap.OSName, "nmap", 0.8)
	}
	return out
}

func matchText(c *collector, t text) {
	for i := range textSignatures {
		s := &textSignatures[i]
		if !s.re.MatchString(t.s) {
			continue
		}
		score := int(math.Round(float64(s.score) * t.weight))
		c.add(s.typ, score, "text", t.source+": "+clip(t.s, 60))
		if s.os != "" {
			c.setOS(s.os, 5)
		}
		if s.vendor != "" && c.vendor == "" {
			c.vendor = s.vendor
		}
	}
}

func matchHost(c *collector, name string) {
	short := name
	if i := strings.IndexByte(short, '.'); i > 0 {
		short = short[:i]
	}
	for i := range hostSignatures {
		s := &hostSignatures[i]
		if s.re.MatchString(short) {
			c.add(s.typ, s.score, "host", name)
			if s.os != "" {
				c.setOS(s.os, 4)
			}
			if s.vendor != "" && c.vendor == "" {
				c.vendor = s.vendor
			}
		}
	}
	// Les signatures générales valent aussi pour les noms ("iPhone-de-Marie",
	// "Galaxy-S23", "MacBook-Pro-de-Paul"), avec un poids moindre.
	normalized := strings.NewReplacer("-", " ", "_", " ").Replace(short)
	for i := range textSignatures {
		s := &textSignatures[i]
		if s.re.MatchString(short) || s.re.MatchString(normalized) {
			c.add(s.typ, int(math.Round(float64(s.score)*0.85)), "host", name)
			if s.os != "" {
				c.setOS(s.os, 4)
			}
		}
	}
}

func hostNames(d *m.Device) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range d.Names {
		if n.Source == "user" || n.Source == "tls" {
			continue
		}
		k := strings.ToLower(n.Name)
		if !seen[k] {
			seen[k] = true
			out = append(out, n.Name)
		}
	}
	return out
}

func fromMDNS(c *collector, d *m.Device) {
	for _, s := range d.MDNS {
		if t, ok := mdnsTypes[strings.ToLower(s.Type)]; ok {
			c.add(t.typ, t.score, "mdns", s.Type)
		}
		switch strings.ToLower(s.Type) {
		case "_apple-mobdev2._tcp", "_apple-mobdev._tcp":
			c.setOS("iOS", 4)
		case "_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_airdrop._tcp", "_homekit._tcp":
			c.setOS("Apple", 2)
		case "_androidtvremote2._tcp":
			c.setOS("Android TV", 5)
		case "_googlecast._tcp":
			c.setOS("Google Cast", 2)
		case "_hap._tcp":
			// Catégorie d'accessoire HomeKit (clé "ci").
			if cat, ok := homekitCategories[s.TXT["ci"]]; ok {
				c.add(cat.typ, cat.score, "mdns", "HomeKit: "+cat.name)
			}
		case "_device-info._tcp":
			if v := s.TXT["osxvers"]; v != "" {
				c.setOS("macOS", 5)
			}
		}
	}
}

func fromUPnP(c *collector, d *m.Device) {
	for _, u := range d.UPnP {
		types := append([]string{u.DeviceType}, u.ST...)
		for _, t := range types {
			lt := strings.ToLower(t)
			if lt == "" {
				continue
			}
			for _, ut := range upnpTypes {
				if strings.Contains(lt, ut.contains) {
					c.add(ut.typ, ut.score, "upnp", shortURN(t))
				}
			}
		}
		ls := strings.ToLower(u.Server)
		switch {
		case strings.Contains(ls, "microsoft-windows"):
			c.setOS("Windows", 4)
			c.add(m.TypeComputer, 55, "upnp", "Microsoft-Windows")
		case strings.Contains(ls, "xbox"):
			c.add(m.TypeConsole, 85, "upnp", "Xbox")
		case strings.Contains(ls, "playstation"):
			c.add(m.TypeConsole, 85, "upnp", "PlayStation")
		}
	}
}

func fromWSD(c *collector, d *m.Device) {
	if d.WSD == nil {
		return
	}
	for _, t := range d.WSD.Types {
		lt := strings.ToLower(t)
		switch {
		case strings.Contains(lt, "print"), strings.Contains(lt, "scan"):
			c.add(m.TypePrinter, 88, "wsd", t)
		case strings.Contains(lt, "networkvideotransmitter"), strings.Contains(lt, "networkvideodisplay"):
			c.add(m.TypeCamera, 88, "wsd", "ONVIF "+t)
		case lt == "computer":
			c.add(m.TypeComputer, 70, "wsd", t)
			c.setOS("Windows", 3)
		}
	}
	for _, s := range d.WSD.Scopes {
		if strings.Contains(strings.ToLower(s), "onvif") {
			c.add(m.TypeCamera, 80, "wsd", "ONVIF")
			break
		}
	}
}

// fromShares tire parti des partages : un contrôleur de domaine expose
// SYSVOL et NETLOGON, un disque Time Machine signale un serveur de fichiers.
func fromShares(c *collector, d *m.Device) {
	if d.Shares == nil {
		return
	}
	var sysvol, netlogon, timeMachine bool
	for _, sh := range d.Shares.Shares {
		switch {
		case strings.EqualFold(sh.Name, "SYSVOL"):
			sysvol = true
		case strings.EqualFold(sh.Name, "NETLOGON"):
			netlogon = true
		}
		if sh.Kind == m.ShareKindTimeMachine {
			timeMachine = true
		}
	}
	if sysvol && netlogon {
		c.add(m.TypeServer, 85, "shares", "SYSVOL, NETLOGON")
	}
	if timeMachine {
		c.add(m.TypeNAS, 40, "shares", "Time Machine")
	}
}

// fromGateway : un appareil qui répond comme passerelle Internet en UPnP ou
// en NAT-PMP est un routeur.
func fromGateway(c *collector, d *m.Device) {
	g := d.Gateway
	switch {
	case g == nil:
	case strings.Contains(g.Source, "upnp"):
		c.add(m.TypeRouter, 80, "gateway", "UPnP IGD")
	case g.NATPMP != nil:
		c.add(m.TypeRouter, 70, "gateway", "NAT-PMP")
	}
}

func fromNetBIOS(c *collector, d *m.Device) {
	nb := d.NetBIOS
	if nb == nil {
		return
	}
	switch {
	case nb.DomainController:
		c.add(m.TypeServer, 85, "netbios", "domain controller")
		c.setOS("Windows Server", 4)
	case nb.FileServer:
		c.add(m.TypeComputer, 45, "netbios", nb.Name)
	default:
		c.add(m.TypeComputer, 35, "netbios", nb.Name)
	}
}

func fromSNMP(c *collector, d *m.Device) {
	s := d.SNMP
	if s == nil {
		return
	}
	if s.Printer != nil {
		c.add(m.TypePrinter, 95, "snmp", "Printer-MIB")
	}
	if s.UPS != nil {
		c.add(m.TypeUPS, 95, "snmp", "UPS-MIB")
	}
	phys := 0
	for i := range s.Interfaces {
		if s.Interfaces[i].Type == 6 || s.Interfaces[i].Type == 117 { // ethernetCsmacd, gigabitEthernet
			phys++
		}
	}
	switch {
	case s.BridgePorts >= 5 && !s.IPForwarding:
		c.add(m.TypeSwitch, 82, "snmp", fmt.Sprintf("bridge: %d ports", s.BridgePorts))
	case s.BridgePorts >= 8 && s.IPForwarding:
		c.add(m.TypeSwitch, 60, "snmp", fmt.Sprintf("bridge: %d ports", s.BridgePorts))
		c.add(m.TypeRouter, 45, "snmp", "ipForwarding")
	case s.IPForwarding && phys >= 2:
		c.add(m.TypeRouter, 55, "snmp", "ipForwarding")
	case s.IPForwarding:
		c.add(m.TypeRouter, 30, "snmp", "ipForwarding")
	}
	if s.Topology != nil && len(s.Topology.FDB) > 8 {
		c.add(m.TypeSwitch, 50, "snmp", fmt.Sprintf("FDB: %d MAC", len(s.Topology.FDB)))
	}
	if s.Host != nil && s.Printer == nil {
		c.add(m.TypeServer, 35, "snmp", "HOST-RESOURCES-MIB")
	}
	if s.EnterpriseName != "" && c.vendor == "" && !softwareAgents[s.EnterpriseID] {
		c.vendor = s.EnterpriseName
	}
	ld := strings.ToLower(s.SysDescr)
	switch {
	case strings.Contains(ld, "windows"):
		c.setOS("Windows", 5)
	case strings.Contains(ld, "linux"):
		c.setOS("Linux", 3)
	case strings.Contains(ld, "cisco ios xe"), strings.Contains(ld, "ios-xe"):
		c.setOS("Cisco IOS XE", 6)
	case strings.Contains(ld, "cisco nx-os"):
		c.setOS("Cisco NX-OS", 6)
	case strings.Contains(ld, "cisco ios"), strings.Contains(ld, "cisco internetwork"):
		c.setOS("Cisco IOS", 6)
	case strings.Contains(ld, "junos"):
		c.setOS("Junos", 6)
	case strings.Contains(ld, "arubaos"), strings.Contains(ld, "procurve"):
		c.setOS("ArubaOS", 6)
	}
}

func fromPorts(c *collector, d *m.Device) {
	if len(d.Ports) == 0 {
		return
	}
	has := d.HasPort
	n := 0
	for i := range d.Ports {
		if d.Ports[i].Proto != "udp" {
			n++
		}
	}
	// Imprimantes
	switch {
	case has(9100) && (has(515) || has(631)):
		c.add(m.TypePrinter, 80, "ports", "9100 + 515/631")
	case has(9100):
		c.add(m.TypePrinter, 55, "ports", "9100")
	case has(631) && has(515):
		c.add(m.TypePrinter, 50, "ports", "631 + 515")
	}
	// Caméras et enregistreurs
	switch {
	case has(554) && (has(8000) || has(37777) || has(34567)):
		c.add(m.TypeCamera, 80, "ports", "554 + SDK")
	case has(37777) || has(34567):
		c.add(m.TypeCamera, 70, "ports", "37777/34567")
	case has(554) && n <= 6:
		c.add(m.TypeCamera, 55, "ports", "554")
	}
	// Appareils Apple mobiles
	if has(62078) {
		c.add(m.TypePhone, 78, "ports", "62078")
		c.setOS("iOS", 4)
	}
	// Windows
	win := 0
	for _, p := range []int{135, 139, 445, 3389, 5985} {
		if has(p) {
			win++
		}
	}
	if has(135) && has(445) {
		c.setOS("Windows", 3)
	}
	switch {
	case has(88) && has(389) && has(445):
		c.add(m.TypeServer, 88, "ports", "88 + 389 + 445")
		c.setOS("Windows Server", 4)
	case win >= 2:
		c.add(m.TypeComputer, 50, "ports", "135/139/445/3389")
	}
	// Équipements réseau
	if has(8291) {
		c.add(m.TypeRouter, 70, "ports", "8291")
		c.setOS("RouterOS", 5)
	}
	if has(53) && (has(80) || has(443)) && n <= 8 {
		c.add(m.TypeRouter, 35, "ports", "53 + 80/443")
	}
	if has(23) && n <= 3 {
		c.add(m.TypeSwitch, 15, "ports", "23")
	}
	// Virtualisation
	if has(8006) {
		c.add(m.TypeHypervisor, 55, "ports", "8006")
	}
	if has(902) && has(443) {
		c.add(m.TypeHypervisor, 60, "ports", "902 + 443")
	}
	// Stockage
	if has(5000) && has(5001) {
		c.add(m.TypeNAS, 50, "ports", "5000 + 5001")
	}
	if has(548) && has(445) && !has(135) {
		c.add(m.TypeNAS, 40, "ports", "548 + 445")
	}
	if has(3260) || has(2049) {
		c.add(m.TypeNAS, 35, "ports", "2049/3260")
	}
	// Multimédia
	if has(8008) && has(8009) {
		c.add(m.TypeTV, 60, "ports", "8008 + 8009")
	}
	if has(7000) && (has(7100) || has(49152) || has(5000)) && !has(445) {
		c.add(m.TypeTV, 40, "ports", "7000 (AirPlay)")
	}
	if has(1400) {
		c.add(m.TypeSpeaker, 60, "ports", "1400")
	}
	if has(9295) || has(9296) || has(9297) {
		c.add(m.TypeConsole, 70, "ports", "9295-9297")
	}
	// Téléphonie
	if has(5060) || has(5061) {
		c.add(m.TypeVoIP, 45, "ports", "5060/5061")
	}
	// Serveurs
	srv := 0
	for _, p := range []int{25, 110, 143, 389, 465, 587, 636, 993, 995, 1433, 1521, 3306, 5432, 6379, 9200, 27017, 11211, 5672, 2375, 6443, 10250} {
		if has(p) {
			srv++
		}
	}
	if srv >= 1 {
		c.add(m.TypeServer, 40+10*minInt(srv, 4), "ports", "mail/db/ldap")
	}
	if has(22) && !has(445) && !has(135) {
		c.setOS("Linux", 1)
	}
	// Objets connectés
	if has(1883) || has(8883) {
		c.add(m.TypeIoT, 30, "ports", "1883/8883")
	}
	if has(6668) {
		c.add(m.TypeIoT, 70, "ports", "6668")
	}
	// Industriel
	for _, p := range []int{102, 502, 44818, 20000, 47808, 1962, 2404, 4840} {
		if has(p) {
			c.add(m.TypeIndustrial, 65, "ports", strconv.Itoa(p))
			break
		}
	}
	// Bannières SSH : indice de système
	for i := range d.Ports {
		p := &d.Ports[i]
		b := strings.ToLower(p.Banner + " " + p.Product + " " + p.Version)
		switch {
		case strings.Contains(b, "rosssh"):
			c.setOS("RouterOS", 5)
			c.add(m.TypeRouter, 65, "ports", "ROSSSH")
		case strings.Contains(b, "openssh_for_windows"):
			c.setOS("Windows", 5)
		case strings.Contains(b, "ubuntu"):
			c.setOS("Linux (Ubuntu)", 4)
		case strings.Contains(b, "debian"):
			c.setOS("Linux (Debian)", 4)
		case strings.Contains(b, "raspbian"):
			c.setOS("Linux (Raspberry Pi OS)", 4)
		case strings.Contains(b, "freebsd"):
			c.setOS("FreeBSD", 4)
		case strings.Contains(b, "dropbear"):
			c.setOS("Linux embarqué", 2)
		case strings.Contains(b, "cisco-"):
			c.setOS("Cisco IOS", 4)
		}
		if v := p.Extra["ntlm.osBuild"]; v != "" {
			c.setOS(windowsFromBuild(v), 6)
		}
	}
}

func fromNmap(c *collector, d *m.Device) {
	n := d.Nmap
	if n == nil {
		return
	}
	w := float64(n.OSAccuracy) / 100
	if w <= 0 {
		w = 0.6
	}
	var typ string
	switch strings.ToLower(n.DeviceType) {
	case "general purpose":
		typ = m.TypeComputer
	case "router", "broadband router":
		typ = m.TypeRouter
	case "switch":
		typ = m.TypeSwitch
	case "wap":
		typ = m.TypeAccessPoint
	case "firewall":
		typ = m.TypeFirewall
	case "printer", "print server":
		typ = m.TypePrinter
	case "phone":
		typ = m.TypePhone
	case "voip phone", "voip adapter", "pbx":
		typ = m.TypeVoIP
	case "webcam":
		typ = m.TypeCamera
	case "storage-misc":
		typ = m.TypeNAS
	case "media device":
		typ = m.TypeTV
	case "game console":
		typ = m.TypeConsole
	case "power-device":
		typ = m.TypeUPS
	}
	if typ != "" {
		score := 75
		if typ == m.TypeComputer {
			score = 40
		}
		c.add(typ, int(float64(score)*w), "nmap", n.DeviceType)
	}
	if n.OSName != "" && n.OSAccuracy >= 85 {
		c.setOS(n.OSName, 5)
	}
}

// fromNeighbors : un équipement qui publie une table de voisins LLDP/CDP est
// un équipement d'infrastructure.
func fromNeighbors(c *collector, d *m.Device) {
	own := 0
	for _, n := range d.Neighbors {
		if n.Source == "snmp" {
			own++
		}
	}
	if own >= 2 {
		c.add(m.TypeSwitch, 35, "neighbor", fmt.Sprintf("%d LLDP/CDP", own))
	}
}

// vendorFromOther cherche un constructeur ailleurs que dans la MAC.
func vendorFromOther(d *m.Device, c *collector) string {
	for _, u := range d.UPnP {
		if u.Manufacturer != "" {
			return oui.ShortName(u.Manufacturer)
		}
	}
	if d.WSD != nil && d.WSD.Manufacturer != "" {
		return oui.ShortName(d.WSD.Manufacturer)
	}
	for _, s := range d.MDNS {
		for _, k := range []string{"manufacturer", "usb_mfg", "mfg"} {
			if v := s.TXT[k]; v != "" {
				return oui.ShortName(v)
			}
		}
	}
	for _, a := range d.Announcements {
		if a.Platform != "" {
			return a.Platform
		}
	}
	if c.vendor != "" {
		return c.vendor
	}
	return d.Vendor
}

func inferOS(c *collector, d *m.Device) {
	if d.IsSelf {
		return
	}
	// AirPlay et HomeKit sont aussi vendus sous licence : un téléviseur LG ou
	// une enceinte Sonos qui les annoncent ne tournent pas sous un système Apple.
	if c.os == "Apple" && d.Vendor != "" && d.Vendor != "Apple" {
		c.os, c.osRank = "", 0
	}
	// Un appareil Apple identifié comme téléphone ou tablette tourne sous iOS.
	if c.os == "Apple" || (c.os == "" && d.Vendor == "Apple") {
		switch d.Type {
		case m.TypePhone:
			c.os, c.osRank = "iOS", 3
		case m.TypeTablet:
			c.os, c.osRank = "iPadOS", 3
		case m.TypeTV:
			c.os, c.osRank = "tvOS", 3
		case m.TypeComputer:
			c.os, c.osRank = "macOS", 3
		case m.TypeSpeaker:
			c.os, c.osRank = "audioOS", 3
		}
	}
	if c.os == "Apple" || c.os == "Google Cast" {
		c.os, c.osRank = "", 0
	}
	if c.os == "" && d.Type == m.TypePhone && d.Vendor != "" && d.Vendor != "Apple" {
		c.os, c.osRank = "Android", 1
	}
}

// windowsFromBuild traduit un numéro de build NT en nom de version.
func windowsFromBuild(v string) string {
	parts := strings.Split(v, ".")
	build := 0
	if len(parts) >= 3 {
		build, _ = strconv.Atoi(parts[2])
	} else if len(parts) == 1 {
		build, _ = strconv.Atoi(parts[0])
	}
	switch {
	case build >= 26100:
		return "Windows 11 24H2 / Server 2025"
	case build >= 22000:
		return "Windows 11"
	case build == 20348:
		return "Windows Server 2022"
	case build >= 19041:
		return "Windows 10"
	case build == 17763:
		return "Windows 10 1809 / Server 2019"
	case build == 14393:
		return "Windows 10 1607 / Server 2016"
	case build >= 10240:
		return "Windows 10"
	case build >= 9600:
		return "Windows 8.1 / Server 2012 R2"
	case build >= 9200:
		return "Windows 8 / Server 2012"
	case build >= 7600:
		return "Windows 7 / Server 2008 R2"
	case build >= 6000:
		return "Windows Vista / Server 2008"
	case build > 0:
		return "Windows (build " + strconv.Itoa(build) + ")"
	}
	return "Windows"
}

func modelOf(d *m.Device) string {
	if d.SNMP != nil {
		if d.SNMP.Model != "" {
			return d.SNMP.Model
		}
		if d.SNMP.Printer != nil && d.SNMP.Printer.Model != "" {
			return d.SNMP.Printer.Model
		}
	}
	for _, a := range d.Announcements {
		if a.Model != "" {
			return a.Model
		}
	}
	for _, s := range d.MDNS {
		for _, k := range []string{"ty", "md", "model", "rpmd", "am", "usb_mdl", "product"} {
			if v := strings.Trim(s.TXT[k], "() "); v != "" && v != "0,1" {
				return v
			}
		}
	}
	for _, u := range d.UPnP {
		if u.ModelName != "" {
			mn := u.ModelName
			if u.ModelNumber != "" && !strings.Contains(mn, u.ModelNumber) {
				mn += " " + u.ModelNumber
			}
			return mn
		}
	}
	if d.WSD != nil && d.WSD.ModelName != "" {
		return d.WSD.ModelName
	}
	for i := range d.Ports {
		for _, k := range []string{"pjl.id", "ipp.model"} {
			if v := d.Ports[i].Extra[k]; v != "" {
				return v
			}
		}
	}
	return ""
}

// Ordre de préférence des sources de nom.
var nameRank = map[string]int{
	"user": 100, "netbios": 90, "smb": 88, "snmp": 85, "mdns": 80, "dhcp": 78, "dns": 75,
	"mndp": 70, "ubnt": 70, "lldp": 68, "cdp": 68, "upnp": 60, "wsd": 58, "http": 30, "tls": 20,
}

func bestName(d *m.Device) string {
	if d.Meta != nil && d.Meta.CustomName != "" {
		return d.Meta.CustomName
	}
	best, bestRank := "", -1
	for _, n := range d.Names {
		name := strings.TrimSuffix(strings.TrimSpace(n.Name), ".")
		if name == "" || name == d.IP {
			continue
		}
		r, ok := nameRank[n.Source]
		if !ok {
			r = 50
		}
		if r > bestRank {
			best, bestRank = name, r
		}
	}
	// Un nom mDNS "machin.local" s'affiche sans son suffixe.
	if l := strings.ToLower(best); strings.HasSuffix(l, ".local") {
		best = best[:len(best)-len(".local")]
	}
	return best
}

func shortURN(s string) string {
	parts := strings.Split(s, ":")
	if len(parts) >= 4 && (parts[0] == "urn") {
		return parts[len(parts)-2]
	}
	return clip(s, 50)
}

func clip(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
