// Commande kbgen : fabrique les fichiers de internal/kb/data tirés de bases
// publiques.
//
//   - Rapid7 Recog (BSD 2-Clause) : empreintes de bannières, titres de pages,
//     descriptions SNMP, certificats... converties en recog.json.gz ;
//   - Home Assistant (Apache 2.0) : règles de découverte (nom d'hôte + préfixe
//     MAC, services Bonjour, champs UPnP) converties en homeassistant.json.gz.
//     Le type d'appareil de chaque intégration vient de ha-domains.tsv, tenu à
//     la main dans ce répertoire.
//
// Usage :
//
//	go run ./tools/kbgen -recog chemin/vers/recog/xml -ha chemin/vers/generated
//
// où « generated » contient dhcp.py, zeroconf.py et ssdp.py (répertoire
// homeassistant/generated du dépôt home-assistant/core).
package main

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

func main() {
	recogDir := flag.String("recog", "", "répertoire xml/ de rapid7/recog")
	haDir := flag.String("ha", "", "répertoire contenant dhcp.py, zeroconf.py, ssdp.py")
	haMap := flag.String("hamap", "tools/kbgen/ha-domains.tsv", "type d'appareil par intégration Home Assistant")
	out := flag.String("out", "internal/kb/data", "répertoire produit")
	recogRev := flag.String("recog-rev", "", "révision de Recog (notée dans le fichier produit)")
	haRev := flag.String("ha-rev", "", "révision de Home Assistant (notée dans le fichier produit)")
	flag.Parse()
	if *recogDir == "" && *haDir == "" {
		fmt.Fprintln(os.Stderr, "usage: kbgen [-recog DIR] [-ha DIR] [-out DIR]")
		os.Exit(2)
	}
	if *recogDir != "" {
		if err := genRecog(*recogDir, filepath.Join(*out, "recog.json.gz"), *recogRev); err != nil {
			fmt.Fprintln(os.Stderr, "recog:", err)
			os.Exit(1)
		}
	}
	if *haDir != "" {
		if err := genHA(*haDir, *haMap, filepath.Join(*out, "homeassistant.json.gz"), *haRev); err != nil {
			fmt.Fprintln(os.Stderr, "home assistant:", err)
			os.Exit(1)
		}
	}
}

func writeGz(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(data); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	fmt.Printf("%s : %d octets (%d avant compression)\n", path, buf.Len(), len(data))
	return os.WriteFile(path, buf.Bytes(), 0o644)
}

// ---- Recog -------------------------------------------------------------------

// recogFiles : fichier Recog -> signal de Lanterne.
var recogFiles = map[string]string{
	"http_servers.xml":         "http.server",
	"html_title.xml":           "http.title",
	"http_wwwauth.xml":         "http.auth",
	"snmp_sysdescr.xml":        "snmp.descr",
	"snmp_sysobjid.xml":        "snmp.oid",
	"ssh_banners.xml":          "ssh",
	"telnet_banners.xml":       "telnet",
	"ftp_banners.xml":          "ftp",
	"rtsp_servers.xml":         "rtsp",
	"x509_subjects.xml":        "x509.subject",
	"x509_issuers.xml":         "x509.issuer",
	"mdns_device-info_txt.xml": "mdns.device-info",
	"smb_native_os.xml":        "smb.os",
}

// deviceTypes : valeurs hw.device / os.device de Recog -> type de Lanterne.
// Les valeurs absentes (« Device », « Appliance », « Networking »...) sont
// trop vagues pour désigner un type.
var deviceTypes = map[string]string{
	"Router": "router", "Broadband Router": "router", "SD-WAN Appliance": "router", "Cable Modem": "router",
	"DSL Modem": "router", "ADSL Modem": "router", "ADSL Router": "router", "Gateway": "router",
	"WAP": "ap", "Wireless Controller": "ap", "Wireless Bridge": "ap", "WLAN Repeater": "ap",
	"Switch": "switch", "Hub": "switch",
	"Firewall": "firewall", "VPN": "firewall", "IPS": "firewall", "IDS": "firewall", "Security Appliance": "firewall",
	"Printer": "printer", "Multifunction Device": "printer", "Print Server": "printer", "Scanner": "printer",
	"Copier": "printer",
	"VoIP":   "voip", "SIP Gateway": "voip", "VoIP Gateway": "voip", "SIP Device": "voip", "VoIP Server": "voip",
	"Video Conferencing": "voip", "IP Phone": "voip", "PBX": "voip", "Media Gateway": "voip", "VoIP Switch": "voip",
	"Voice Appliance": "voip", "ViewStation": "voip",
	"IP Camera": "camera", "Web Cam": "camera", "DVR": "camera", "NVR": "camera", "Video Encoder": "camera",
	"Cloud Network Video Recorder": "camera",
	"NAS":                          "nas", "Storage": "nas", "Storage Appliance": "nas", "Tape Library": "nas",
	"Laptop": "computer", "Desktop": "computer", "Thin Client": "computer", "Workstation": "computer",
	"Mobile Phone": "phone", "Mobile": "phone", "Tablet": "tablet",
	"Lights Out Management": "server", "Server": "server", "Hypervisor": "hypervisor",
	"Management Processor": "server", "Onboard Administrator": "server", "Mainframe": "server",
	"Smart TV": "tv", "Media Player": "tv", "Media Receiver": "tv", "Set-top Box": "tv", "Wireless Presenter": "tv",
	"Video Decoder": "tv", "Projector": "tv", "IPTV": "tv",
	"Network Audio": "speaker", "AV Receiver": "speaker",
	"Power Device": "ups", "UPS": "ups", "PDU": "ups", "Power Relay": "ups",
	"Light Bulb": "iot", "Sensor": "iot", "Relay Controller": "iot", "Environment Control": "iot",
	"Thermostat": "iot", "Home Automation": "iot", "Smart Home": "iot", "IoT": "iot", "Watch": "iot",
	"PLC": "industrial", "HMI Controller": "industrial", "Industrial Control": "industrial",
	"Building Automation": "industrial", "Device Server": "industrial", "Test Instrument": "industrial",
	"Access Control": "industrial", "Point of Sale": "industrial",
	"Game Console": "console",
}

// osFamilies : familles de systèmes généralistes (os.family) -> nom affiché.
// Les « systèmes » des équipements embarqués (JetDirect, LaserJet...) ne sont
// pas repris : ils décrivent le modèle, pas un système.
var osFamilies = map[string]string{
	"Windows": "Windows", "Linux": "Linux", "Mac OS X": "macOS", "macOS": "macOS", "iOS": "iOS",
	"FreeBSD": "FreeBSD", "OpenBSD": "OpenBSD", "NetBSD": "NetBSD", "Solaris": "Solaris", "AIX": "AIX",
	"HP-UX": "HP-UX", "Android": "Android", "IOS": "Cisco IOS", "NX-OS": "Cisco NX-OS", "IOS XE": "Cisco IOS XE",
	"Junos": "Junos", "JUNOS": "Junos", "RouterOS": "RouterOS", "VxWorks": "VxWorks", "ESXi": "ESXi",
	"FortiOS": "FortiOS", "PAN-OS": "PAN-OS", "pfSense": "pfSense", "OpenWrt": "OpenWrt", "DD-WRT": "DD-WRT",
	"ChromeOS": "ChromeOS", "tvOS": "tvOS", "watchOS": "watchOS", "DSM": "DSM", "QTS": "QTS",
}

type xFingerprints struct {
	Matches      string         `xml:"matches,attr"`
	Fingerprints []xFingerprint `xml:"fingerprint"`
}

type xFingerprint struct {
	Pattern     string     `xml:"pattern,attr"`
	Flags       string     `xml:"flags,attr"`
	Description string     `xml:"description"`
	Examples    []xExample `xml:"example"`
	Params      []xParam   `xml:"param"`
}

type xExample struct {
	Text     string `xml:",chardata"`
	Encoding string `xml:"_encoding,attr"`
}

type xParam struct {
	Pos   int    `xml:"pos,attr"`
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

// Empreinte telle qu'écrite dans recog.json.gz (voir internal/kb/recog.go).
type fp struct {
	Re      string `json:"r"`
	Type    string `json:"t,omitempty"`
	Vendor  string `json:"v,omitempty"`
	Product string `json:"p,omitempty"`
	OS      string `json:"o,omitempty"`
	Desc    string `json:"d,omitempty"`
}

type recogFile struct {
	Source   string          `json:"source"`
	Revision string          `json:"revision,omitempty"`
	Sets     map[string][]fp `json:"sets"`
}

func genRecog(dir, out, rev string) error {
	res := recogFile{Source: "Rapid7 Recog (BSD 2-Clause) — https://github.com/rapid7/recog", Revision: rev, Sets: map[string][]fp{}}
	unmapped := map[string]int{}
	names := make([]string, 0, len(recogFiles))
	for n := range recogFiles {
		names = append(names, n)
	}
	sort.Strings(names)
	total, typed := 0, 0
	for _, name := range names {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		var x xFingerprints
		if err := xml.Unmarshal(data, &x); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		var kept []fp
		badRe, badExample := 0, 0
		for _, f := range x.Fingerprints {
			expr := goPattern(f.Pattern, f.Flags)
			re, err := regexp.Compile(expr)
			if err != nil {
				badRe++
				continue
			}
			// Une empreinte dont aucun exemple ne passe avec le moteur de Go
			// n'a pas le même sens qu'à l'origine : elle est écartée.
			if len(f.Examples) > 0 {
				ok := false
				for _, ex := range f.Examples {
					if re.MatchString(exampleText(ex)) {
						ok = true
						break
					}
				}
				if !ok {
					badExample++
					continue
				}
			}
			e := convert(f, re.NumSubexp(), unmapped)
			e.Re = expr
			kept = append(kept, e)
			if e.Type != "" {
				typed++
			}
		}
		total += len(kept)
		res.Sets[recogFiles[name]] = kept
		fmt.Printf("  %-28s %4d empreintes gardées, %d non compilables, %d sans exemple valide\n", name, len(kept), badRe, badExample)
	}
	fmt.Printf("Recog : %d empreintes, dont %d désignent un type d'appareil\n", total, typed)
	if len(unmapped) > 0 {
		var keys []string
		for k, n := range unmapped {
			keys = append(keys, fmt.Sprintf("%s (%d)", k, n))
		}
		sort.Strings(keys)
		fmt.Println("  types Recog sans équivalent :", strings.Join(keys, ", "))
	}
	return writeGz(out, res)
}

// goPattern adapte une expression de Recog (syntaxe Ruby) au moteur de Go.
// En Ruby, ^ et $ valent pour chaque ligne : (?m) reproduit ce comportement.
func goPattern(pattern, flags string) string {
	opts := "m"
	if strings.Contains(flags, "REG_ICASE") {
		opts += "i"
	}
	if strings.Contains(flags, "REG_DOT_NEWLINE") || strings.Contains(flags, "REG_MULTILINE") {
		opts += "s"
	}
	return "(?" + opts + ")" + pattern
}

func exampleText(ex xExample) string {
	s := ex.Text
	if ex.Encoding == "base64" {
		// Les exemples longs sont repliés sur plusieurs lignes.
		if raw, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(s), "")); err == nil {
			return string(raw)
		}
	}
	return s
}

func convert(f xFingerprint, groups int, unmapped map[string]int) fp {
	vals := map[string]string{}
	for _, p := range f.Params {
		switch {
		case p.Pos == 0:
			if strings.Contains(p.Value, "{") {
				continue // valeur composée à partir d'autres champs : non reprise
			}
			vals[p.Name] = p.Value
		case p.Pos <= groups:
			vals[p.Name] = fmt.Sprintf("$%d", p.Pos)
		}
	}
	var e fp
	// Une empreinte marquée « certitude nulle » ne sert qu'à arrêter la
	// recherche (page d'erreur générique, bannière sans information).
	if vals["hw.certainty"] == "0.0" || vals["os.certainty"] == "0.0" {
		return e
	}
	dev := vals["hw.device"]
	if dev == "" {
		dev = vals["os.device"]
	}
	if dev != "" && !strings.HasPrefix(dev, "$") {
		if t, ok := deviceTypes[dev]; ok {
			e.Type = t
		} else if dev != "General" {
			unmapped[dev]++
		}
	}
	e.Vendor = vals["hw.vendor"]
	if e.Vendor == "" && e.Type != "" {
		// Équipement embarqué : l'éditeur du micrologiciel est le constructeur.
		e.Vendor = vals["os.vendor"]
	}
	e.Product = vals["hw.product"]
	if e.Product == "" {
		e.Product = vals["hw.model"]
	}
	if fam := vals["os.family"]; fam != "" {
		if name, ok := osFamilies[fam]; ok {
			e.OS = name
		}
	}
	if e.Type != "" || e.Vendor != "" || e.Product != "" || e.OS != "" {
		e.Desc = strings.Join(strings.Fields(f.Description), " ")
		if len(e.Desc) > 70 {
			e.Desc = e.Desc[:70]
		}
	}
	return e
}

// ---- Home Assistant ------------------------------------------------------------

// Règle telle qu'écrite dans homeassistant.json.gz (voir internal/kb/rules.go).
type rule struct {
	ID     string            `json:"id"`
	Type   string            `json:"type"`
	Score  int               `json:"score"`
	Vendor string            `json:"vendor,omitempty"`
	Host   string            `json:"host,omitempty"`
	MAC    string            `json:"mac,omitempty"`
	MDNS   string            `json:"mdns,omitempty"`
	Name   string            `json:"name,omitempty"`
	TXT    map[string]string `json:"txt,omitempty"`
	UPnP   map[string]string `json:"upnp,omitempty"`
}

type rulesFile struct {
	Source   string `json:"source"`
	Revision string `json:"revision,omitempty"`
	Rules    []rule `json:"rules"`
}

type domainInfo struct {
	typ, brand string
	score      int
}

func readDomains(path string) (map[string]domainInfo, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	levels := map[string]int{"sure": 85, "likely": 62, "mixed": 30}
	out := map[string]domainInfo{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 3 || f[1] == "" {
			continue
		}
		score, ok := levels[f[2]]
		if !ok {
			continue
		}
		d := domainInfo{typ: f[1], score: score}
		if len(f) > 3 {
			d.brand = f[3]
		}
		out[f[0]] = d
	}
	return out, nil
}

// Champs UPnP que Lanterne collecte (les autres rendent la règle inutilisable).
var upnpFields = map[string]bool{
	"manufacturer": true, "deviceType": true, "modelName": true, "modelNumber": true,
	"modelDescription": true, "friendlyName": true, "st": true, "server": true,
}

func genHA(dir, mapPath, out, rev string) error {
	domains, err := readDomains(mapPath)
	if err != nil {
		return err
	}
	res := rulesFile{Source: "Home Assistant (Apache 2.0) — https://github.com/home-assistant/core, homeassistant/generated", Revision: rev}
	skipped := map[string]int{}
	add := func(domain string, r rule) {
		d, ok := domains[domain]
		if !ok {
			skipped[domain]++
			return
		}
		r.ID = "ha:" + domain
		r.Type, r.Score, r.Vendor = d.typ, d.score, d.brand
		if !specific(&r) {
			skipped["(règle trop large)"]++
			return
		}
		res.Rules = append(res.Rules, r)
	}

	// DHCP : nom d'hôte et préfixe d'adresse MAC.
	var dhcp []map[string]any
	if err := pyLiteral(filepath.Join(dir, "dhcp.py"), "DHCP", &dhcp); err != nil {
		return err
	}
	for _, m := range dhcp {
		host, _ := m["hostname"].(string)
		mac, _ := m["macaddress"].(string)
		if host == "" && mac == "" {
			continue // « registered_devices » : sans objet ici
		}
		add(str(m["domain"]), rule{Host: strings.ToLower(host), MAC: strings.ToUpper(mac)})
	}

	// Bonjour : type de service, nom d'instance et propriétés TXT.
	var zc map[string][]map[string]any
	if err := pyLiteral(filepath.Join(dir, "zeroconf.py"), "ZEROCONF", &zc); err != nil {
		return err
	}
	for typ, list := range zc {
		typ = strings.TrimSuffix(strings.TrimSuffix(strings.ToLower(typ), "."), ".local")
		for _, m := range list {
			r := rule{MDNS: typ}
			if n, ok := m["name"].(string); ok {
				r.Name = strings.ToLower(n)
			}
			if props, ok := m["properties"].(map[string]any); ok {
				r.TXT = map[string]string{}
				for k, v := range props {
					r.TXT[strings.ToLower(k)] = strings.ToLower(str(v))
				}
			}
			add(str(m["domain"]), r)
		}
	}

	// HomeKit : modèle annoncé (clé « md » du service _hap._tcp).
	var hk map[string]map[string]any
	if err := pyLiteral(filepath.Join(dir, "zeroconf.py"), "HOMEKIT", &hk); err != nil {
		return err
	}
	for model, m := range hk {
		pattern := strings.ToLower(model)
		if !strings.ContainsAny(pattern, "*?[") {
			pattern += "*"
		}
		add(str(m["domain"]), rule{MDNS: "_hap._tcp", TXT: map[string]string{"md": pattern}})
	}

	// SSDP : champs de la description UPnP.
	var ssdp map[string][]map[string]string
	if err := pyLiteral(filepath.Join(dir, "ssdp.py"), "SSDP", &ssdp); err != nil {
		return err
	}
	for domain, list := range ssdp {
	next:
		for _, m := range list {
			r := rule{UPnP: map[string]string{}}
			for k, v := range m {
				if !upnpFields[k] {
					skipped["(champ UPnP "+k+")"]++
					continue next
				}
				r.UPnP[k] = v
			}
			add(domain, r)
		}
	}

	sort.SliceStable(res.Rules, func(i, j int) bool { return res.Rules[i].ID < res.Rules[j].ID })
	fmt.Printf("Home Assistant : %d règles reprises\n", len(res.Rules))
	if len(skipped) > 0 {
		var keys []string
		for k, n := range skipped {
			keys = append(keys, fmt.Sprintf("%s (%d)", k, n))
		}
		sort.Strings(keys)
		fmt.Println("  sans type d'appareil ou inutilisables :", strings.Join(keys, ", "))
	}
	return writeGz(out, res)
}

// Services Bonjour trop répandus pour désigner un appareil à eux seuls.
var genericServices = map[string]bool{
	"_api._udp": true, "_http._tcp": true, "_https._tcp": true, "_ssh._tcp": true, "_hap._tcp": true, "_ws._tcp": true,
}

// Noms d'hôte que n'importe quel poste pourrait porter.
var broadHosts = map[string]bool{"rico*": true, "yeti*": true, "samsung-*": true}

var globMeta = regexp.MustCompile(`\[[^\]]*\]|[*?]`)

// specific écarte les règles qui reconnaîtraient trop de monde et modère
// celles qui ne reposent que sur un nom ou que sur un préfixe d'adresse :
// Home Assistant s'en sert pour proposer une intégration, qu'il confirme
// ensuite en interrogeant l'appareil ; Lanterne, lui, conclut directement.
func specific(r *rule) bool {
	only := func(others ...string) bool {
		for _, o := range others {
			if o != "" {
				return false
			}
		}
		return len(r.TXT) == 0 && len(r.UPnP) == 0
	}
	switch {
	case r.MDNS != "" && only(r.Host, r.MAC, r.Name):
		return !genericServices[r.MDNS]
	case r.Host != "" && only(r.MAC, r.MDNS, r.Name):
		literal := globMeta.ReplaceAllString(r.Host, "")
		if broadHosts[r.Host] || (literal != r.Host && len(literal) < 4) {
			return false
		}
		if r.Score > 70 {
			r.Score = 70
		}
	case r.MAC != "" && only(r.Host, r.MDNS, r.Name):
		if r.Score > 60 {
			r.Score = 60
		}
	}
	return true
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

var (
	trailingComma = regexp.MustCompile(`,(\s*[\]}])`)
	pyTrue        = regexp.MustCompile(`\bTrue\b`)
	pyFalse       = regexp.MustCompile(`\bFalse\b`)
)

// pyLiteral lit la valeur littérale affectée à une variable dans un fichier
// Python généré (listes, dictionnaires, chaînes entre guillemets doubles).
func pyLiteral(path, name string, v any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	src := string(data)
	re := regexp.MustCompile(`(?m)^` + regexp.QuoteMeta(name) + `\b[^=\n]*=\s*`)
	loc := re.FindStringIndex(src)
	if loc == nil {
		return fmt.Errorf("%s : variable %s introuvable", path, name)
	}
	body := src[loc[1]:]
	end := balanced(body)
	if end < 0 {
		return fmt.Errorf("%s : valeur de %s mal formée", path, name)
	}
	body = body[:end]
	body = trailingComma.ReplaceAllString(body, "$1")
	body = pyTrue.ReplaceAllString(body, "true")
	body = pyFalse.ReplaceAllString(body, "false")
	if err := json.Unmarshal([]byte(body), v); err != nil {
		return fmt.Errorf("%s : %s : %w", path, name, err)
	}
	return nil
}

// balanced retourne la position qui suit la fermeture du premier crochet ou
// de la première accolade, en ignorant le contenu des chaînes.
func balanced(s string) int {
	depth, inStr := 0, false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case inStr:
			if c == '\\' {
				i++
			} else if c == '"' {
				inStr = false
			}
		case c == '"':
			inStr = true
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}
