package kb

import (
	"encoding/json"
	"regexp"
	"sort"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Fingerprint est la fiche anonymisée d'un appareil : ce qu'il faut pour
// écrire une règle qui le reconnaisse, et rien qui désigne un réseau ou une
// personne. Elle ne contient ni adresse IP, ni adresse MAC complète, ni
// numéro de série, ni nom d'hôte choisi par quelqu'un.
type Fingerprint struct {
	Lanterne     string   `json:"lanterne,omitempty"`     // version de l'application
	ProposedType string   `json:"proposedType,omitempty"` // type choisi par l'utilisateur
	GuessedType  string   `json:"guessedType"`
	Confidence   int      `json:"confidence"`
	Reasons      []string `json:"reasons,omitempty"`

	OUI        string `json:"oui,omitempty"`        // trois premiers octets de l'adresse MAC
	Registrant string `json:"registrant,omitempty"` // raison sociale du registre IEEE
	MACKind    string `json:"macKind,omitempty"`

	Vendor string `json:"vendor,omitempty"`
	Model  string `json:"model,omitempty"`
	OS     string `json:"os,omitempty"`
	TTL    int    `json:"ttl,omitempty"`

	Hosts []string          `json:"hosts,omitempty"`
	MDNS  []fpService       `json:"mdns,omitempty"`
	UPnP  []fpUPnP          `json:"upnp,omitempty"`
	WSD   []string          `json:"wsd,omitempty"`
	SNMP  map[string]string `json:"snmp,omitempty"`
	Ports []fpPort          `json:"ports,omitempty"`
	TLS   []string          `json:"tls,omitempty"`
}

type fpService struct {
	Type     string            `json:"type"`
	Instance string            `json:"instance,omitempty"`
	TXT      map[string]string `json:"txt,omitempty"`
	Keys     []string          `json:"otherKeys,omitempty"` // clés TXT dont la valeur n'est pas reprise
}

type fpUPnP struct {
	DeviceType       string   `json:"deviceType,omitempty"`
	Manufacturer     string   `json:"manufacturer,omitempty"`
	ModelName        string   `json:"modelName,omitempty"`
	ModelNumber      string   `json:"modelNumber,omitempty"`
	ModelDescription string   `json:"modelDescription,omitempty"`
	Server           string   `json:"server,omitempty"`
	ST               []string `json:"st,omitempty"`
}

type fpPort struct {
	Port    int               `json:"port"`
	Proto   string            `json:"proto,omitempty"`
	Service string            `json:"service,omitempty"`
	Product string            `json:"product,omitempty"`
	Banner  string            `json:"banner,omitempty"`
	HTTP    map[string]string `json:"http,omitempty"`
	Extra   map[string]string `json:"extra,omitempty"`
}

// Clés TXT dont la valeur décrit le produit et non son propriétaire.
var txtModelKeys = map[string]bool{
	"md": true, "model": true, "am": true, "ty": true, "manufacturer": true, "usb_mfg": true, "usb_mdl": true,
	"mdl": true, "mfg": true, "product": true, "rpmd": true, "ci": true, "fv": true, "osxvers": true, "vs": true,
	"srcvers": true, "pdl": true,
}

// Informations de service reprises telles quelles.
var extraKeys = []string{"ssh.software", "rtsp.server", "smb.os", "pjl.id", "ipp.model", "upnp.model"}

var (
	ipv4Re = regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`)
	macRe  = regexp.MustCompile(`(?i)\b[0-9a-f]{2}([:-][0-9a-f]{2}){5}\b`)
	uuidRe = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	idRe   = regexp.MustCompile(`(?i)\b[0-9a-f]*\d[0-9a-f]*\b`)
	hexRun = regexp.MustCompile(`(?i)[0-9a-f]{4,}`)
)

// scrub masque dans un texte libre ce qui identifie un appareil précis :
// adresses IP et MAC, identifiants uniques, longues suites de chiffres.
func scrub(s string) string {
	s = strings.TrimSpace(s)
	s = uuidRe.ReplaceAllString(s, "<uuid>")
	s = macRe.ReplaceAllString(s, "<mac>")
	s = ipv4Re.ReplaceAllString(s, "<ip>")
	s = idRe.ReplaceAllStringFunc(s, func(m string) string {
		if len(m) >= 8 {
			return "#"
		}
		return m
	})
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

// maskName ne garde un nom d'hôte que s'il a la forme d'un nom d'usine :
// il contient un mot du constructeur ou un identifiant (« ESP_3F2A1C »,
// « BRN30055C8A1B2C »). Un nom choisi par quelqu'un est remplacé par « ? ».
func maskName(name string, vendorWords map[string]bool) string {
	short := strings.ToLower(strings.TrimSpace(name))
	if i := strings.IndexByte(short, '.'); i > 0 {
		short = short[:i]
	}
	if short == "" {
		return ""
	}
	factory := false
	for _, w := range normalize(short) {
		if vendorWords[w] {
			factory = true
		}
	}
	masked := hexRun.ReplaceAllStringFunc(short, func(m string) string {
		if strings.ContainsAny(m, "0123456789") {
			factory = true
			return "#"
		}
		return m
	})
	if !factory {
		return "?"
	}
	return masked
}

// privateNames relève les noms que quelqu'un a choisis pour l'appareil : nom
// saisi dans Lanterne, noms d'hôte et noms d'instance qui n'ont pas la forme
// d'un nom d'usine.
func privateNames(d *model.Device, vendorWords map[string]bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if len(name) >= 3 && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	if d.Meta != nil {
		add(d.Meta.CustomName)
	}
	for _, n := range d.Names {
		short := strings.TrimSpace(n.Name)
		if i := strings.IndexByte(short, '.'); i > 0 {
			short = short[:i]
		}
		if n.Source == "user" || maskName(short, vendorWords) == "?" {
			add(short)
		}
	}
	for _, s := range d.MDNS {
		if maskName(s.Instance, vendorWords) == "?" {
			add(s.Instance)
		}
	}
	// Le plus long d'abord : « salon-de-marie » avant « salon ».
	sort.SliceStable(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// nameScrubber rend une fonction qui masque un texte libre (scrub) et y
// remplace les noms choisis par « ? » : un appareil répète volontiers son nom
// dans le titre de sa page d'accueil ou dans une bannière.
func nameScrubber(names []string) func(string) string {
	if len(names) == 0 {
		return scrub
	}
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = regexp.QuoteMeta(n)
	}
	re, err := regexp.Compile(`(?i)(^|[^\pL\pN])(?:` + strings.Join(quoted, "|") + `)($|[^\pL\pN])`)
	if err != nil {
		return scrub
	}
	return func(s string) string {
		s = scrub(s)
		// Deux passes : deux noms voisins partagent le caractère qui les sépare.
		for i := 0; i < 2; i++ {
			s = re.ReplaceAllString(s, "${1}?${2}")
		}
		return s
	}
}

// NewFingerprint construit la fiche anonymisée d'un appareil. proposed est le
// type choisi par l'utilisateur, quand la fiche a été reclassée sans lui pour
// montrer ce que Lanterne devine seul.
func NewFingerprint(d *model.Device, version, proposed string) Fingerprint {
	f := Fingerprint{
		Lanterne:     version,
		ProposedType: proposed,
		GuessedType:  d.Type,
		Confidence:   d.TypeConfidence,
		Vendor:       d.Vendor,
		OS:           d.OS,
		TTL:          d.TTL,
	}
	if f.ProposedType == "" && d.Meta != nil {
		f.ProposedType = d.Meta.TypeOverride
	}
	vendorWords := map[string]bool{}
	if d.MACInfo != nil {
		f.MACKind = d.MACInfo.Kind
		if d.MACInfo.Kind == model.MACUniversal {
			f.Registrant = d.MACInfo.Vendor
			if hex := macHex(d.MAC); hex != "" {
				f.OUI = hex[:6]
			}
		}
	}
	for _, w := range normalize(d.Vendor + " " + f.Registrant) {
		if len(w) >= 3 {
			vendorWords[w] = true
		}
	}
	scrub := nameScrubber(privateNames(d, vendorWords))
	f.Model = scrub(d.Model)
	for _, r := range d.TypeReasons {
		if !strings.HasPrefix(r, "host|") && !strings.HasPrefix(r, "role|") {
			f.Reasons = append(f.Reasons, scrub(r))
		}
	}

	seen := map[string]bool{}
	for _, n := range d.Names {
		if n.Source == "user" || n.Source == "tls" {
			continue
		}
		if m := maskName(n.Name, vendorWords); m != "" && !seen[m] {
			seen[m] = true
			f.Hosts = append(f.Hosts, m)
		}
	}

	for _, s := range d.MDNS {
		fs := fpService{Type: s.Type, Instance: maskName(s.Instance, vendorWords)}
		for k, v := range s.TXT {
			if txtModelKeys[k] {
				if fs.TXT == nil {
					fs.TXT = map[string]string{}
				}
				fs.TXT[k] = scrub(v)
			} else {
				fs.Keys = append(fs.Keys, k)
			}
		}
		sort.Strings(fs.Keys)
		f.MDNS = append(f.MDNS, fs)
	}
	sort.SliceStable(f.MDNS, func(i, j int) bool { return f.MDNS[i].Type < f.MDNS[j].Type })

	for _, u := range d.UPnP {
		fu := fpUPnP{
			DeviceType:       u.DeviceType,
			Manufacturer:     u.Manufacturer,
			ModelName:        scrub(u.ModelName),
			ModelNumber:      scrub(u.ModelNumber),
			ModelDescription: scrub(u.ModelDescription),
			Server:           scrub(u.Server),
		}
		for _, st := range u.ST {
			if !strings.HasPrefix(strings.ToLower(st), "uuid:") {
				fu.ST = append(fu.ST, st)
			}
		}
		f.UPnP = append(f.UPnP, fu)
	}

	if w := d.WSD; w != nil {
		f.WSD = append(f.WSD, w.Types...)
		if s := strings.TrimSpace(w.Manufacturer + " " + w.ModelName); s != "" {
			f.WSD = append(f.WSD, scrub(s))
		}
	}

	if s := d.SNMP; s != nil {
		f.SNMP = map[string]string{}
		if s.SysObjectID != "" {
			f.SNMP["sysObjectID"] = s.SysObjectID
		}
		if s.SysDescr != "" {
			f.SNMP["sysDescr"] = scrub(s.SysDescr)
		}
		if s.EnterpriseName != "" {
			f.SNMP["enterprise"] = s.EnterpriseName
		}
		if len(f.SNMP) == 0 {
			f.SNMP = nil
		}
	}

	for i := range d.Ports {
		p := &d.Ports[i]
		fp := fpPort{Port: p.Number, Service: p.Service, Product: p.Product}
		if p.Proto != "tcp" {
			fp.Proto = p.Proto
		}
		if p.HTTP == nil {
			fp.Banner = scrub(p.Banner)
		} else {
			h := map[string]string{}
			put := func(k, v string) {
				if v = scrub(v); v != "" {
					h[k] = v
				}
			}
			put("server", p.HTTP.Server)
			put("title", p.HTTP.Title)
			put("realm", p.HTTP.AuthRealm)
			put("generator", p.HTTP.Generator)
			put("poweredBy", p.HTTP.PoweredBy)
			if len(h) > 0 {
				fp.HTTP = h
			}
		}
		for _, k := range extraKeys {
			if v := scrub(p.Extra[k]); v != "" {
				if fp.Extra == nil {
					fp.Extra = map[string]string{}
				}
				fp.Extra[k] = v
			}
		}
		f.Ports = append(f.Ports, fp)
	}

	for i := range d.TLS {
		if c := d.TLS[i].Cert; c != nil {
			f.TLS = append(f.TLS, scrub(c.Subject))
		}
	}
	return f
}

// FingerprintText rend la fiche anonymisée en JSON indenté.
func FingerprintText(d *model.Device, version, proposed string) string {
	data, err := json.MarshalIndent(NewFingerprint(d, version, proposed), "", "  ")
	if err != nil {
		return "{}"
	}
	return string(data)
}
