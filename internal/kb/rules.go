package kb

import (
	"regexp"
	"sort"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Rule croise plusieurs signaux d'un appareil. Toutes les conditions
// présentes doivent être vraies. Les motifs acceptent « * », « ? » et les
// classes « [abc] » ; la casse est ignorée.
type Rule struct {
	ID     string `json:"id"`
	Type   string `json:"type"`
	Score  int    `json:"score"`
	Vendor string `json:"vendor,omitempty"`
	Model  string `json:"model,omitempty"`
	OS     string `json:"os,omitempty"`
	Note   string `json:"note,omitempty"`

	Host string            `json:"host,omitempty"` // nom d'hôte court
	MAC  string            `json:"mac,omitempty"`  // adresse en hexadécimal, sans séparateur : « 60A4B7* »
	MDNS string            `json:"mdns,omitempty"` // type de service Bonjour : « _hap._tcp »
	Name string            `json:"name,omitempty"` // nom d'instance Bonjour
	TXT  map[string]string `json:"txt,omitempty"`  // propriétés TXT du même service
	UPnP map[string]string `json:"upnp,omitempty"` // champs de la description UPnP

	host, mac, name *regexp.Regexp
	txt, upnp       []fieldMatch
}

type fieldMatch struct {
	key string
	re  *regexp.Regexp
}

type rulesFile struct {
	Source   string  `json:"source,omitempty"`
	Revision string  `json:"revision,omitempty"`
	Rules    []*Rule `json:"rules"`
}

// Champs UPnP utilisables dans une règle.
var upnpFields = map[string]func(u *model.UPnPDevice) []string{
	"manufacturer":     func(u *model.UPnPDevice) []string { return []string{u.Manufacturer} },
	"devicetype":       func(u *model.UPnPDevice) []string { return []string{u.DeviceType} },
	"modelname":        func(u *model.UPnPDevice) []string { return []string{u.ModelName} },
	"modelnumber":      func(u *model.UPnPDevice) []string { return []string{u.ModelNumber} },
	"modeldescription": func(u *model.UPnPDevice) []string { return []string{u.ModelDescription} },
	"friendlyname":     func(u *model.UPnPDevice) []string { return []string{u.FriendlyName} },
	"server":           func(u *model.UPnPDevice) []string { return []string{u.Server} },
	"st":               func(u *model.UPnPDevice) []string { return append([]string{u.DeviceType}, u.ST...) },
}

// glob compile un motif en expression régulière ancrée, insensible à la casse.
func glob(pattern string) *regexp.Regexp {
	var b strings.Builder
	b.WriteString("(?is)^")
	for i := 0; i < len(pattern); i++ {
		c := pattern[i]
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteByte('.')
		case '[':
			end := strings.IndexByte(pattern[i+1:], ']')
			if end <= 0 {
				b.WriteString(`\[`)
				continue
			}
			class := pattern[i+1 : i+1+end]
			if class[0] == '!' {
				class = "^" + class[1:]
			}
			b.WriteString("[" + strings.ReplaceAll(class, `\`, `\\`) + "]")
			i += end + 1
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteByte('$')
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil
	}
	return re
}

// compile prépare une règle ; false si elle est inutilisable.
func (r *Rule) compile() bool {
	if !validType(r.Type) || r.Score <= 0 || r.Score > 100 {
		return false
	}
	conditions := 0
	set := func(pattern string, dst **regexp.Regexp) bool {
		if pattern == "" {
			return true
		}
		if *dst = glob(pattern); *dst == nil {
			return false
		}
		conditions++
		return true
	}
	if !set(r.Host, &r.host) || !set(strings.ToUpper(r.MAC), &r.mac) || !set(r.Name, &r.name) {
		return false
	}
	r.MDNS = strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(r.MDNS, "."), ".local"))
	if r.MDNS != "" {
		conditions++
	}
	for k, v := range r.TXT {
		re := glob(v)
		if re == nil {
			return false
		}
		r.txt = append(r.txt, fieldMatch{strings.ToLower(k), re})
		conditions++
	}
	for k, v := range r.UPnP {
		k = strings.ToLower(k)
		re := glob(v)
		if re == nil || upnpFields[k] == nil {
			return false
		}
		r.upnp = append(r.upnp, fieldMatch{k, re})
		conditions++
	}
	// Ordre stable : les cartes sont parcourues dans un ordre quelconque.
	sort.Slice(r.txt, func(i, j int) bool { return r.txt[i].key < r.txt[j].key })
	sort.Slice(r.upnp, func(i, j int) bool { return r.upnp[i].key < r.upnp[j].key })
	return conditions > 0
}

func (b *database) addRules(rules []*Rule) int {
	n := 0
	for _, r := range rules {
		if r != nil && r.compile() {
			b.rules = append(b.rules, r)
			n++
		}
	}
	return n
}

// macHex rend l'adresse en 12 chiffres hexadécimaux majuscules, ou "".
func macHex(mac string) string {
	var b strings.Builder
	for i := 0; i < len(mac); i++ {
		c := mac[i]
		switch {
		case c >= '0' && c <= '9', c >= 'A' && c <= 'F':
			b.WriteByte(c)
		case c >= 'a' && c <= 'f':
			b.WriteByte(c - 'a' + 'A')
		}
	}
	if b.Len() != 12 {
		return ""
	}
	return b.String()
}

// shortHosts retourne les noms d'hôte de l'appareil, sans domaine, hors noms
// saisis par l'utilisateur ou lus dans un certificat.
func shortHosts(d *model.Device) []string {
	seen := map[string]bool{}
	var out []string
	for _, n := range d.Names {
		if n.Source == "user" || n.Source == "tls" {
			continue
		}
		s := strings.ToLower(strings.TrimSpace(n.Name))
		if i := strings.IndexByte(s, '.'); i > 0 {
			s = s[:i]
		}
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

func (r *Rule) matches(d *model.Device, mac string, hosts []string) bool {
	if r.mac != nil && (mac == "" || !r.mac.MatchString(mac)) {
		return false
	}
	if r.host != nil {
		ok := false
		for _, h := range hosts {
			if r.host.MatchString(h) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if r.MDNS != "" || r.name != nil || len(r.txt) > 0 {
		ok := false
		for i := range d.MDNS {
			if r.matchService(&d.MDNS[i]) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	if len(r.upnp) > 0 {
		ok := false
		for i := range d.UPnP {
			if r.matchUPnP(&d.UPnP[i]) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func (r *Rule) matchService(s *model.MDNSService) bool {
	if r.MDNS != "" && !strings.EqualFold(s.Type, r.MDNS) {
		return false
	}
	if r.name != nil && !r.name.MatchString(s.Instance) {
		return false
	}
	for _, f := range r.txt {
		v, ok := s.TXT[f.key]
		if !ok || !f.re.MatchString(v) {
			return false
		}
	}
	return true
}

func (r *Rule) matchUPnP(u *model.UPnPDevice) bool {
	for _, f := range r.upnp {
		ok := false
		for _, v := range upnpFields[f.key](u) {
			if v != "" && f.re.MatchString(v) {
				ok = true
				break
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

// label décrit une règle dans la liste des raisons.
func (r *Rule) label() string {
	name := r.Note
	if name == "" {
		name = r.Vendor
	}
	if strings.HasPrefix(r.ID, "ha:") {
		if name == "" {
			name = strings.TrimPrefix(r.ID, "ha:")
		}
		return "Home Assistant: " + name
	}
	if name == "" {
		name = r.ID
	}
	return name
}

func (b *database) matchRules(d *model.Device, out []Hint) []Hint {
	if len(b.rules) == 0 {
		return out
	}
	mac := macHex(d.MAC)
	hosts := shortHosts(d)
	if mac == "" && len(hosts) == 0 && len(d.MDNS) == 0 && len(d.UPnP) == 0 {
		return out
	}
	seen := map[string]bool{}
	for _, r := range b.rules {
		if seen[r.ID+r.Type] || !r.matches(d, mac, hosts) {
			continue
		}
		seen[r.ID+r.Type] = true
		out = append(out, Hint{Type: r.Type, Score: r.Score, Family: FamilyRule, Detail: r.label(), Vendor: r.Vendor, Model: r.Model, OS: r.OS})
	}
	return out
}
