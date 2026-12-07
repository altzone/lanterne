package kb

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/altzone/lanterne/internal/model"
)

// Empreinte de bannière tirée de Rapid7 Recog (voir tools/kbgen). Dans un
// jeu d'empreintes, la première qui correspond l'emporte ; une empreinte
// sans conclusion sert à arrêter la recherche (page d'erreur générique...).
type recogFP struct {
	Re      string `json:"r"`
	Type    string `json:"t,omitempty"`
	Vendor  string `json:"v,omitempty"` // « $1 » : premier groupe capturé
	Product string `json:"p,omitempty"`
	OS      string `json:"o,omitempty"`
	Desc    string `json:"d,omitempty"`
}

type recogFile struct {
	Source   string               `json:"source"`
	Revision string               `json:"revision,omitempty"`
	Sets     map[string][]recogFP `json:"sets"`
}

type recogSet struct {
	fps  []recogFP
	once sync.Once
	res  []*regexp.Regexp // nil pour une expression refusée
}

func (s *recogSet) compile() {
	s.once.Do(func() {
		s.res = make([]*regexp.Regexp, len(s.fps))
		for i := range s.fps {
			s.res[i], _ = regexp.Compile(s.fps[i].Re)
		}
	})
}

type recogResult struct {
	typ, vendor, product, os, desc string
}

// Les mêmes bannières reviennent à chaque recalcul d'une fiche : le résultat
// est gardé en mémoire.
var (
	recogMu    sync.Mutex
	recogCache = map[string]*recogResult{}
)

const (
	recogCacheMax = 4096
	recogInputMax = 600 // au-delà, une bannière n'est plus une bannière
)

// recogMatch confronte un texte à un jeu d'empreintes ; nil si rien n'en sort.
func (b *database) recogMatch(set, input string) *recogResult {
	input = strings.TrimSpace(input)
	s := b.recog[set]
	if s == nil || input == "" {
		return nil
	}
	if len(input) > recogInputMax {
		input = input[:recogInputMax]
	}
	key := set + "\x00" + input
	recogMu.Lock()
	res, ok := recogCache[key]
	recogMu.Unlock()
	if ok {
		return res
	}
	s.compile()
	for i, re := range s.res {
		if re == nil {
			continue
		}
		m := re.FindStringSubmatch(input)
		if m == nil {
			continue
		}
		fp := &s.fps[i]
		r := &recogResult{
			typ:     fp.Type,
			vendor:  expand(fp.Vendor, m),
			product: expand(fp.Product, m),
			os:      fp.OS,
			desc:    fp.Desc,
		}
		if r.typ != "" || r.vendor != "" || r.product != "" || r.os != "" {
			res = r
		}
		break
	}
	recogMu.Lock()
	if len(recogCache) >= recogCacheMax {
		recogCache = map[string]*recogResult{}
	}
	recogCache[key] = res
	recogMu.Unlock()
	return res
}

// expand remplace « $N » par le groupe capturé correspondant.
func expand(v string, groups []string) string {
	if !strings.HasPrefix(v, "$") {
		return v
	}
	n, err := strconv.Atoi(v[1:])
	if err != nil || n <= 0 || n >= len(groups) {
		return ""
	}
	s := strings.TrimSpace(groups[n])
	if len(s) > 60 {
		return ""
	}
	return s
}

// Fiabilité de chaque signal pour désigner un type d'appareil.
var recogWeight = map[string]float64{
	"snmp.descr": 1, "snmp.oid": 1, "mdns.device-info": 0.95, "http.title": 0.9, "rtsp": 0.9,
	"http.server": 0.85, "http.auth": 0.85, "ssh": 0.8, "telnet": 0.8, "ftp": 0.8, "smb.os": 0.8,
	"x509.subject": 0.7, "x509.issuer": 0.5,
}

const recogScore = 80

func (b *database) matchRecog(d *model.Device, out []Hint) []Hint {
	if len(b.recog) == 0 {
		return out
	}
	seen := map[string]bool{}
	try := func(set, input, label string) {
		r := b.recogMatch(set, input)
		if r == nil {
			return
		}
		key := set + r.typ + r.vendor + r.product
		if seen[key] {
			return
		}
		seen[key] = true
		detail := label
		if r.desc != "" {
			detail += ": " + r.desc
		}
		h := Hint{Family: FamilyRecog, Detail: detail, Vendor: r.vendor, Model: r.product, OS: r.os}
		if r.typ != "" {
			h.Type = r.typ
			h.Score = int(math.Round(recogScore * recogWeight[set]))
		}
		out = append(out, h)
	}

	if s := d.SNMP; s != nil && s.SysDescr != "" {
		try("snmp.descr", s.SysDescr, "SNMP")
		if s.SysObjectID != "" {
			try("snmp.oid", strings.TrimPrefix(s.SysObjectID, ".")+" "+s.SysDescr, "SNMP")
		}
	}
	for i := range d.Ports {
		p := &d.Ports[i]
		if h := p.HTTP; h != nil {
			try("http.server", h.Server, "HTTP")
			try("http.title", h.Title, "HTTP")
			if h.AuthRealm != "" {
				try("http.auth", `Basic realm="`+h.AuthRealm+`"`, "HTTP")
			}
		}
		switch p.Service {
		case "ssh":
			try("ssh", p.Extra["ssh.software"], "SSH")
		case "ftp":
			try("ftp", ftpText(p.Banner), "FTP")
		case "telnet":
			try("telnet", p.Banner, "Telnet")
		}
		try("rtsp", p.Extra["rtsp.server"], "RTSP")
		try("smb.os", p.Extra["smb.os"], "SMB")
	}
	for i := range d.TLS {
		if c := d.TLS[i].Cert; c != nil {
			try("x509.subject", c.Subject, "TLS")
			if c.Issuer != c.Subject {
				try("x509.issuer", c.Issuer, "TLS")
			}
		}
	}
	for i := range d.MDNS {
		s := &d.MDNS[i]
		if s.Type != "_device-info._tcp" {
			continue
		}
		for _, k := range []string{"model", "osxvers"} {
			if v := s.TXT[k]; v != "" {
				try("mdns.device-info", k+"="+v, "Bonjour")
			}
		}
	}
	return out
}

// ftpText retire le code de réponse d'une bannière FTP (« 220 », « 220- »).
func ftpText(banner string) string {
	b := strings.TrimSpace(banner)
	if len(b) > 4 && b[0] >= '0' && b[0] <= '9' && b[1] >= '0' && b[1] <= '9' && b[2] >= '0' && b[2] <= '9' && (b[3] == ' ' || b[3] == '-') {
		return strings.TrimSpace(b[4:])
	}
	return b
}
