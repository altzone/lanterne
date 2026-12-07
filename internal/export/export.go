// Package export produit les fichiers CSV, JSON et le rapport HTML.
package export

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"html/template"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

type labels struct {
	Title, Generated, Targets, Devices, Online, Duration             string
	IP, Name, MAC, Vendor, MACKind, Type, Confidence, OS, Model      string
	Serial, Ports, Sources, Status, FirstSeen, LastSeen, Switch      string
	Notes, Services, Certificates, Expires, Issues, NoIssue, Summary string
	ByType, Port, Service, Product, Grade, Subject                   string
	Lang, Shares, Share, Device, Comment, Access, ListedVia          string
	Internet, PublicIP, Forwards, PublicPort, To, Description        string
	OpenShare, UPnPOpen, Disabled                                    string
	Access_                                                          map[string]string
	Auths                                                            map[string]string
	Types                                                            map[string]string
	MACKinds                                                         map[string]string
	Statuses                                                         map[string]string
}

var fr = labels{
	Title: "Inventaire réseau", Generated: "Généré le", Targets: "Cibles", Devices: "Appareils", Online: "En ligne", Duration: "Durée",
	IP: "Adresse IP", Name: "Nom", MAC: "Adresse MAC", Vendor: "Constructeur", MACKind: "Nature de la MAC", Type: "Type", Confidence: "Confiance",
	OS: "Système", Model: "Modèle", Serial: "N° de série", Ports: "Ports ouverts", Sources: "Sources", Status: "Statut",
	FirstSeen: "Première détection", LastSeen: "Dernière détection", Switch: "Port de switch", Notes: "Notes",
	Services: "Services", Certificates: "Certificats", Expires: "Expire le", Issues: "Constats", NoIssue: "Aucun constat",
	Summary: "Synthèse", ByType: "Répartition par type", Port: "Port", Service: "Service", Product: "Produit", Grade: "Note", Subject: "Sujet",
	Types: map[string]string{
		"unknown": "Inconnu", "router": "Routeur", "firewall": "Pare-feu", "switch": "Switch", "ap": "Point d'accès",
		"computer": "Ordinateur", "server": "Serveur", "hypervisor": "Hyperviseur", "vm": "Machine virtuelle", "phone": "Téléphone",
		"tablet": "Tablette", "printer": "Imprimante", "nas": "NAS", "camera": "Caméra", "tv": "TV / multimédia", "speaker": "Enceinte",
		"console": "Console", "iot": "Objet connecté", "voip": "Téléphonie IP", "ups": "Onduleur", "industrial": "Industriel",
	},
	MACKinds: map[string]string{"universal": "Constructeur", "random": "Privée (aléatoire)", "virtual": "Virtuelle", "special": "Spéciale"},
	Statuses: map[string]string{"new": "Nouveau", "known": "Connu", "changed": "Modifié", "gone": "Disparu"},
	Lang:     "fr", Shares: "Partages", Share: "Partage", Device: "Appareil", Comment: "Remarque", Access: "Accès", ListedVia: "Liste obtenue par",
	Internet: "Accès Internet", PublicIP: "Adresse IP publique", Forwards: "Redirections de ports", PublicPort: "Port public", To: "Vers", Description: "Description",
	OpenShare: "sans mot de passe", UPnPOpen: "Le routeur accepte l'ouverture de ports à la demande (UPnP).", Disabled: "désactivée",
	Access_: map[string]string{"read": "Lisible", "denied": "Refusé"},
	Auths:   map[string]string{"session": "Session Windows", "account": "Compte des réglages", "guest": "Invité", "anonymous": "Anonyme", "announced": "Annonce mDNS"},
}

var en = labels{
	Title: "Network inventory", Generated: "Generated on", Targets: "Targets", Devices: "Devices", Online: "Online", Duration: "Duration",
	IP: "IP address", Name: "Name", MAC: "MAC address", Vendor: "Vendor", MACKind: "MAC kind", Type: "Type", Confidence: "Confidence",
	OS: "System", Model: "Model", Serial: "Serial", Ports: "Open ports", Sources: "Sources", Status: "Status",
	FirstSeen: "First seen", LastSeen: "Last seen", Switch: "Switch port", Notes: "Notes",
	Services: "Services", Certificates: "Certificates", Expires: "Expires", Issues: "Findings", NoIssue: "No finding",
	Summary: "Summary", ByType: "Breakdown by type", Port: "Port", Service: "Service", Product: "Product", Grade: "Grade", Subject: "Subject",
	Types: map[string]string{
		"unknown": "Unknown", "router": "Router", "firewall": "Firewall", "switch": "Switch", "ap": "Access point",
		"computer": "Computer", "server": "Server", "hypervisor": "Hypervisor", "vm": "Virtual machine", "phone": "Phone",
		"tablet": "Tablet", "printer": "Printer", "nas": "NAS", "camera": "Camera", "tv": "TV / media", "speaker": "Speaker",
		"console": "Game console", "iot": "IoT device", "voip": "IP telephony", "ups": "UPS", "industrial": "Industrial",
	},
	MACKinds: map[string]string{"universal": "Vendor", "random": "Private (random)", "virtual": "Virtual", "special": "Special"},
	Statuses: map[string]string{"new": "New", "known": "Known", "changed": "Changed", "gone": "Gone"},
	Lang:     "en", Shares: "Shares", Share: "Share", Device: "Device", Comment: "Comment", Access: "Access", ListedVia: "Listed via",
	Internet: "Internet access", PublicIP: "Public IP address", Forwards: "Port forwards", PublicPort: "Public port", To: "To", Description: "Description",
	OpenShare: "no password", UPnPOpen: "The router accepts on-demand port opening (UPnP).", Disabled: "disabled",
	Access_: map[string]string{"read": "Readable", "denied": "Denied"},
	Auths:   map[string]string{"session": "Windows session", "account": "Account from settings", "guest": "Guest", "anonymous": "Anonymous", "announced": "mDNS announcement"},
}

func pick(lang string) labels {
	if strings.HasPrefix(strings.ToLower(lang), "en") {
		return en
	}
	return fr
}

// Render produit l'export demandé et retourne les données et l'extension.
func Render(format string, devices []model.Device, state model.ScanState, lang string) ([]byte, string, error) {
	l := pick(lang)
	switch strings.ToLower(format) {
	case "csv":
		b, err := renderCSV(devices, l)
		return b, "csv", err
	case "json":
		b, err := json.MarshalIndent(struct {
			GeneratedAt time.Time       `json:"generatedAt"`
			Scan        model.ScanState `json:"scan"`
			Devices     []model.Device  `json:"devices"`
		}{time.Now(), state, redact(devices)}, "", "  ")
		return b, "json", err
	case "html":
		b, err := renderHTML(devices, state, l)
		return b, "html", err
	}
	return nil, "", fmt.Errorf("format inconnu : %s", format)
}

// redact retire des fiches ce qui sert à s'identifier auprès des appareils :
// un export est fait pour être transmis, il ne doit emporter ni la communauté
// SNMP qui a répondu, ni le nom d'un compte. Les fiches reçues ne sont pas
// modifiées.
func redact(devices []model.Device) []model.Device {
	out := make([]model.Device, len(devices))
	for i, d := range devices {
		if d.SNMP != nil && (d.SNMP.Community != "" || d.SNMP.V3User != "") {
			info := *d.SNMP
			info.Community, info.V3User = "", ""
			d.SNMP = &info
		}
		if d.Shares != nil && d.Shares.User != "" {
			scan := *d.Shares
			scan.User = ""
			d.Shares = &scan
		}
		out[i] = d
	}
	return out
}

func portList(d *model.Device) string {
	parts := make([]string, 0, len(d.Ports))
	for _, p := range d.Ports {
		s := strconv.Itoa(p.Number)
		if p.Service != "" {
			s += "/" + p.Service
		}
		parts = append(parts, s)
	}
	return strings.Join(parts, " ")
}

// shareList retourne les partages visibles d'un appareil, séparés par des
// virgules.
func shareList(d *model.Device) string {
	if d.Shares == nil {
		return ""
	}
	var parts []string
	for _, sh := range d.Shares.Shares {
		if !sh.Hidden {
			parts = append(parts, sh.Name)
		}
	}
	return strings.Join(parts, ", ")
}

// openShare indique un partage que n'importe qui peut lire.
func openShare(scan *model.ShareScan, sh model.Share) bool {
	if sh.Kind == model.ShareKindIPC {
		return false
	}
	// Second cas : fiches enregistrées avant que chaque partage porte la marque.
	return sh.Guest || scan != nil && (scan.Auth == model.ShareAuthGuest || scan.Auth == model.ShareAuthAnonymous) &&
		sh.Access == model.ShareAccessRead
}

func macKind(d *model.Device, l labels) string {
	if d.MACInfo == nil {
		return ""
	}
	k := l.MACKinds[d.MACInfo.Kind]
	if d.MACInfo.Virtual != "" {
		k += " (" + d.MACInfo.Virtual + ")"
	}
	return k
}

func switchPort(d *model.Device) string {
	if d.Attachment == nil {
		return ""
	}
	sw := d.Attachment.SwitchName
	if sw == "" {
		sw = d.Attachment.SwitchIP
	}
	port := d.Attachment.IfName
	if port == "" {
		port = strconv.Itoa(d.Attachment.IfIndex)
	}
	return sw + " / " + port
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("2006-01-02 15:04")
}

// safeCell neutralise les cellules qu'un tableur interpréterait comme une
// formule (valeurs provenant du réseau, donc non fiables).
func safeCell(s string) string {
	if s == "" {
		return s
	}
	switch s[0] {
	case '=', '+', '-', '@', '\t', '\r':
		return "'" + s
	}
	return s
}

func publicIP(d *model.Device) string {
	if d.Gateway == nil {
		return ""
	}
	return d.Gateway.ExternalIP
}

func renderCSV(devices []model.Device, l labels) ([]byte, error) {
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF}) // BOM : Excel reconnaît ainsi l'UTF-8
	w := csv.NewWriter(&buf)
	w.Comma = ';'
	_ = w.Write([]string{l.IP, l.Name, l.MAC, l.Vendor, l.MACKind, l.Type, l.Confidence, l.OS, l.Model, l.Serial,
		l.Ports, l.Sources, l.Status, l.Online, l.FirstSeen, l.LastSeen, l.Switch, l.Shares, l.PublicIP, l.Notes})
	for i := range devices {
		d := &devices[i]
		notes := ""
		if d.Meta != nil {
			notes = d.Meta.Notes
		}
		online := "0"
		if d.Online {
			online = "1"
		}
		row := []string{d.IP, d.Name, d.MAC, d.Vendor, macKind(d, l), l.Types[d.Type], strconv.Itoa(d.TypeConfidence) + " %",
			d.OS, d.Model, d.Serial, portList(d), strings.Join(d.Sources, " "), l.Statuses[d.Status], online,
			stamp(d.FirstSeen), stamp(d.LastSeen), switchPort(d), shareList(d), publicIP(d), notes}
		for j := range row {
			row[j] = safeCell(row[j])
		}
		_ = w.Write(row)
	}
	w.Flush()
	return buf.Bytes(), w.Error()
}

type typeCount struct {
	Label string
	N     int
}

type shareRow struct {
	Device model.Device
	Share  model.Share
	Auth   string
	Open   bool
}

type htmlData struct {
	Shares    []shareRow
	Gateways  []model.Device
	L         labels
	State     model.ScanState
	Generated string
	Devices   []model.Device
	Online    int
	Duration  string
	ByType    []typeCount
}

func renderHTML(devices []model.Device, state model.ScanState, l labels) ([]byte, error) {
	data := htmlData{L: l, State: state, Generated: stamp(time.Now()), Devices: devices}
	counts := map[string]int{}
	for i := range devices {
		if devices[i].Online {
			data.Online++
		}
		if devices[i].Status != model.StatusGone {
			counts[devices[i].Type]++
		}
		if d := devices[i]; d.Shares != nil {
			for _, sh := range d.Shares.Shares {
				if sh.Hidden {
					continue
				}
				auth := d.Shares.Auth
				if sh.Protocol == model.ShareADisk {
					auth = model.ShareAuthAnnounced
				}
				data.Shares = append(data.Shares, shareRow{Device: d, Share: sh, Auth: l.Auths[auth], Open: openShare(d.Shares, sh)})
			}
		}
		if devices[i].Gateway != nil {
			data.Gateways = append(data.Gateways, devices[i])
		}
	}
	for t, n := range counts {
		data.ByType = append(data.ByType, typeCount{l.Types[t], n})
	}
	sort.Slice(data.ByType, func(i, j int) bool {
		if data.ByType[i].N != data.ByType[j].N {
			return data.ByType[i].N > data.ByType[j].N
		}
		return data.ByType[i].Label < data.ByType[j].Label
	})
	if state.DurationMs > 0 {
		data.Duration = (time.Duration(state.DurationMs) * time.Millisecond).Round(time.Second).String()
	}
	funcs := template.FuncMap{
		"typeLabel":   func(t string) string { return l.Types[t] },
		"statusLabel": func(s string) string { return l.Statuses[s] },
		"macKind":     func(d model.Device) string { return macKind(&d, l) },
		"switchPort":  func(d model.Device) string { return switchPort(&d) },
		"stamp":       stamp,
		"date":        func(t time.Time) string { return t.Local().Format("2006-01-02") },
		"hasDetail": func(d model.Device) bool {
			return len(d.Ports) > 0 || len(d.TLS) > 0
		},
		"access": func(a string) string { return l.Access_[a] },
		"upper":  strings.ToUpper,
	}
	tpl, err := template.New("report").Funcs(funcs).Parse(reportTemplate)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := tpl.Execute(&buf, data); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

const reportTemplate = `<!doctype html>
<html lang="{{.L.Lang}}"><head><meta charset="utf-8">
<title>Lanterne — {{.L.Title}}</title>
<style>
:root{color-scheme:light}
*{box-sizing:border-box}
body{font:13px/1.45 "Segoe UI",system-ui,sans-serif;color:#1c2330;margin:0;padding:32px 40px;background:#fff}
h1{font-size:22px;margin:0 0 2px;font-weight:600}
h2{font-size:14px;margin:28px 0 8px;font-weight:600;text-transform:uppercase;letter-spacing:.04em;color:#5b6577}
.meta{color:#5b6577;margin-bottom:20px}
.stats{display:flex;gap:28px;margin:16px 0 4px}
.stat b{display:block;font-size:22px;font-weight:600;color:#1c2330}
.stat span{color:#5b6577;font-size:12px}
.types{display:flex;flex-wrap:wrap;gap:6px}
.types span{border:1px solid #d9dee7;border-radius:999px;padding:2px 10px;font-size:12px}
table{border-collapse:collapse;width:100%}
th{text-align:left;font-weight:600;font-size:11.5px;color:#5b6577;border-bottom:1.5px solid #c9d0db;padding:6px 8px;white-space:nowrap}
td{border-bottom:1px solid #e6e9ef;padding:6px 8px;vertical-align:top}
td.mono,.mono{font-family:"Cascadia Mono",Consolas,monospace;font-size:12px}
tr.off td{color:#8a93a3}
.tag{display:inline-block;border-radius:4px;padding:0 6px;font-size:11px;background:#eef1f6;color:#3b4557;margin-left:4px}
.tag.new{background:#e2f4e8;color:#17663a}.tag.gone{background:#f1f2f4;color:#6b7280}.tag.changed{background:#fdf0d9;color:#8a5a00}
.sub{color:#5b6577;font-size:12px}
.crit{color:#b42318;font-weight:600}.warn{color:#b25e09}
.detail td{background:#fafbfc;font-size:12px}
@media print{body{padding:0}h2{break-after:avoid}tr{break-inside:avoid}}
</style></head><body>
<h1>Lanterne — {{.L.Title}}</h1>
<div class="meta">{{.L.Generated}} {{.Generated}} · {{.L.Targets}} : <span class="mono">{{.State.Targets}}</span></div>
<div class="stats">
 <div class="stat"><b>{{len .Devices}}</b><span>{{.L.Devices}}</span></div>
 <div class="stat"><b>{{.Online}}</b><span>{{.L.Online}}</span></div>
 {{if .Duration}}<div class="stat"><b>{{.Duration}}</b><span>{{.L.Duration}}</span></div>{{end}}
</div>
<h2>{{.L.ByType}}</h2>
<div class="types">{{range .ByType}}<span>{{.Label}} · <b>{{.N}}</b></span>{{end}}</div>
<h2>{{.L.Devices}}</h2>
<table>
<thead><tr><th>{{.L.IP}}</th><th>{{.L.Name}}</th><th>{{.L.MAC}}</th><th>{{.L.Vendor}}</th><th>{{.L.Type}}</th><th>{{.L.OS}}</th><th>{{.L.Ports}}</th><th>{{.L.Switch}}</th></tr></thead>
<tbody>
{{range .Devices}}
<tr{{if not .Online}} class="off"{{end}}>
 <td class="mono">{{.IP}}</td>
 <td>{{.Name}}{{if .Status}}{{if ne .Status "known"}}<span class="tag {{.Status}}">{{statusLabel .Status}}</span>{{end}}{{end}}{{if .Model}}<div class="sub">{{.Model}}</div>{{end}}</td>
 <td class="mono">{{.MAC}}{{if .MACInfo}}{{if ne .MACInfo.Kind "universal"}}<div class="sub">{{macKind .}}</div>{{end}}{{end}}</td>
 <td>{{.Vendor}}</td>
 <td>{{typeLabel .Type}}</td>
 <td>{{.OS}}</td>
 <td class="mono">{{range .Ports}}{{.Number}} {{end}}</td>
 <td>{{switchPort .}}</td>
</tr>
{{if hasDetail .}}<tr class="detail"><td></td><td colspan="7">
 {{range .Ports}}{{if or .Product .Banner .HTTP}}<div><span class="mono">{{.Number}}/{{.Service}}</span> — {{.Product}} {{.Version}}{{if .HTTP}}{{if .HTTP.Title}} « {{.HTTP.Title}} »{{end}}{{end}}</div>{{end}}{{end}}
 {{range .TLS}}{{if .Cert}}<div><span class="mono">TLS {{.Port}}</span> — {{.Cert.CommonName}} · {{$.L.Expires}} {{date .Cert.NotAfter}}{{if .Grade}} · {{$.L.Grade}} {{.Grade}}{{end}}{{range .Issues}}{{if eq .Severity "critical"}} · <span class="crit">{{.Code}}</span>{{else if eq .Severity "warning"}} · <span class="warn">{{.Code}}</span>{{end}}{{end}}</div>{{end}}{{end}}
</td></tr>{{end}}
{{end}}
</tbody></table>
{{range .Gateways}}
<h2>{{$.L.Internet}} — {{if .Name}}{{.Name}}{{else}}{{.IP}}{{end}}</h2>
<div>{{if .Gateway.ExternalIP}}{{$.L.PublicIP}} : <span class="mono">{{.Gateway.ExternalIP}}</span>{{end}}{{if .Gateway.ConnectionStatus}} · {{.Gateway.ConnectionStatus}}{{end}}{{if .Gateway.WANAccessType}} · {{.Gateway.WANAccessType}}{{end}}</div>
{{if .Gateway.AllowsPortMapping}}<div class="warn">{{$.L.UPnPOpen}}</div>{{end}}
{{if .Gateway.PortMappings}}
<table style="margin-top:8px">
<thead><tr><th>{{$.L.PublicPort}}</th><th>{{$.L.To}}</th><th>{{$.L.Description}}</th></tr></thead>
<tbody>{{range .Gateway.PortMappings}}
<tr{{if not .Enabled}} class="off"{{end}}><td class="mono">{{.Protocol}} {{.ExternalPort}}</td><td class="mono">{{.InternalClient}}:{{.InternalPort}}</td><td>{{.Description}}{{if not .Enabled}} <span class="tag">{{$.L.Disabled}}</span>{{end}}</td></tr>{{end}}
</tbody></table>{{end}}
{{end}}
{{if .Shares}}
<h2>{{.L.Shares}}</h2>
<table>
<thead><tr><th>{{.L.Device}}</th><th>{{.L.Share}}</th><th>{{.L.Comment}}</th><th>{{.L.Access}}</th><th>{{.L.ListedVia}}</th></tr></thead>
<tbody>{{range .Shares}}
<tr><td>{{if .Device.Name}}{{.Device.Name}}{{else}}{{.Device.IP}}{{end}}<div class="sub mono">{{.Device.IP}}</div></td><td>{{.Share.Name}}<span class="tag">{{upper .Share.Protocol}}</span></td><td>{{.Share.Comment}}</td><td>{{if .Open}}<span class="warn">{{access .Share.Access}} · {{$.L.OpenShare}}</span>{{else}}{{access .Share.Access}}{{end}}</td><td>{{.Auth}}</td></tr>{{end}}
</tbody></table>
{{end}}
</body></html>
`
