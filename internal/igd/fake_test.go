package igd

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// Faux routeur UPnP pour les tests. Il fait échouer le test dès qu'il reçoit
// une action qui n'a pas été explicitement permise (replies) : c'est la
// garantie qu'aucune action d'écriture ne part jamais.

// act décrit une action d'un SCPD.
type act struct {
	name string
	in   []string
	out  []string
}

// reply est la réponse du faux routeur à une action.
type reply struct {
	kv     []string                // arguments de sortie : nom, valeur, nom, valeur...
	fault  int                     // code d'erreur UPnP (HTTP 500)
	status int                     // code HTTP forcé, corps raw
	raw    string                  // corps brut
	fn     func(body string) reply // réponse calculée d'après la requête
}

type fakeService struct {
	typ     string
	path    string           // segment de chemin : /scpd/<path>.xml, /ctl/<path>
	scpd    string           // contenu du SCPD ; vide = 404
	scpdURL string           // remplace l'URL du SCPD annoncée
	ctlURL  string           // remplace l'URL de contrôle annoncée
	replies map[string]reply // actions permises
}

type fakeDevice struct {
	typ      string
	services []*fakeService
	devices  []*fakeDevice
}

type fakeRouter struct {
	t       *testing.T
	srv     *httptest.Server
	root    *fakeDevice
	urlBase string
	delay   time.Duration // attente avant chaque réponse SOAP
	extra   map[string]http.HandlerFunc

	mu       sync.Mutex
	calls    []string // "WANIPConnection#GetStatusInfo"
	requests int
}

func newFakeRouter(t *testing.T, root *fakeDevice) *fakeRouter {
	t.Helper()
	f := &fakeRouter{t: t, root: root, extra: map[string]http.HandlerFunc{}}
	f.srv = httptest.NewServer(f)
	t.Cleanup(f.srv.Close)
	return f
}

// desc est l'URL de la description du faux routeur.
func (f *fakeRouter) desc() string { return f.srv.URL + "/rootDesc.xml" }

func (f *fakeRouter) services() []*fakeService {
	var out []*fakeService
	var walk func(d *fakeDevice)
	walk = func(d *fakeDevice) {
		out = append(out, d.services...)
		for _, sub := range d.devices {
			walk(sub)
		}
	}
	walk(f.root)
	return out
}

func (f *fakeRouter) service(path string) *fakeService {
	for _, s := range f.services() {
		if s.path == path {
			return s
		}
	}
	return nil
}

// called retourne les appels reçus, triés ; les lectures de redirections en
// sont exclues si mappings est faux.
func (f *fakeRouter) called(mappings bool) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if mappings || !strings.HasSuffix(c, "#"+mappingAction) {
			out = append(out, c)
		}
	}
	sort.Strings(out)
	return out
}

func (f *fakeRouter) count(call string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.calls {
		if c == call {
			n++
		}
	}
	return n
}

func (f *fakeRouter) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.requests
}

func (f *fakeRouter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests++
	f.mu.Unlock()
	if h := f.extra[r.URL.Path]; h != nil {
		h(w, r)
		return
	}
	if r.Header.Get("User-Agent") != userAgent {
		f.t.Errorf("User-Agent inattendu : %q", r.Header.Get("User-Agent"))
	}
	switch {
	case r.URL.Path == "/rootDesc.xml" && r.Method == http.MethodGet:
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, f.descXML())
	case strings.HasPrefix(r.URL.Path, "/scpd/") && r.Method == http.MethodGet:
		s := f.service(strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/scpd/"), ".xml"))
		if s == nil || s.scpd == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, s.scpd)
	case strings.HasPrefix(r.URL.Path, "/ctl/"):
		s := f.service(strings.TrimPrefix(r.URL.Path, "/ctl/"))
		if s == nil {
			f.t.Errorf("contrôle d'un service inconnu : %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		f.control(w, r, s)
	default:
		f.t.Errorf("requête inattendue : %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
	}
}

var indexRE = regexp.MustCompile(`<NewPortMappingIndex>(\d+)</NewPortMappingIndex>`)

func (f *fakeRouter) control(w http.ResponseWriter, r *http.Request, s *fakeService) {
	body, _ := io.ReadAll(r.Body)
	typ, action, ok := strings.Cut(strings.Trim(r.Header.Get("SOAPAction"), `"`), "#")
	if r.Method != http.MethodPost || !ok || typ != s.typ {
		f.t.Errorf("appel SOAP mal formé : %s %s SOAPAction=%q", r.Method, r.URL.Path, r.Header.Get("SOAPAction"))
	}
	open := "<u:" + action + ` xmlns:u="` + s.typ + `">`
	end := "</u:" + action + ">"
	i, j := strings.Index(string(body), open), strings.Index(string(body), end)
	if i < 0 || j < i {
		f.t.Errorf("corps SOAP incohérent pour %s : %s", action, body)
		http.Error(w, "bad", http.StatusBadRequest)
		return
	}
	args := string(body)[i+len(open) : j]
	short, _ := urnParts(s.typ)
	f.mu.Lock()
	f.calls = append(f.calls, short+"#"+action)
	f.mu.Unlock()

	rep, allowed := s.replies[action]
	switch {
	case !allowed:
		f.t.Errorf("ACTION INTERDITE reçue par le routeur : %s#%s", s.typ, action)
		rep = reply{fault: 401}
	case action == mappingAction:
		if !indexRE.MatchString(args) || indexRE.ReplaceAllString(args, "") != "" {
			f.t.Errorf("%s : arguments inattendus %q", action, args)
		}
	case args != "":
		f.t.Errorf("%s appelée avec des arguments : %q", action, args)
	}
	if f.delay > 0 {
		time.Sleep(f.delay)
	}
	if rep.fn != nil {
		rep = rep.fn(string(body))
	}
	w.Header().Set("Content-Type", `text/xml; charset="utf-8"`)
	switch {
	case rep.status != 0:
		w.WriteHeader(rep.status)
		io.WriteString(w, rep.raw)
	case rep.raw != "":
		io.WriteString(w, rep.raw)
	case rep.fault != 0:
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, faultXML(rep.fault))
	default:
		io.WriteString(w, responseXML(s.typ, action, rep.kv...))
	}
}

func (f *fakeRouter) descXML() string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n" + `<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion>`)
	if f.urlBase != "" {
		b.WriteString("<URLBase>" + f.urlBase + "</URLBase>")
	}
	var walk func(d *fakeDevice)
	walk = func(d *fakeDevice) {
		b.WriteString("<device><deviceType>" + d.typ + "</deviceType><friendlyName>Routeur de test</friendlyName>")
		if len(d.services) > 0 {
			b.WriteString("<serviceList>")
			for _, s := range d.services {
				scpd, ctl := "scpd/"+s.path+".xml", "/ctl/"+s.path // relative et absolue
				if s.scpdURL != "" {
					scpd = s.scpdURL
				}
				if s.ctlURL != "" {
					ctl = s.ctlURL
				}
				short, _ := urnParts(s.typ)
				b.WriteString("<service><serviceType>" + s.typ + "</serviceType><serviceId>urn:upnp-org:serviceId:" + short +
					"</serviceId><SCPDURL>" + scpd + "</SCPDURL><controlURL>" + ctl + "</controlURL><eventSubURL>/evt/" + s.path + "</eventSubURL></service>")
			}
			b.WriteString("</serviceList>")
		}
		if len(d.devices) > 0 {
			b.WriteString("<deviceList>")
			for _, sub := range d.devices {
				walk(sub)
			}
			b.WriteString("</deviceList>")
		}
		b.WriteString("</device>")
	}
	walk(f.root)
	b.WriteString("</root>")
	return b.String()
}

func scpdXML(actions ...act) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n" + `<scpd xmlns="urn:schemas-upnp-org:service-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><actionList>`)
	for _, a := range actions {
		b.WriteString("<action><name>" + a.name + "</name>")
		if len(a.in)+len(a.out) > 0 {
			b.WriteString("<argumentList>")
			for _, n := range a.in {
				b.WriteString("<argument><name>" + n + "</name><direction>in</direction><relatedStateVariable>X</relatedStateVariable></argument>")
			}
			for _, n := range a.out {
				b.WriteString("<argument><name>" + n + "</name><direction>out</direction><relatedStateVariable>X</relatedStateVariable></argument>")
			}
			b.WriteString("</argumentList>")
		}
		b.WriteString("</action>")
	}
	b.WriteString("</actionList><serviceStateTable/></scpd>")
	return b.String()
}

func responseXML(typ, action string, kv ...string) string {
	var b strings.Builder
	b.WriteString(`<?xml version="1.0"?>` + "\n" + `<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:` +
		action + `Response xmlns:u="` + typ + `">`)
	for i := 0; i+1 < len(kv); i += 2 {
		b.WriteString("<" + kv[i] + ">" + kv[i+1] + "</" + kv[i] + ">")
	}
	b.WriteString("</u:" + action + "Response></s:Body></s:Envelope>")
	return b.String()
}

func faultXML(code int) string {
	return fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><s:Fault>
<faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail>
<UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>Erreur %d</errorDescription></UPnPError>
</detail></s:Fault></s:Body></s:Envelope>`, code, code)
}

// mappingReply sert une liste de redirections, close par l'erreur donnée.
func mappingReply(end int, entries ...[]string) reply {
	return reply{fn: func(body string) reply {
		m := indexRE.FindStringSubmatch(body)
		i := 0
		fmt.Sscan(m[1], &i)
		if i >= len(entries) {
			return reply{fault: end}
		}
		return reply{kv: entries[i]}
	}}
}

func mapping(proto string, ext int, client string, port int, desc string) []string {
	return []string{
		"NewRemoteHost", "", "NewExternalPort", fmt.Sprint(ext), "NewProtocol", proto,
		"NewInternalPort", fmt.Sprint(port), "NewInternalClient", client, "NewEnabled", "1",
		"NewPortMappingDescription", desc, "NewLeaseDuration", "3600",
	}
}

// Types de services et d'équipements usuels.
const (
	typIGD   = "urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	typWAND  = "urn:schemas-upnp-org:device:WANDevice:1"
	typWANCD = "urn:schemas-upnp-org:device:WANConnectionDevice:1"
	typL3F   = "urn:schemas-upnp-org:service:Layer3Forwarding:1"
	typLink  = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
	typIP    = "urn:schemas-upnp-org:service:WANIPConnection:1"
	typPPP   = "urn:schemas-upnp-org:service:WANPPPConnection:1"
)

// ipActions : le SCPD d'un WANIPConnection:1 réaliste, avec ses actions
// d'écriture et quelques pièges.
func ipActions() []act {
	return []act{
		{name: "SetConnectionType", in: []string{"NewConnectionType"}},
		{name: "GetConnectionTypeInfo", out: []string{"NewConnectionType", "NewPossibleConnectionTypes"}},
		{name: "RequestConnection"},
		{name: "ForceTermination"},
		{name: "GetStatusInfo", out: []string{"NewConnectionStatus", "NewLastConnectionError", "NewUptime"}},
		{name: "GetNATRSIPStatus", out: []string{"NewRSIPAvailable", "NewNATEnabled"}},
		{name: "GetGenericPortMappingEntry", in: []string{"NewPortMappingIndex"}, out: []string{"NewRemoteHost", "NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient", "NewEnabled", "NewPortMappingDescription", "NewLeaseDuration"}},
		{name: "GetSpecificPortMappingEntry", in: []string{"NewRemoteHost", "NewExternalPort", "NewProtocol"}, out: []string{"NewInternalPort"}},
		{name: "AddPortMapping", in: []string{"NewRemoteHost", "NewExternalPort", "NewProtocol", "NewInternalPort", "NewInternalClient", "NewEnabled", "NewPortMappingDescription", "NewLeaseDuration"}},
		{name: "DeletePortMapping", in: []string{"NewRemoteHost", "NewExternalPort", "NewProtocol"}},
		{name: "GetExternalIPAddress", out: []string{"NewExternalIPAddress"}},
		// Pièges : sans argument d'entrée, mais avec effet de bord.
		{name: "GetAndResetCounters", out: []string{"NewCounters"}},
		{name: "X_GetNewLogAndClear", out: []string{"NewLog"}},
		{name: "X_Reboot"},
		// Lecture constructeur légitime.
		{name: "X_VENDOR_GetWANInfo", out: []string{"NewMTU", "NewVLAN"}},
	}
}

func ipService(extIP, status string) *fakeService {
	return &fakeService{
		typ: typIP, path: "ipconn", scpd: scpdXML(ipActions()...),
		replies: map[string]reply{
			"GetExternalIPAddress":  {kv: []string{"NewExternalIPAddress", extIP}},
			"GetStatusInfo":         {kv: []string{"NewConnectionStatus", status, "NewLastConnectionError", "ERROR_NONE", "NewUptime", "86400"}},
			"GetConnectionTypeInfo": {kv: []string{"NewConnectionType", "IP_Routed", "NewPossibleConnectionTypes", "IP_Routed"}},
			"GetNATRSIPStatus":      {kv: []string{"NewRSIPAvailable", "0", "NewNATEnabled", "1"}},
			"X_VENDOR_GetWANInfo":   {kv: []string{"NewMTU", "1500", "NewVLAN", "835"}},
			mappingAction:           mappingReply(713),
		},
	}
}

func linkService() *fakeService {
	return &fakeService{
		typ: typLink, path: "wancfg",
		scpd: scpdXML(
			act{name: "GetCommonLinkProperties", out: []string{"NewWANAccessType", "NewLayer1UpstreamMaxBitRate", "NewLayer1DownstreamMaxBitRate", "NewPhysicalLinkStatus"}},
			act{name: "GetTotalBytesSent", out: []string{"NewTotalBytesSent"}},
			act{name: "GetTotalBytesReceived", out: []string{"NewTotalBytesReceived"}},
			act{name: "SetEnabledForInternet", in: []string{"NewEnabledForInternet"}},
			act{name: "GetEnabledForInternet", out: []string{"NewEnabledForInternet"}},
		),
		replies: map[string]reply{
			"GetCommonLinkProperties": {kv: []string{"NewWANAccessType", "DSL", "NewLayer1UpstreamMaxBitRate", "1000000", "NewLayer1DownstreamMaxBitRate", "8000000", "NewPhysicalLinkStatus", "Up"}},
			"GetTotalBytesSent":       {kv: []string{"NewTotalBytesSent", "123456789"}},
			"GetTotalBytesReceived":   {kv: []string{"NewTotalBytesReceived", "4000000000"}},
			"GetEnabledForInternet":   {kv: []string{"NewEnabledForInternet", "1"}},
		},
	}
}

func l3fService() *fakeService {
	return &fakeService{
		typ: typL3F, path: "l3f",
		scpd: scpdXML(
			act{name: "SetDefaultConnectionService", in: []string{"NewDefaultConnectionService"}},
			act{name: "GetDefaultConnectionService", out: []string{"NewDefaultConnectionService"}},
		),
		replies: map[string]reply{
			"GetDefaultConnectionService": {kv: []string{"NewDefaultConnectionService", "uuid:1234:WANConnectionDevice:1,urn:upnp-org:serviceId:WANIPConn1"}},
		},
	}
}

// igdTree assemble l'arbre classique IGD > WANDevice > WANConnectionDevice.
func igdTree(rootSvcs, wanSvcs, connSvcs []*fakeService) *fakeDevice {
	return &fakeDevice{typ: typIGD, services: rootSvcs, devices: []*fakeDevice{{
		typ: typWAND, services: wanSvcs, devices: []*fakeDevice{{typ: typWANCD, services: connSvcs}},
	}}}
}

// otherHost ouvre un serveur sur une autre adresse de bouclage (127.0.0.2) ;
// toute requête qu'il reçoit fait échouer le test. Retourne "" si l'adresse
// n'est pas utilisable sur cette machine.
func otherHost(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.2:0")
	if err != nil {
		t.Logf("127.0.0.2 indisponible (%v) : URL étrangère non servie", err)
		return "http://127.0.0.2:9"
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("requête reçue par un AUTRE HÔTE : %s %s", r.Method, r.URL)
	}))
	srv.Listener.Close()
	srv.Listener = ln
	srv.Start()
	t.Cleanup(srv.Close)
	return srv.URL
}
