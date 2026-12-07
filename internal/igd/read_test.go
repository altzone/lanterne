package igd

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/altzone/lanterne/internal/model"
)

const lo = "127.0.0.1"

func read(t *testing.T, f *fakeRouter, opts Options) *model.GatewayInfo {
	t.Helper()
	info, err := Read(context.Background(), lo, []string{f.desc()}, opts)
	if err != nil {
		t.Fatalf("Read : %v", err)
	}
	if info == nil {
		t.Fatal("Read : aucun résultat")
	}
	return info
}

func findService(info *model.GatewayInfo, typ string) *model.UPnPService {
	for i := range info.Services {
		if info.Services[i].Type == typ {
			return &info.Services[i]
		}
	}
	return nil
}

func findValue(s *model.UPnPService, action, name string) *model.UPnPValue {
	if s == nil {
		return nil
	}
	for i := range s.Values {
		if s.Values[i].Action == action && s.Values[i].Name == name {
			return &s.Values[i]
		}
	}
	return nil
}

func hasError(info *model.GatewayInfo, part string) bool {
	for _, e := range info.Errors {
		if strings.Contains(e, part) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// Passerelle IGDv1 complète : champs normalisés, valeurs brutes, redirections,
// et surtout aucune action autre que les lectures permises.
func TestReadIGD(t *testing.T) {
	ip := ipService("203.0.113.7", "Connected")
	ip.replies[mappingAction] = mappingReply(713,
		mapping("TCP", 8080, "192.168.1.20", 80, "serveur web"),
		mapping("UDP", 51820, "192.168.1.30", 51820, "WireGuard"),
		mapping("tcp", 22000, "192.168.1.40", 22000, "Syncthing"),
	)
	f := newFakeRouter(t, igdTree([]*fakeService{l3fService()}, []*fakeService{linkService()}, []*fakeService{ip}))
	info := read(t, f, Options{})

	if info.Source != "upnp" || info.CollectedAt.IsZero() {
		t.Errorf("Source=%q CollectedAt=%v", info.Source, info.CollectedAt)
	}
	if info.ExternalIP != "203.0.113.7" || info.ConnectionStatus != "Connected" || info.ConnectionType != "IP_Routed" {
		t.Errorf("connexion : %+v", info)
	}
	if info.LastError != "" {
		t.Errorf("LastError = %q, ERROR_NONE doit donner une chaîne vide", info.LastError)
	}
	if info.UptimeSeconds != 86400 || info.NATEnabled == nil || !*info.NATEnabled {
		t.Errorf("Uptime=%d NAT=%v", info.UptimeSeconds, info.NATEnabled)
	}
	if info.WANAccessType != "DSL" || info.LinkStatus != "Up" || info.UpstreamBps != 1000000 || info.DownstreamBps != 8000000 {
		t.Errorf("lien : %+v", info)
	}
	if info.BytesSent != 123456789 || info.BytesReceived != 4000000000 {
		t.Errorf("octets : %d / %d", info.BytesSent, info.BytesReceived)
	}
	if !info.AllowsPortMapping {
		t.Error("AllowsPortMapping devrait être vrai (AddPortMapping exposée)")
	}
	if len(info.Errors) != 0 {
		t.Errorf("erreurs inattendues : %q", info.Errors)
	}

	want := []model.PortMapping{
		{Protocol: "TCP", ExternalPort: 8080, InternalClient: "192.168.1.20", InternalPort: 80, Description: "serveur web", Enabled: true, LeaseSeconds: 3600},
		{Protocol: "UDP", ExternalPort: 51820, InternalClient: "192.168.1.30", InternalPort: 51820, Description: "WireGuard", Enabled: true, LeaseSeconds: 3600},
		{Protocol: "TCP", ExternalPort: 22000, InternalClient: "192.168.1.40", InternalPort: 22000, Description: "Syncthing", Enabled: true, LeaseSeconds: 3600},
	}
	if !reflect.DeepEqual(info.PortMappings, want) || info.PortMappingsTruncated {
		t.Errorf("redirections : %+v (tronquées=%v)", info.PortMappings, info.PortMappingsTruncated)
	}
	if n := f.count("WANIPConnection#" + mappingAction); n != 4 {
		t.Errorf("%d lectures de redirections, 4 attendues (3 entrées puis l'erreur 713)", n)
	}

	// Les trois services sont rendus, les services connus en tête.
	if len(info.Services) != 3 || info.Services[0].Type != typIP || info.Services[1].Type != typLink || info.Services[2].Type != typL3F {
		t.Fatalf("services : %+v", info.Services)
	}
	svc := findService(info, typIP)
	if svc.Device != "WANConnectionDevice" || svc.ID != "urn:upnp-org:serviceId:WANIPConnection" {
		t.Errorf("service : Device=%q ID=%q", svc.Device, svc.ID)
	}
	// Toutes les actions sont recensées, écritures comprises...
	for _, a := range []string{"AddPortMapping", "DeletePortMapping", "ForceTermination", "GetAndResetCounters", "GetStatusInfo", "X_Reboot"} {
		if !contains(svc.Actions, a) {
			t.Errorf("action %s absente du recensement", a)
		}
	}
	if v := findValue(svc, "GetStatusInfo", "NewUptime"); v == nil || v.Value != "86400" {
		t.Errorf("valeur brute GetStatusInfo/NewUptime : %+v", v)
	}
	if v := findValue(svc, "X_VENDOR_GetWANInfo", "NewVLAN"); v == nil || v.Value != "835" {
		t.Errorf("valeur constructeur : %+v", v)
	}
	if v := findValue(findService(info, typL3F), "GetDefaultConnectionService", "NewDefaultConnectionService"); v == nil || !strings.Contains(v.Value, "WANIPConn1") {
		t.Errorf("valeur Layer3Forwarding : %+v", v)
	}

	// ... mais seules les lectures sans argument ont été appelées.
	wantCalls := []string{
		"Layer3Forwarding#GetDefaultConnectionService",
		"WANCommonInterfaceConfig#GetCommonLinkProperties",
		"WANCommonInterfaceConfig#GetEnabledForInternet",
		"WANCommonInterfaceConfig#GetTotalBytesReceived",
		"WANCommonInterfaceConfig#GetTotalBytesSent",
		"WANIPConnection#GetConnectionTypeInfo",
		"WANIPConnection#GetExternalIPAddress",
		"WANIPConnection#GetNATRSIPStatus",
		"WANIPConnection#GetStatusInfo",
		"WANIPConnection#X_VENDOR_GetWANInfo",
	}
	if got := f.called(false); !reflect.DeepEqual(got, wantCalls) {
		t.Errorf("appels reçus :\n%s\nattendus :\n%s", strings.Join(got, "\n"), strings.Join(wantCalls, "\n"))
	}
}

// Variante PPP : deux services de connexion, celui qui est établi l'emporte ;
// fin de liste par l'erreur 714 ; mot de passe livré mais jamais conservé.
func TestReadPPP(t *testing.T) {
	ip := ipService("0.0.0.0", "Disconnected")
	ppp := &fakeService{
		typ: typPPP, path: "pppconn",
		scpd: scpdXML(append(ipActions(),
			act{name: "GetUserName", out: []string{"NewUserName"}},
			act{name: "GetPassword", out: []string{"NewPassword"}},
			act{name: "ConfigureConnection", in: []string{"NewUserName", "NewPassword"}},
		)...),
		replies: map[string]reply{
			"GetExternalIPAddress":  {kv: []string{"NewExternalIPAddress", "198.51.100.9"}},
			"GetStatusInfo":         {kv: []string{"NewConnectionStatus", "Connected", "NewLastConnectionError", "ERROR_ISP_TIME_OUT", "NewUptime", "120"}},
			"GetConnectionTypeInfo": {kv: []string{"NewConnectionType", "PPPoE_Routed", "NewPossibleConnectionTypes", "PPPoE_Routed"}},
			"GetNATRSIPStatus":      {kv: []string{"NewRSIPAvailable", "0", "NewNATEnabled", "0"}},
			"X_VENDOR_GetWANInfo":   {kv: []string{"NewMTU", "1492"}},
			"GetUserName":           {kv: []string{"NewUserName", "client@fai"}},
			"GetPassword":           {kv: []string{"NewPassword", "s3cret-ppp"}},
			mappingAction:           mappingReply(714, mapping("UDP", 4500, "192.168.1.2", 4500, "IPsec")),
		},
	}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{ip, ppp}))
	info := read(t, f, Options{})

	if info.ExternalIP != "198.51.100.9" || info.ConnectionStatus != "Connected" || info.ConnectionType != "PPPoE_Routed" {
		t.Errorf("la connexion PPP établie devait l'emporter : %+v", info)
	}
	if info.LastError != "ERROR_ISP_TIME_OUT" || info.UptimeSeconds != 120 {
		t.Errorf("LastError=%q Uptime=%d", info.LastError, info.UptimeSeconds)
	}
	if info.NATEnabled == nil || *info.NATEnabled {
		t.Errorf("NATEnabled = %v, faux attendu", info.NATEnabled)
	}
	if len(info.PortMappings) != 1 || info.PortMappings[0].ExternalPort != 4500 || info.PortMappingsTruncated {
		t.Errorf("redirections : %+v", info.PortMappings)
	}
	if n := f.count("WANIPConnection#" + mappingAction); n != 0 {
		t.Errorf("la liste a été lue %d fois sur le service non retenu", n)
	}

	svc := findService(info, typPPP)
	if v := findValue(svc, "GetUserName", "NewUserName"); v == nil || v.Value != "client@fai" || v.Redacted {
		t.Errorf("identifiant PPP : %+v", v)
	}
	if v := findValue(svc, "GetPassword", "NewPassword"); v == nil || v.Value != "" || !v.Redacted {
		t.Errorf("le mot de passe doit être tu et signalé : %+v", v)
	}
	if js, _ := json.Marshal(info); strings.Contains(string(js), "s3cret") {
		t.Errorf("le mot de passe figure dans le résultat : %s", js)
	}
	if f.count("WANPPPConnection#ConfigureConnection") != 0 {
		t.Error("ConfigureConnection a été appelée")
	}
}

// Erreurs SOAP, réponses HTTP en erreur et réponses illisibles : le reste est
// lu quand même.
func TestSOAPErrors(t *testing.T) {
	ip := ipService("203.0.113.7", "Connected")
	ip.replies["GetStatusInfo"] = reply{fault: 501}
	ip.replies["GetNATRSIPStatus"] = reply{status: http.StatusInternalServerError, raw: "panne"}
	ip.replies["GetConnectionTypeInfo"] = reply{raw: "ceci n'est pas du XML <<<"}
	ip.replies["X_VENDOR_GetWANInfo"] = reply{status: http.StatusUnauthorized, raw: "non"}
	ip.replies[mappingAction] = reply{fault: 606}
	f := newFakeRouter(t, igdTree(nil, []*fakeService{linkService()}, []*fakeService{ip}))
	info := read(t, f, Options{})

	if info.ExternalIP != "203.0.113.7" || info.LinkStatus != "Up" {
		t.Errorf("les lectures réussies devaient être gardées : %+v", info)
	}
	if info.ConnectionStatus != "" || info.NATEnabled != nil || info.ConnectionType != "" {
		t.Errorf("champs issus d'appels en erreur : %+v", info)
	}
	if len(info.PortMappings) != 0 || info.PortMappingsTruncated {
		t.Errorf("redirections : %+v tronquées=%v", info.PortMappings, info.PortMappingsTruncated)
	}
	for _, part := range []string{"GetStatusInfo : erreur UPnP 501", "GetNATRSIPStatus : HTTP 500", "GetConnectionTypeInfo : réponse illisible", "authentification exigée", "liste des redirections refusée (erreur UPnP 606"} {
		if !hasError(info, part) {
			t.Errorf("erreur attendue absente (%q) dans %q", part, info.Errors)
		}
	}
	if n := f.count("WANIPConnection#" + mappingAction); n != 1 {
		t.Errorf("%d lectures de redirections après un refus, 1 attendue", n)
	}
}

// SCPD introuvable : le service est rendu sans actions ; seules les lectures
// normalisées d'un type normalisé sont tentées, rien sur un type constructeur.
func TestSCPDMissing(t *testing.T) {
	link := linkService()
	link.scpd = "" // 404
	delete(link.replies, "GetEnabledForInternet")
	vendor := &fakeService{typ: "urn:acme-com:service:Diagnostics:1", path: "diag"} // SCPD 404, aucun appel permis
	f := newFakeRouter(t, igdTree([]*fakeService{vendor}, []*fakeService{link}, []*fakeService{ipService("203.0.113.7", "Connected")}))
	info := read(t, f, Options{})

	svc := findService(info, typLink)
	if svc == nil || len(svc.Actions) != 0 {
		t.Fatalf("service sans SCPD : %+v", svc)
	}
	if info.LinkStatus != "Up" || info.BytesSent != 123456789 {
		t.Errorf("les lectures normalisées devaient aboutir sans SCPD : %+v", info)
	}
	if !hasError(info, "WANCommonInterfaceConfig:1 : SCPD illisible (HTTP 404)") || !hasError(info, "Diagnostics:1 : SCPD illisible") {
		t.Errorf("erreurs : %q", info.Errors)
	}
	if d := findService(info, vendor.typ); d == nil || len(d.Values) != 0 {
		t.Errorf("service constructeur : %+v", d)
	}
	if info.ExternalIP != "203.0.113.7" {
		t.Errorf("ExternalIP = %q", info.ExternalIP)
	}
}

// Un SCPD ambigu (sens d'argument inconnu, action déclarée deux fois) ne doit
// jamais conduire à un appel.
func TestAmbiguousSCPD(t *testing.T) {
	const scpd = `<scpd><actionList>
<action><name>GetAlpha</name><argumentList><argument><name>A</name><direction>IN</direction></argument></argumentList></action>
<action><name>GetBeta</name><argumentList><argument><name>B</name></argument></argumentList></action>
<action><name>GetGamma</name><argumentList><argument><name>G</name><direction>inout</direction></argument></argumentList></action>
<action><name>GetDelta</name></action>
<action><name>GetDelta</name><argumentList><argument><name>D</name><direction>in</direction></argument></argumentList></action>
<action><name>GetEpsilon</name><argumentList><argument><name>E</name><direction> OUT </direction></argument></argumentList></action>
<action><name>Get Zeta</name></action>
<action><name>GetEta&lt;x&gt;</name></action>
</actionList></scpd>`
	svc := &fakeService{typ: "urn:acme-com:service:WANThing:1", path: "thing", scpd: scpd,
		replies: map[string]reply{"GetEpsilon": {kv: []string{"E", "ok"}}}}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{svc}))
	info := read(t, f, Options{})
	if got := f.called(true); !reflect.DeepEqual(got, []string{"WANThing#GetEpsilon"}) {
		t.Errorf("appels : %q", got)
	}
	if v := findValue(findService(info, svc.typ), "GetEpsilon", "E"); v == nil || v.Value != "ok" {
		t.Errorf("valeur : %+v", v)
	}
}

// Un SCPD mal formé est écarté en entier plutôt qu'interprété : ici la balise
// manquante cacherait un argument d'entrée à une analyse trop tolérante.
func TestMalformedSCPD(t *testing.T) {
	const scpd = `<scpd><actionList>
<action><name>GetFoo</name><argumentList><argument><name>X</name><direction>in</direction></argumentList></action>
<action><name>GetBar</name></action>
</actionList></scpd>`
	svc := &fakeService{typ: "urn:acme-com:service:WANBroken:1", path: "broken", scpd: scpd}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{svc}))
	info := read(t, f, Options{})
	if s := findService(info, svc.typ); s == nil || len(s.Actions) != 0 || len(s.Values) != 0 {
		t.Errorf("service au SCPD mal formé : %+v", s)
	}
	if len(f.called(true)) != 0 || !hasError(info, "WANBroken:1 : SCPD illisible (XML mal formé)") {
		t.Errorf("appels %q, erreurs %q", f.called(true), info.Errors)
	}
}

// Toute URL qui ne désigne pas l'adresse interrogée est ignorée et signalée.
func TestForeignURLs(t *testing.T) {
	other := otherHost(t)
	get := scpdXML(act{name: "GetFoo", out: []string{"Foo"}})
	a := &fakeService{typ: "urn:acme-com:service:WANA:1", path: "a", scpd: get, ctlURL: other + "/ctl/a"}
	b := &fakeService{typ: "urn:acme-com:service:WANB:1", path: "b", scpd: get, scpdURL: other + "/scpd/b.xml",
		replies: map[string]reply{}}
	c := &fakeService{typ: "urn:acme-com:service:WANC:1", path: "c", scpd: get}
	d := &fakeService{typ: "urn:acme-com:service:WAND:1", path: "d", scpd: get}
	e := &fakeService{typ: "urn:acme-com:service:WANE:1", path: "e", scpd: get, ctlURL: "ftp://127.0.0.1/ctl/e"}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{a, b, c, d, e, ipService("203.0.113.7", "Connected")}))
	port := f.srv.Listener.Addr().String()[len("127.0.0.1:"):]
	c.ctlURL = "http://localhost:" + port + "/ctl/c"         // même machine, mais par un nom
	d.ctlURL = "http://admin:x@127.0.0.1:" + port + "/ctl/d" // identifiants dans l'URL
	f.urlBase = other + "/"                                  // URLBase étrangère : ignorée

	info, err := Read(context.Background(), lo, []string{other + "/rootDesc.xml", "http://routeur.lan/desc.xml", f.desc()}, Options{})
	if err != nil || info == nil {
		t.Fatalf("Read : %v %v", info, err)
	}
	// Le service sain, aux URL relatives, est lu malgré l'URLBase étrangère.
	if info.ExternalIP != "203.0.113.7" {
		t.Errorf("ExternalIP = %q", info.ExternalIP)
	}
	for _, c := range f.called(true) {
		if !strings.HasPrefix(c, "WANIPConnection#") {
			t.Errorf("appel sur un service à URL étrangère : %s", c)
		}
	}
	for _, part := range []string{
		"description ignorée, elle ne désigne pas 127.0.0.1 : " + other,
		"description ignorée, elle ne désigne pas 127.0.0.1 : http://routeur.lan",
		"URLBase ignorée",
		"WANA:1 : URL de contrôle ignorée, elle désigne un autre hôte (127.0.0.2",
		"WANB:1 : URL SCPD ignorée",
		"WANC:1 : URL de contrôle ignorée, elle désigne un autre hôte (localhost",
		"WAND:1 : URL de contrôle ignorée",
		"WANE:1 : URL de contrôle ignorée",
	} {
		if !hasError(info, part) {
			t.Errorf("signalement attendu absent (%q) dans %q", part, info.Errors)
		}
	}
	if s := findService(info, b.typ); s == nil || len(s.Actions) != 0 || len(s.Values) != 0 {
		t.Errorf("service au SCPD étranger : %+v", s)
	}
}

// Le client lui-même refuse un hôte étranger, quelle que soit l'URL fournie.
func TestClientPinning(t *testing.T) {
	other := otherHost(t)
	c := newClient(mustAddr(t, lo), time.Second)
	defer c.close()
	for _, raw := range []string{other + "/x", "http://localhost/x", "http://[::1]/x", "http://127.1/x", "http://2130706433/x", "http://127.0.0.1.nip.io/x", "file:///etc/passwd", "http://127.0.0.1@127.0.0.2/x"} {
		u, err := url.Parse(raw)
		if err != nil {
			continue
		}
		if c.pinned(u) {
			t.Errorf("%s accepté à tort", raw)
		}
		if _, _, err := c.do(context.Background(), http.MethodGet, u, nil, nil, 1024); err != errForeignHost {
			t.Errorf("%s : erreur %v, refus attendu", raw, err)
		}
	}
	// Seconde barrière : la connexion refuse toute autre adresse.
	if _, err := c.tr.DialContext(context.Background(), "tcp", strings.TrimPrefix(other, "http://")); err != errForeignHost {
		t.Errorf("connexion vers un autre hôte : %v", err)
	}
	for _, raw := range []string{"http://127.0.0.1/x", "https://127.0.0.1:8443/x", "HTTP://127.0.0.1:1/", "http://[::ffff:127.0.0.1]:80/x"} {
		if u, err := url.Parse(raw); err != nil || !c.pinned(u) {
			t.Errorf("%s refusé à tort (%v)", raw, err)
		}
	}
}

func mustAddr(t *testing.T, ip string) netip.Addr {
	t.Helper()
	a, err := parseAddr(ip)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// Aucune redirection HTTP n'est suivie : ni pour la description, ni pour un
// SCPD, ni pour un appel SOAP.
func TestRedirects(t *testing.T) {
	var followed atomic.Int32
	target := func(w http.ResponseWriter, r *http.Request) {
		followed.Add(1)
		t.Errorf("redirection suivie : %s %s", r.Method, r.URL.Path)
	}
	redirect := func(code int, to string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, to, code) }
	}
	moved := &fakeService{typ: "urn:acme-com:service:WANMoved:1", path: "moved"}
	ctl := &fakeService{typ: "urn:acme-com:service:WANCtl:1", path: "redir", scpd: scpdXML(act{name: "GetFoo", out: []string{"Foo"}})}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{moved, ctl, ipService("203.0.113.7", "Connected")}))
	other := otherHost(t)
	f.extra["/old.xml"] = redirect(http.StatusFound, "/rootDesc.xml")
	f.extra["/away.xml"] = redirect(http.StatusMovedPermanently, other+"/rootDesc.xml")
	f.extra["/scpd/moved.xml"] = redirect(http.StatusMovedPermanently, "/scpd/real.xml")
	f.extra["/scpd/real.xml"] = target
	f.extra["/ctl/redir"] = redirect(http.StatusTemporaryRedirect, "/ctl/real")
	f.extra["/ctl/real"] = target

	// Description redirigée : rien n'est lu.
	before := f.requestCount()
	info, err := Read(context.Background(), lo, []string{f.srv.URL + "/old.xml", f.srv.URL + "/away.xml"}, Options{})
	if info != nil || err != nil {
		t.Errorf("description redirigée : %+v, %v", info, err)
	}
	if n := f.requestCount() - before; n != 2 {
		t.Errorf("%d requêtes pour deux descriptions redirigées, 2 attendues", n)
	}

	info = read(t, f, Options{})
	if info.ExternalIP != "203.0.113.7" {
		t.Errorf("ExternalIP = %q", info.ExternalIP)
	}
	if !hasError(info, "WANMoved:1 : SCPD illisible (redirection non suivie (HTTP 301))") || !hasError(info, "WANCtl:1 GetFoo : redirection non suivie (HTTP 307)") {
		t.Errorf("erreurs : %q", info.Errors)
	}
	if followed.Load() != 0 {
		t.Error("une redirection a été suivie")
	}
}

// Corps démesurés : refusés, sans être lus au-delà de la borne.
func TestHugeBodies(t *testing.T) {
	ip := ipService("203.0.113.7", "Connected")
	ip.replies["GetExternalIPAddress"] = reply{kv: []string{"NewExternalIPAddress", strings.Repeat("9", maxSOAPBytes+1)}}
	big := &fakeService{typ: "urn:acme-com:service:WANBig:1", path: "big",
		scpd:    scpdXML(act{name: "GetFoo", out: []string{"Foo"}}) + "<!--" + strings.Repeat("x", maxDescBytes) + "-->",
		replies: map[string]reply{}}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{big, ip}))

	var streamed atomic.Int64
	f.extra["/huge.xml"] = func(w http.ResponseWriter, r *http.Request) {
		// Description valide, mais gonflée au-delà de la borne.
		io.WriteString(w, strings.Replace(f.descXML(), "<device>", "<!--"+strings.Repeat("x", maxDescBytes)+"--><device>", 1))
	}
	f.extra["/endless.xml"] = func(w http.ResponseWriter, r *http.Request) {
		// Flux sans fin ni longueur annoncée.
		chunk := []byte(strings.Repeat("<a>remplissage</a>", 512))
		io.WriteString(w, "<root>")
		for streamed.Load() < 64<<20 {
			n, err := w.Write(chunk)
			streamed.Add(int64(n))
			if err != nil {
				return
			}
		}
	}

	for _, path := range []string{"/huge.xml", "/endless.xml"} {
		start := time.Now()
		info, err := Read(context.Background(), lo, []string{f.srv.URL + path}, Options{})
		if info != nil || err != nil {
			t.Errorf("%s : %+v, %v ; refus attendu", path, info, err)
		}
		if d := time.Since(start); d > 5*time.Second {
			t.Errorf("%s : %v pour refuser", path, d)
		}
	}
	if n := streamed.Load(); n > 16<<20 {
		t.Errorf("%d octets émis avant l'arrêt de la lecture", n)
	}

	info := read(t, f, Options{})
	if info.ExternalIP != "" || info.ConnectionStatus != "Connected" {
		t.Errorf("réponse SOAP démesurée : ExternalIP=%q Status=%q", info.ExternalIP, info.ConnectionStatus)
	}
	if !hasError(info, "GetExternalIPAddress : réponse trop volumineuse") || !hasError(info, "WANBig:1 : SCPD illisible (réponse trop volumineuse)") {
		t.Errorf("erreurs : %q", info.Errors)
	}
	if len(f.called(false)) == 0 || contains(f.called(false), "WANBig#GetFoo") {
		t.Errorf("appels : %q", f.called(false))
	}
}

// Bornes : 32 services, 80 appels, 40 valeurs par action, 512 caractères par
// valeur, valeurs assainies.
func TestLimits(t *testing.T) {
	var many []act
	replies := map[string]reply{}
	for i := 0; i < 100; i++ {
		name := fmt.Sprintf("GetV%03d", i)
		many = append(many, act{name: name, out: []string{"V"}})
		replies[name] = reply{kv: []string{"V", "x"}}
	}
	var wide []string
	for i := 0; i < 60; i++ {
		wide = append(wide, fmt.Sprintf("Arg%02d", i), "v")
	}
	many[0].out = nil
	replies["GetV000"] = reply{kv: wide}
	replies["GetV001"] = reply{kv: []string{"Long", strings.Repeat("é", 2000), "Sale", "a\x01b\tc\u202ed  e\x00", "Octets", "caf\xe9\xff!"}}
	bulk := &fakeService{typ: "urn:acme-com:service:WANBulk:1", path: "bulk", scpd: scpdXML(many...), replies: replies}

	// 40 services constructeur avant le service de connexion : celui-ci doit
	// passer en tête et rester dans les 32 lus.
	svcs := []*fakeService{bulk}
	for i := 0; i < 40; i++ {
		svcs = append(svcs, &fakeService{typ: fmt.Sprintf("urn:acme-com:service:WANPad%d:1", i), path: fmt.Sprintf("pad%d", i),
			scpd: scpdXML(act{name: "SetFoo", in: []string{"Foo"}}), replies: map[string]reply{}})
	}
	svcs = append(svcs, ipService("203.0.113.7", "Connected"))
	f := newFakeRouter(t, igdTree(nil, nil, svcs))
	info := read(t, f, Options{})

	if len(info.Services) != maxServices || info.Services[0].Type != typIP {
		t.Errorf("%d services rendus, premier %q", len(info.Services), info.Services[0].Type)
	}
	if !hasError(info, "42 services annoncés, 32 lus au plus") {
		t.Errorf("erreurs : %q", info.Errors)
	}
	if n := len(f.called(false)); n != maxCalls {
		t.Errorf("%d appels de lecture, %d attendus", n, maxCalls)
	}
	if !hasError(info, "au plus 80 appels de lecture") {
		t.Errorf("erreurs : %q", info.Errors)
	}
	if info.ExternalIP != "203.0.113.7" {
		t.Errorf("ExternalIP = %q", info.ExternalIP)
	}

	svc := findService(info, bulk.typ)
	n := 0
	for _, v := range svc.Values {
		if v.Action == "GetV000" {
			n++
		}
	}
	if n != maxValues {
		t.Errorf("%d valeurs gardées pour une action, %d attendues", n, maxValues)
	}
	if v := findValue(svc, "GetV001", "Long"); v == nil || utf8.RuneCountInString(v.Value) != maxValueRunes {
		t.Errorf("valeur longue : %d caractères", utf8.RuneCountInString(v.Value))
	}
	if v := findValue(svc, "GetV001", "Sale"); v == nil || v.Value != "a b cd e" {
		t.Errorf("valeur à caractères de contrôle : %q", v.Value)
	}
	if v := findValue(svc, "GetV001", "Octets"); v == nil || !utf8.ValidString(v.Value) || !strings.HasPrefix(v.Value, "caf") {
		t.Errorf("valeur à octets invalides : %q", v.Value)
	}
}

// La liste des redirections est bornée par MaxMappings ; une passerelle qui
// répète la même entrée n'est pas lue sans fin.
func TestMaxMappings(t *testing.T) {
	ip := ipService("203.0.113.7", "Connected")
	ip.replies[mappingAction] = reply{fn: func(body string) reply {
		i := 0
		fmt.Sscan(indexRE.FindStringSubmatch(body)[1], &i)
		return reply{kv: mapping("TCP", 1000+i, "192.168.1.9", 80, "")}
	}}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{ip}))
	info := read(t, f, Options{MaxMappings: 5})
	if len(info.PortMappings) != 5 || !info.PortMappingsTruncated {
		t.Errorf("%d redirections, tronquées=%v", len(info.PortMappings), info.PortMappingsTruncated)
	}
	if n := f.count("WANIPConnection#" + mappingAction); n != 5 {
		t.Errorf("%d lectures, 5 attendues", n)
	}

	ip2 := ipService("203.0.113.7", "Connected")
	ip2.replies[mappingAction] = reply{kv: mapping("TCP", 80, "192.168.1.9", 80, "toujours la même")}
	f2 := newFakeRouter(t, igdTree(nil, nil, []*fakeService{ip2}))
	info = read(t, f2, Options{})
	if len(info.PortMappings) != 1 || info.PortMappingsTruncated {
		t.Errorf("entrée répétée : %d redirections, tronquées=%v", len(info.PortMappings), info.PortMappingsTruncated)
	}
	if n := f2.count("WANIPConnection#" + mappingAction); n != 2 {
		t.Errorf("%d lectures d'une entrée répétée, 2 attendues", n)
	}
}

// Budget total : la lecture s'arrête et rend ce qu'elle a.
func TestBudget(t *testing.T) {
	var acts []act
	replies := map[string]reply{}
	for i := 0; i < 20; i++ {
		name := fmt.Sprintf("GetV%02d", i)
		acts = append(acts, act{name: name, out: []string{"V"}})
		replies[name] = reply{kv: []string{"V", "x"}}
	}
	slow := &fakeService{typ: "urn:acme-com:service:WANSlow:1", path: "slow", scpd: scpdXML(acts...), replies: replies}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{slow}))
	f.delay = 100 * time.Millisecond

	start := time.Now()
	info := read(t, f, Options{Budget: 450 * time.Millisecond, Timeout: 2 * time.Second})
	if d := time.Since(start); d > 1500*time.Millisecond {
		t.Errorf("lecture de %v pour un budget de 450 ms", d)
	}
	n := len(findService(info, slow.typ).Values)
	if n == 0 || n >= 20 {
		t.Errorf("%d valeurs lues, un résultat partiel était attendu", n)
	}
	if !hasError(info, "budget de temps épuisé") {
		t.Errorf("erreurs : %q", info.Errors)
	}
}

// Délai par requête : un service qui ne répond pas est abandonné après deux
// échecs, les autres sont lus.
func TestRequestTimeout(t *testing.T) {
	dead := &fakeService{typ: "urn:acme-com:service:WANDead:1", path: "dead",
		scpd: scpdXML(act{name: "GetA"}, act{name: "GetB"}, act{name: "GetC"}, act{name: "GetD"})}
	mute := &fakeService{typ: "urn:acme-com:service:WANMute:1", path: "mute"}
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{dead, mute, ipService("203.0.113.7", "Connected")}))
	var hits atomic.Int32
	hang := func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.Copy(io.Discard, r.Body) // corps lu : le serveur voit alors la coupure du client
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}
	f.extra["/ctl/dead"] = hang
	f.extra["/scpd/mute.xml"] = hang

	start := time.Now()
	info := read(t, f, Options{Timeout: 150 * time.Millisecond, Budget: 5 * time.Second})
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("lecture de %v", d)
	}
	if hits.Load() != 3 {
		t.Errorf("%d requêtes vers les URL muettes, 3 attendues (2 appels puis abandon, 1 SCPD)", hits.Load())
	}
	if info.ExternalIP != "203.0.113.7" {
		t.Errorf("ExternalIP = %q", info.ExternalIP)
	}
	if !hasError(info, "WANDead:1 : service abandonné après 2 échecs") || !hasError(info, "WANMute:1 : SCPD illisible (délai dépassé)") {
		t.Errorf("erreurs : %q", info.Errors)
	}
}

// Service protégé par mot de passe (TR-064...) : un seul appel, sans
// identifiant, puis on n'insiste pas.
func TestAuthRequired(t *testing.T) {
	const typ = "urn:dslforum-org:service:WANIPConnection:1"
	replies := map[string]reply{}
	var acts []act
	for _, name := range []string{"GetInfo", "GetExternalIPAddress", "GetStatusInfo", "GetNATRSIPStatus", "X_GetDNSServers"} {
		acts = append(acts, act{name: name, out: []string{"NewValue"}})
		replies[name] = reply{status: http.StatusUnauthorized, raw: "<html>401</html>"}
	}
	replies[mappingAction] = reply{status: http.StatusUnauthorized, raw: "<html>401</html>"}
	acts = append(acts, act{name: mappingAction, in: []string{"NewPortMappingIndex"}})
	tr64 := &fakeService{typ: typ, path: "tr64", scpd: scpdXML(acts...), replies: replies}
	f := newFakeRouter(t, &fakeDevice{typ: "urn:dslforum-org:device:InternetGatewayDevice:1", services: []*fakeService{tr64}})
	f.extra["/ctl/tr64"] = func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("identifiants envoyés : %q", r.Header.Get("Authorization"))
		}
		f.control(w, r, tr64)
	}
	info := read(t, f, Options{})
	if got := f.called(false); len(got) != 1 {
		t.Errorf("appels à un service protégé : %q, un seul attendu", got)
	}
	if n := f.count("WANIPConnection#" + mappingAction); n != 1 {
		t.Errorf("%d lectures de redirections sur un service protégé, 1 attendue", n)
	}
	if !hasError(info, "authentification exigée (HTTP 401)") || !hasError(info, "WANIPConnection:1 : service protégé, non lu") {
		t.Errorf("erreurs : %q", info.Errors)
	}
	if s := findService(info, typ); s == nil || len(s.Actions) != 6 || len(s.Values) != 0 || info.ExternalIP != "" {
		t.Errorf("service protégé : %+v", s)
	}
}

// Annulation : la lecture rend la main aussitôt.
func TestCancel(t *testing.T) {
	ip := ipService("203.0.113.7", "Connected")
	f := newFakeRouter(t, igdTree(nil, nil, []*fakeService{ip}))
	started := make(chan struct{}, 8)
	f.extra["/ctl/ipconn"] = func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		started <- struct{}{}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-started
		cancel()
	}()
	start := time.Now()
	info, err := Read(ctx, lo, []string{f.desc()}, Options{})
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("retour %v après l'annulation", d)
	}
	if err != nil || info == nil || !hasError(info, "lecture interrompue") {
		t.Errorf("résultat partiel attendu : %+v, %v", info, err)
	}

	// Contexte déjà annulé : rien n'est émis.
	before := f.requestCount()
	if info, err := Read(ctx, lo, []string{f.desc()}, Options{}); info != nil || err != context.Canceled {
		t.Errorf("contexte annulé : %+v, %v", info, err)
	}
	if f.requestCount() != before {
		t.Error("une requête est partie malgré l'annulation")
	}
}

// Un équipement UPnP qui n'est pas une passerelle n'est pas interrogé.
func TestNotGateway(t *testing.T) {
	cds := &fakeService{typ: "urn:schemas-upnp-org:service:ContentDirectory:1", path: "cds",
		scpd: scpdXML(act{name: "GetSystemUpdateID", out: []string{"Id"}})}
	f := newFakeRouter(t, &fakeDevice{typ: "urn:schemas-upnp-org:device:MediaServer:1", services: []*fakeService{cds}})
	info, err := Read(context.Background(), lo, []string{f.desc()}, Options{})
	if info != nil || err != nil {
		t.Errorf("serveur multimédia : %+v, %v", info, err)
	}
	if n := f.requestCount(); n != 1 {
		t.Errorf("%d requêtes, seule la description devait être lue", n)
	}

	for _, locs := range [][]string{nil, {""}, {"http://127.0.0.1:1/absent.xml"}} {
		if info, err := Read(context.Background(), lo, locs, Options{Timeout: time.Second}); info != nil || err != nil {
			t.Errorf("%q : %+v, %v", locs, info, err)
		}
	}
	if _, err := Read(context.Background(), "routeur.lan", []string{f.desc()}, Options{}); err == nil {
		t.Error("une adresse invalide doit être refusée")
	}
}

// HTTPS vers l'adresse interrogée est accepté (certificat autosigné).
func TestHTTPS(t *testing.T) {
	f := &fakeRouter{t: t, root: igdTree(nil, nil, []*fakeService{ipService("203.0.113.7", "Connected")}), extra: map[string]http.HandlerFunc{}}
	f.srv = httptest.NewTLSServer(f)
	t.Cleanup(f.srv.Close)
	if !strings.HasPrefix(f.desc(), "https://127.0.0.1:") {
		t.Fatalf("URL de test inattendue : %s", f.desc())
	}
	if info := read(t, f, Options{}); info.ExternalIP != "203.0.113.7" || len(info.Errors) != 0 {
		t.Errorf("HTTPS : %+v", info)
	}
}

// Passerelle IGDv2 : pare-feu IPv6, DNS, AddAnyPortMapping, préfixes SOAP
// inhabituels et encodage Latin-1.
func TestIGDv2Quirks(t *testing.T) {
	const typIP2 = "urn:schemas-upnp-org:service:WANIPConnection:2"
	ip := &fakeService{typ: typIP2, path: "ipconn",
		scpd: scpdXML(
			act{name: "GetExternalIPAddress", out: []string{"NewExternalIPAddress"}},
			act{name: "GetStatusInfo", out: []string{"NewConnectionStatus", "NewLastConnectionError", "NewUptime"}},
			act{name: "AddAnyPortMapping", in: []string{"NewRemoteHost"}, out: []string{"NewReservedPort"}},
			act{name: "GetListOfPortMappings", in: []string{"NewStartPort"}, out: []string{"NewPortListing"}},
			act{name: "X_GetProvider", out: []string{"NewProvider"}},
		),
		replies: map[string]reply{
			// Préfixes en majuscules, espace de noms inattendu, éléments en casse libre.
			"GetExternalIPAddress": {raw: `<?xml version="1.0"?><SOAP-ENV:Envelope xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:BODY><m:GetExternalIPAddressResponse xmlns:m="` + typIP2 + `"><NewExternalIPAddress>2001:db8::1</NewExternalIPAddress></m:GetExternalIPAddressResponse></SOAP-ENV:BODY></SOAP-ENV:Envelope>` + "\x00\x00reste"},
			"GetStatusInfo":        {raw: `<Envelope><Body><GetStatusInfoResponse><NewConnectionStatus>Connected</NewConnectionStatus><NewLastConnectionError>error_none</NewLastConnectionError><NewUptime>-5</NewUptime></GetStatusInfoResponse></Body></Envelope>`},
			// Latin-1 déclaré, et une entité externe qui ne doit pas être résolue.
			"X_GetProvider": {raw: "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><!DOCTYPE x [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:X_GetProviderResponse xmlns:u=\"" + typIP2 + "\"><NewProvider>Soci\xe9t\xe9 &amp; Cie &xxe;</NewProvider></u:X_GetProviderResponse></s:Body></s:Envelope>"},
		},
	}
	fw := &fakeService{typ: "urn:schemas-upnp-org:service:WANIPv6FirewallControl:1", path: "fw",
		scpd: scpdXML(
			act{name: "GetFirewallStatus", out: []string{"FirewallEnabled", "InboundPinholeAllowed"}},
			act{name: "AddPinhole", in: []string{"RemoteHost"}, out: []string{"UniqueID"}},
			act{name: "DeletePinhole", in: []string{"UniqueID"}},
		),
		replies: map[string]reply{"GetFirewallStatus": {kv: []string{"FirewallEnabled", "1", "InboundPinholeAllowed", "0"}}},
	}
	lan := &fakeService{typ: "urn:schemas-upnp-org:service:LANHostConfigManagement:1", path: "lan",
		scpd: scpdXML(
			act{name: "GetDNSServers", out: []string{"NewDNSServers"}},
			act{name: "SetDNSServer", in: []string{"NewDNSServers"}},
			act{name: "DeleteDNSServer", in: []string{"NewDNSServers"}},
			act{name: "GetSubnetMask", out: []string{"NewSubnetMask"}},
		),
		replies: map[string]reply{
			"GetDNSServers": {kv: []string{"NewDNSServers", "192.168.1.1, 9.9.9.9,pas-une-adresse"}},
			"GetSubnetMask": {kv: []string{"NewSubnetMask", "255.255.255.0"}},
		},
	}
	root := &fakeDevice{typ: "urn:schemas-upnp-org:device:InternetGatewayDevice:2", services: []*fakeService{lan},
		devices: []*fakeDevice{{typ: "urn:schemas-upnp-org:device:WANDevice:2", devices: []*fakeDevice{{
			typ: "urn:schemas-upnp-org:device:WANConnectionDevice:2", services: []*fakeService{ip, fw}}}}}}
	f := newFakeRouter(t, root)
	info := read(t, f, Options{})

	if info.ExternalIP != "2001:db8::1" || info.ConnectionStatus != "Connected" || info.LastError != "" || info.UptimeSeconds != 0 {
		t.Errorf("connexion : %+v", info)
	}
	if !info.AllowsPortMapping {
		t.Error("AddAnyPortMapping devait suffire à AllowsPortMapping")
	}
	if info.FirewallEnabled == nil || !*info.FirewallEnabled || info.InboundPinholeAllowed == nil || *info.InboundPinholeAllowed {
		t.Errorf("pare-feu : %v %v", info.FirewallEnabled, info.InboundPinholeAllowed)
	}
	if !reflect.DeepEqual(info.DNSServers, []string{"192.168.1.1", "9.9.9.9"}) {
		t.Errorf("DNS : %q", info.DNSServers)
	}
	v := findValue(findService(info, typIP2), "X_GetProvider", "NewProvider")
	if v == nil || !strings.HasPrefix(v.Value, "Société & Cie") || strings.Contains(v.Value, "root:") {
		t.Errorf("Latin-1 / entité externe : %+v", v)
	}
	if len(info.PortMappings) != 0 || f.count("WANIPConnection#"+mappingAction) != 0 {
		t.Error("la liste des redirections ne devait pas être demandée : action non déclarée")
	}
	if len(info.Errors) != 0 {
		t.Errorf("erreurs : %q", info.Errors)
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
