package discovery

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// WS-Discovery : imprimantes et scanners (WSD), caméras ONVIF, postes Windows.
// Une sonde Probe en multicast, des ProbeMatches en retour, puis lecture des
// métadonnées (WS-Transfer Get) pour obtenir nom, constructeur et modèle.

var (
	wsdDst          = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 3702}
	wsdSharedListen = true // écoute des Hello sur 3702 (désactivée dans les tests)
)

const (
	wsdFetchTimeout = 2500 * time.Millisecond
	wsdMaxBody      = 256 << 10
	wsdMaxDevices   = 2000
)

func init() {
	register(&protocol{
		info:     ProtocolInfo{ID: "wsd", Name: "WS-Discovery (WSD, ONVIF)", Transport: "multicast"},
		order:    30,
		discover: wsdDiscover,
	})
}

// newUUID génère un UUID version 4.
func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// wsdProbe construit une sonde ; types vide = tous les équipements.
func wsdProbe(types, nsDecl string) []byte {
	body := "<wsd:Probe/>"
	if types != "" {
		body = "<wsd:Probe><wsd:Types " + nsDecl + ">" + types + "</wsd:Types></wsd:Probe>"
	}
	return []byte(`<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" ` +
		`xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">` +
		`<soap:Header>` +
		`<wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To>` +
		`<wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action>` +
		`<wsa:MessageID>urn:uuid:` + newUUID() + `</wsa:MessageID>` +
		`</soap:Header><soap:Body>` + body + `</soap:Body></soap:Envelope>`)
}

func wsdDiscover(ctx context.Context, s *session) error {
	conn, err := s.openSocket(ctx, 0, false)
	if err != nil {
		return err
	}
	defer conn.Close()

	st := newWSDState(ctx, s)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.recoverPanic("wsd")
		readLoop(ctx, conn, st.handle)
	}()
	if wsdSharedListen {
		if shared, err := s.openGroupListener(ctx, wsdDst.Port, wsdDst.IP); err != nil {
			s.logf("wsd : écoute des annonces sur %d impossible (%v), réponses aux sondes seulement", wsdDst.Port, err)
		} else {
			defer shared.Close()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer s.recoverPanic("wsd")
				readLoop(ctx, shared, st.handle)
			}()
		}
	}
	s.repeat(ctx, func() {
		// Certaines caméras ONVIF et imprimantes ne répondent qu'à une sonde
		// qui nomme leur type : on envoie les trois variantes.
		sendAll(conn, wsdProbe("", ""), wsdDst)
		sendAll(conn, wsdProbe("wsdp:Device", `xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof"`), wsdDst)
		sendAll(conn, wsdProbe("dn:NetworkVideoTransmitter", `xmlns:dn="http://www.onvif.org/ver10/network/wsdl"`), wsdDst)
	})
	wg.Wait()
	st.fetches.Wait()
	return nil
}

type wsdState struct {
	ctx     context.Context
	s       *session
	client  *http.Client
	sem     chan struct{}
	fetches sync.WaitGroup

	mu   sync.Mutex
	devs map[string]*wsdDevice // clé : ip|endpoint
}

type wsdDevice struct {
	info    model.WSDInfo
	fetched bool
	lastSig string
}

func newWSDState(ctx context.Context, s *session) *wsdState {
	dialer := &net.Dialer{Timeout: wsdFetchTimeout}
	if s.opts.LocalIP != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: s.opts.LocalIP}
	}
	return &wsdState{
		ctx: ctx,
		s:   s,
		sem: make(chan struct{}, 8),
		client: &http.Client{
			Timeout: wsdFetchTimeout,
			Transport: &http.Transport{
				Proxy:             nil,
				DialContext:       dialer.DialContext,
				DisableKeepAlives: true,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		devs: map[string]*wsdDevice{},
	}
}

// handle traite un message WS-Discovery (ProbeMatches, Hello, ResolveMatches).
func (st *wsdState) handle(data []byte, src *net.UDPAddr) {
	ip := ipv4String(src.IP)
	if ip == "" {
		return
	}
	for _, m := range parseWSDMatches(data) {
		info := m.info()
		if info.EndpointRef == "" && len(info.Types) == 0 && len(info.XAddrs) == 0 {
			continue
		}
		key := ip + "|" + strings.ToLower(info.EndpointRef)
		st.mu.Lock()
		if len(st.devs) > wsdMaxDevices {
			st.devs = map[string]*wsdDevice{}
		}
		d := st.devs[key]
		if d == nil {
			d = &wsdDevice{}
			st.devs[key] = d
		}
		// Fusion dans l'état connu (un même équipement répond aux trois sondes).
		tmp := model.Device{WSD: &d.info}
		mergeWSD(&tmp, info)
		wantFetch := !d.fetched && hasString(d.info.Types, "Device") && !wsdIsONVIF(&d.info)
		var target string
		if wantFetch {
			target = wsdMetadataURL(d.info.XAddrs, ip)
			if target != "" {
				d.fetched = true
			}
		}
		endpoint := d.info.EndpointRef
		f, changed := st.findingLocked(ip, d)
		st.mu.Unlock()
		if changed {
			st.s.emit(f)
		}
		if target != "" {
			st.fetches.Add(1)
			go func() {
				defer st.fetches.Done()
				defer st.s.recoverPanic("wsd")
				st.fetchMetadata(ip, key, target, endpoint)
			}()
		}
	}
}

// findingLocked construit l'observation si l'état a changé. Verrou tenu.
func (st *wsdState) findingLocked(ip string, d *wsdDevice) (Finding, bool) {
	info := d.info
	info.Types = append([]string(nil), info.Types...)
	info.Scopes = append([]string(nil), info.Scopes...)
	info.XAddrs = append([]string(nil), info.XAddrs...)
	sig := fmt.Sprintf("%v", info)
	if sig == d.lastSig {
		return Finding{}, false
	}
	d.lastSig = sig
	return wsdFinding(ip, info), true
}

// fetchMetadata lit les métadonnées de l'équipement (WS-Transfer Get).
func (st *wsdState) fetchMetadata(ip, key, target, endpoint string) {
	select {
	case st.sem <- struct{}{}:
		defer func() { <-st.sem }()
	case <-st.ctx.Done():
		return
	}
	body := `<?xml version="1.0" encoding="utf-8"?>` +
		`<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" ` +
		`xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing">` +
		`<soap:Header>` +
		`<wsa:To>` + xmlEscape(endpoint) + `</wsa:To>` +
		`<wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</wsa:Action>` +
		`<wsa:MessageID>urn:uuid:` + newUUID() + `</wsa:MessageID>` +
		`<wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo>` +
		`</soap:Header><soap:Body/></soap:Envelope>`
	req, err := http.NewRequestWithContext(st.ctx, http.MethodPost, target, strings.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/soap+xml; charset=utf-8")
	req.Header.Set("User-Agent", "Lanterne/1.0 WSD")
	resp, err := st.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, wsdMaxBody))
	meta := parseWSDMetadata(data)
	if meta == (wsdMeta{}) {
		return
	}
	st.mu.Lock()
	d := st.devs[key]
	if d == nil {
		st.mu.Unlock()
		return
	}
	tmp := model.Device{WSD: &d.info}
	mergeWSD(&tmp, model.WSDInfo{
		FriendlyName: meta.friendlyName, Manufacturer: meta.manufacturer, ModelName: meta.modelName,
		Firmware: meta.firmware, Serial: meta.serial, Computer: meta.computer, Workgroup: meta.workgroup,
	})
	f, changed := st.findingLocked(ip, d)
	st.mu.Unlock()
	if changed {
		st.s.emit(f)
	}
}

// wsdFinding construit l'observation d'un équipement WS-Discovery.
func wsdFinding(ip string, info model.WSDInfo) Finding {
	isComputer := hasString(info.Types, "Computer")
	label := "WSD"
	switch {
	case wsdIsONVIF(&info):
		label = "ONVIF"
	case hasString(info.Types, "PrintDeviceType"):
		label = "WSD imprimante"
	case hasString(info.Types, "ScanDeviceType"):
		label = "WSD scanner"
	case isComputer:
		label = "WSD ordinateur"
	}
	summary := label
	name := info.Computer
	if name == "" && !isComputer {
		name = info.FriendlyName
	}
	if name != "" {
		summary += " « " + name + " »"
	}
	if hw := strings.TrimSpace(info.Manufacturer + " " + info.ModelName); hw != "" && !isComputer {
		summary += " (" + hw + ")"
	}
	detail := map[string]string{}
	for k, v := range map[string]string{
		"types": strings.Join(info.Types, " "), "endpoint": info.EndpointRef, "xaddrs": strings.Join(info.XAddrs, " "),
		"friendlyName": info.FriendlyName, "manufacturer": info.Manufacturer, "modelName": info.ModelName,
		"computer": info.Computer, "workgroup": info.Workgroup,
	} {
		if v != "" {
			detail[k] = v
		}
	}
	return Finding{
		Protocol: "wsd",
		IP:       ip,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("wsd")
			mergeWSD(d, info)
			d.AddName("wsd", name)
			if !isComputer {
				// Pour un poste Windows, « constructeur » et « modèle » décrivent
				// le service de publication, pas la machine.
				setIfEmpty(&d.Vendor, info.Manufacturer)
				setIfEmpty(&d.Model, info.ModelName)
				setIfEmpty(&d.Firmware, info.Firmware)
				setIfEmpty(&d.Serial, info.Serial)
			}
		},
	}
}

// wsdIsONVIF reconnaît une caméra ou un enregistreur ONVIF.
func wsdIsONVIF(info *model.WSDInfo) bool {
	if hasString(info.Types, "NetworkVideoTransmitter") || hasString(info.Types, "NetworkVideoDisplay") {
		return true
	}
	for _, sc := range info.Scopes {
		if strings.HasPrefix(strings.ToLower(sc), "onvif://") {
			return true
		}
	}
	return false
}

// wsdMetadataURL choisit l'adresse de transport à interroger : HTTP, servie
// par l'équipement lui-même.
func wsdMetadataURL(xaddrs []string, ip string) string {
	for _, x := range xaddrs {
		u, err := url.Parse(x)
		if err != nil || u.Scheme != "http" {
			continue
		}
		if host := net.ParseIP(u.Hostname()); host != nil && host.String() == ip {
			return x
		}
	}
	return ""
}

func hasString(list []string, v string) bool {
	for _, e := range list {
		if e == v {
			return true
		}
	}
	return false
}

func xmlEscape(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// wsdMatch est le contenu brut d'un ProbeMatch, Hello ou ResolveMatch.
type wsdMatch struct {
	address, types, scopes, xaddrs string
}

// info normalise un ProbeMatch en model.WSDInfo.
func (m *wsdMatch) info() model.WSDInfo {
	info := model.WSDInfo{EndpointRef: cleanString(m.address, 200)}
	for _, t := range strings.Fields(m.types) {
		if i := strings.LastIndexByte(t, ':'); i >= 0 {
			t = t[i+1:]
		}
		info.Types = appendUnique(info.Types, 24, cleanString(t, 80))
	}
	for _, sc := range strings.Fields(m.scopes) {
		sc = cleanString(sc, 200)
		info.Scopes = appendUnique(info.Scopes, 40, sc)
		// Portées ONVIF : onvif://www.onvif.org/name/..., /hardware/...
		low := strings.ToLower(sc)
		const prefix = "onvif://www.onvif.org/"
		if !strings.HasPrefix(low, prefix) {
			continue
		}
		rest := sc[len(prefix):]
		kind, val, ok := strings.Cut(rest, "/")
		if !ok || val == "" {
			continue
		}
		if dec, err := url.PathUnescape(val); err == nil {
			val = dec
		}
		val = cleanString(val, 120)
		switch strings.ToLower(kind) {
		case "name":
			setIfEmpty(&info.FriendlyName, val)
		case "hardware":
			setIfEmpty(&info.ModelName, val)
		}
	}
	for _, x := range strings.Fields(m.xaddrs) {
		if strings.HasPrefix(x, "http://") || strings.HasPrefix(x, "https://") {
			info.XAddrs = appendUnique(info.XAddrs, 16, cleanString(x, 300))
		}
	}
	return info
}

// parseWSDMatches extrait les ProbeMatch / Hello / ResolveMatch d'un message
// SOAP, sans tenir compte des préfixes d'espaces de noms.
func parseWSDMatches(data []byte) []wsdMatch {
	if len(data) > 64<<10 {
		data = data[:64<<10]
	}
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var (
		out   []wsdMatch
		cur   *wsdMatch
		stack []string
	)
	for len(out) < 32 {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > 64 {
				return out
			}
			name := t.Name.Local
			stack = append(stack, name)
			if cur == nil && (name == "ProbeMatch" || name == "Hello" || name == "ResolveMatch") {
				cur = &wsdMatch{}
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			name := t.Name.Local
			if cur != nil && (name == "ProbeMatch" || name == "Hello" || name == "ResolveMatch") {
				out = append(out, *cur)
				cur = nil
			}
		case xml.CharData:
			if cur == nil || len(stack) == 0 {
				continue
			}
			text := string(t)
			switch stack[len(stack)-1] {
			case "Address":
				if len(stack) >= 2 && stack[len(stack)-2] == "EndpointReference" {
					cur.address += strings.TrimSpace(text)
				}
			case "Types":
				cur.types += text
			case "Scopes":
				cur.scopes += text
			case "XAddrs":
				cur.xaddrs += text
			}
		}
	}
	return out
}

// wsdMeta regroupe les métadonnées utiles d'une réponse WS-Transfer Get.
type wsdMeta struct {
	friendlyName, manufacturer, modelName, firmware, serial, computer, workgroup string
}

// parseWSDMetadata lit ThisDevice / ThisModel et, pour un poste Windows, le
// nom de machine publié sous la forme "NOM/Workgroup:GROUPE" ou
// "NOM\Domain:DOMAINE".
func parseWSDMetadata(data []byte) wsdMeta {
	var m wsdMeta
	dec := xml.NewDecoder(bytes.NewReader(data))
	dec.Strict = false
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var stack []string
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if len(stack) > 64 {
				return m
			}
			stack = append(stack, t.Name.Local)
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case xml.CharData:
			if len(stack) == 0 {
				continue
			}
			text := cleanString(string(t), 200)
			if text == "" {
				continue
			}
			switch stack[len(stack)-1] {
			case "FriendlyName":
				setIfEmpty(&m.friendlyName, text)
			case "Manufacturer":
				setIfEmpty(&m.manufacturer, text)
			case "ModelName":
				setIfEmpty(&m.modelName, text)
			case "FirmwareVersion":
				setIfEmpty(&m.firmware, text)
			case "SerialNumber":
				setIfEmpty(&m.serial, text)
			case "Computer":
				if m.computer == "" {
					m.computer, m.workgroup = splitWSDComputer(text)
				}
			}
		}
	}
	return m
}

// splitWSDComputer découpe "PC-BUREAU/Workgroup:MAISON".
func splitWSDComputer(s string) (name, group string) {
	i := strings.IndexAny(s, "/\\")
	if i < 0 {
		return s, ""
	}
	name = s[:i]
	rest := s[i+1:]
	if j := strings.IndexByte(rest, ':'); j >= 0 {
		group = rest[j+1:]
	}
	return strings.TrimSpace(name), strings.TrimSpace(group)
}
