package discovery

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// SSDP (découverte UPnP) : recherche M-SEARCH en multicast, écoute des
// annonces NOTIFY, puis lecture de la description XML de chaque équipement.

var (
	ssdpDst          = &net.UDPAddr{IP: net.IPv4(239, 255, 255, 250), Port: 1900}
	ssdpSharedListen = true // écoute des NOTIFY sur 1900 (désactivée dans les tests)
)

const (
	upnpFetchTimeout = 2500 * time.Millisecond
	upnpMaxBody      = 512 << 10
	upnpMaxFetches   = 8 // lectures de description simultanées
	ssdpMaxDevices   = 2000
)

func init() {
	register(&protocol{
		info:     ProtocolInfo{ID: "ssdp", Name: "SSDP / UPnP", Transport: "multicast"},
		order:    20,
		discover: ssdpDiscover,
	})
}

func ssdpSearch(st string, mx int) []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: " + string(rune('0'+mx)) + "\r\n" +
		"ST: " + st + "\r\n" +
		"USER-AGENT: Lanterne/1.0 UPnP/1.1\r\n\r\n")
}

func ssdpDiscover(ctx context.Context, s *session) error {
	conn, err := s.openSocket(ctx, 0, false)
	if err != nil {
		return err
	}
	defer conn.Close()

	st := newSSDPState(ctx, s)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.recoverPanic("ssdp")
		readLoop(ctx, conn, st.handle)
	}()
	if ssdpSharedListen {
		if shared, err := s.openGroupListener(ctx, ssdpDst.Port, ssdpDst.IP); err != nil {
			s.logf("ssdp : écoute des annonces sur %d impossible (%v), réponses aux recherches seulement", ssdpDst.Port, err)
		} else {
			defer shared.Close()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer s.recoverPanic("ssdp")
				readLoop(ctx, shared, st.handle)
			}()
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(300 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				st.flush()
			}
		}
	}()

	s.repeat(ctx, func() {
		sendAll(conn, ssdpSearch("ssdp:all", 1), ssdpDst)
		sendAll(conn, ssdpSearch("upnp:rootdevice", 1), ssdpDst)
	})
	wg.Wait()
	st.fetches.Wait()
	st.flush()
	return nil
}

// ssdpState regroupe les équipements entendus pendant une session.
type ssdpState struct {
	ctx     context.Context
	s       *session
	client  *http.Client
	sem     chan struct{}
	fetches sync.WaitGroup

	mu      sync.Mutex
	devs    map[string]*ssdpDevice // clé : ip|location, à défaut ip|uuid
	clients map[string]bool        // IP des clients M-SEARCH déjà signalés
}

type ssdpDevice struct {
	ip      string
	dev     model.UPnPDevice
	fetched bool // description demandée
	dirty   bool
}

func newSSDPState(ctx context.Context, s *session) *ssdpState {
	dialer := &net.Dialer{Timeout: upnpFetchTimeout}
	if s.opts.LocalIP != nil {
		dialer.LocalAddr = &net.TCPAddr{IP: s.opts.LocalIP}
	}
	return &ssdpState{
		ctx: ctx,
		s:   s,
		sem: make(chan struct{}, upnpMaxFetches),
		client: &http.Client{
			Timeout: upnpFetchTimeout,
			Transport: &http.Transport{
				Proxy:               nil, // équipements du réseau local : jamais de proxy
				DialContext:         dialer.DialContext,
				DisableKeepAlives:   true,
				TLSHandshakeTimeout: upnpFetchTimeout,
				// Les équipements présentent des certificats auto-signés ; on ne
				// lit ici qu'un descriptif public.
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		devs:    map[string]*ssdpDevice{},
		clients: map[string]bool{},
	}
}

// handle traite un datagramme SSDP (réponse, annonce ou recherche d'un tiers).
func (st *ssdpState) handle(data []byte, src *net.UDPAddr) {
	ip := ipv4String(src.IP)
	if ip == "" {
		return
	}
	kind, hdr := parseSSDP(data)
	switch kind {
	case ssdpSearchMsg:
		st.handleClient(ip, hdr)
		return
	case ssdpNotify:
		if strings.EqualFold(hdr["nts"], "ssdp:byebye") {
			return
		}
	case ssdpResponse:
	default:
		return
	}
	target := hdr["st"]
	if target == "" {
		target = hdr["nt"]
	}
	usn, location := hdr["usn"], hdr["location"]
	// Un document de description = un équipement racine : ses équipements
	// imbriqués (UUID différents, même LOCATION) sont regroupés avec lui.
	key := location
	if key == "" {
		key = usnUUID(usn)
	}
	if key == "" {
		key = hdr["server"]
	}
	key = ip + "|" + key

	st.mu.Lock()
	if len(st.devs) > ssdpMaxDevices {
		st.devs = map[string]*ssdpDevice{}
	}
	d := st.devs[key]
	if d == nil {
		d = &ssdpDevice{ip: ip, dirty: true}
		st.devs[key] = d
	}
	if d.dev.Location == "" && location != "" {
		d.dev.Location = location
		d.dirty = true
	}
	if d.dev.Server == "" && hdr["server"] != "" {
		d.dev.Server = hdr["server"]
		d.dirty = true
	}
	if d.dev.USN == "" && usn != "" {
		d.dev.USN = usn
		d.dirty = true
	}
	if before := len(d.dev.ST); target != "" {
		d.dev.ST = appendUnique(d.dev.ST, 40, target)
		if len(d.dev.ST) != before {
			d.dirty = true
		}
	}
	fetch := !d.fetched && d.dev.Location != ""
	if fetch {
		d.fetched = true
	}
	loc := d.dev.Location
	st.mu.Unlock()

	if fetch {
		st.fetches.Add(1)
		go func() {
			defer st.fetches.Done()
			defer st.s.recoverPanic("ssdp")
			st.fetchDescription(d, ip, loc)
		}()
	}
}

// handleClient signale une fois par session un hôte qui émet des recherches
// SSDP : il existe, et son USER-AGENT renseigne sur son système.
func (st *ssdpState) handleClient(ip string, hdr map[string]string) {
	if st.s.opts.LocalIP != nil && st.s.opts.LocalIP.String() == ip {
		return // nos propres recherches, renvoyées par la boucle multicast
	}
	ua := hdr["user-agent"]
	st.mu.Lock()
	seen := st.clients[ip]
	if len(st.clients) < ssdpMaxDevices {
		st.clients[ip] = true
	}
	st.mu.Unlock()
	if seen {
		return
	}
	detail := map[string]string{}
	if ua != "" {
		detail["userAgent"] = ua
	}
	if hdr["st"] != "" {
		detail["st"] = hdr["st"]
	}
	summary := "M-SEARCH"
	if ua != "" {
		summary += " " + ua
	}
	st.s.emit(Finding{
		Protocol: "ssdp",
		IP:       ip,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("ssdp")
			if ua != "" {
				upsertAnnouncement(d, model.VendorDiscovery{Protocol: "ssdp-client", Fields: map[string]string{"userAgent": ua}})
			}
		},
	})
}

// fetchDescription lit le document de description UPnP, uniquement s'il est
// servi par l'équipement lui-même.
func (st *ssdpState) fetchDescription(d *ssdpDevice, ip, location string) {
	select {
	case st.sem <- struct{}{}:
		defer func() { <-st.sem }()
	case <-st.ctx.Done():
		return
	}
	u, err := url.Parse(location)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return
	}
	if host := net.ParseIP(u.Hostname()); host == nil || host.String() != ip {
		return // jamais de requête vers une adresse tierce dictée par le réseau
	}
	req, err := http.NewRequestWithContext(st.ctx, http.MethodGet, location, nil)
	if err != nil {
		return
	}
	req.Header.Set("User-Agent", "Lanterne/1.0 UPnP/1.1")
	resp, err := st.client.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, upnpMaxBody))
	if err != nil && len(body) == 0 {
		return
	}
	desc, ok := parseUPnPDescription(body, u)
	if !ok {
		return
	}
	st.mu.Lock()
	desc.Location, desc.Server, desc.USN, desc.ST = d.dev.Location, d.dev.Server, d.dev.USN, d.dev.ST
	d.dev = desc
	d.dirty = true
	st.mu.Unlock()
}

// flush émet les équipements modifiés depuis le dernier appel.
func (st *ssdpState) flush() {
	var out []Finding
	st.mu.Lock()
	for _, d := range st.devs {
		if !d.dirty {
			continue
		}
		d.dirty = false
		out = append(out, ssdpFinding(d.ip, d.dev))
	}
	st.mu.Unlock()
	for _, f := range out {
		st.s.emit(f)
	}
}

// ssdpFinding construit l'observation d'un équipement UPnP.
func ssdpFinding(ip string, dev model.UPnPDevice) Finding {
	dev.ST = append([]string(nil), dev.ST...)
	dev.Services = append([]string(nil), dev.Services...)
	short := upnpShortType(dev.DeviceType)
	summary := "UPnP"
	if short != "" {
		summary += " " + short
	}
	if dev.FriendlyName != "" {
		summary += " « " + dev.FriendlyName + " »"
	}
	if hw := strings.TrimSpace(dev.Manufacturer + " " + dev.ModelName); hw != "" {
		summary += " (" + hw + ")"
	} else if dev.FriendlyName == "" && dev.Server != "" {
		summary += " " + dev.Server
	}
	detail := map[string]string{}
	for k, v := range map[string]string{
		"location": dev.Location, "server": dev.Server, "usn": dev.USN, "deviceType": dev.DeviceType,
		"friendlyName": dev.FriendlyName, "manufacturer": dev.Manufacturer, "modelName": dev.ModelName,
		"modelNumber": dev.ModelNumber, "serialNumber": dev.SerialNumber,
	} {
		if v != "" {
			detail[k] = v
		}
	}
	hardware := dev.Manufacturer != "" && !upnpIsSoftware(&dev)
	return Finding{
		Protocol: "ssdp",
		IP:       ip,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("ssdp")
			upsertUPnP(d, dev)
			d.AddName("upnp", dev.FriendlyName)
			if hardware {
				setIfEmpty(&d.Vendor, dev.Manufacturer)
				setIfEmpty(&d.Model, strings.TrimSpace(dev.ModelName))
				setIfEmpty(&d.Serial, dev.SerialNumber)
			}
		},
	}
}

// upnpSoftwareMakers : « constructeurs » UPnP qui désignent un logiciel
// (serveur multimédia, pile UPnP) et non le matériel qui l'héberge.
var upnpSoftwareMakers = []string{
	"microsoft", "plex", "xbmc", "kodi", "emby", "jellyfin", "serviio", "twonky", "packetvideo",
	"minidlna", "readymedia", "justin maggard", "bubblesoft", "videolan", "universal media server",
	"mediatomb", "gerbera", "rygel", "foobar", "illustrate", "miniupnp", "home assistant", "portable sdk",
	"allshare", "node-ssdp", "python", "asset upnp", "logitech media server", "lyrion",
}

func upnpIsSoftware(dev *model.UPnPDevice) bool {
	m := strings.ToLower(dev.Manufacturer)
	for _, s := range upnpSoftwareMakers {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// upnpShortType extrait "MediaRenderer" de
// "urn:schemas-upnp-org:device:MediaRenderer:1".
func upnpShortType(urn string) string {
	parts := strings.Split(urn, ":")
	for i, p := range parts {
		if p == "device" && i+1 < len(parts) {
			return parts[i+1]
		}
	}
	return ""
}

const (
	ssdpUnknown = iota
	ssdpResponse
	ssdpNotify
	ssdpSearchMsg
)

// parseSSDP lit la ligne de départ et les en-têtes (clés en minuscules).
func parseSSDP(data []byte) (kind int, hdr map[string]string) {
	if len(data) > 8192 {
		data = data[:8192]
	}
	lines := strings.Split(string(data), "\n")
	if len(lines) == 0 {
		return ssdpUnknown, nil
	}
	start := strings.ToUpper(strings.TrimSpace(lines[0]))
	switch {
	case strings.HasPrefix(start, "HTTP/1.") && strings.Contains(start, " 200"):
		kind = ssdpResponse
	case strings.HasPrefix(start, "NOTIFY "):
		kind = ssdpNotify
	case strings.HasPrefix(start, "M-SEARCH "):
		kind = ssdpSearchMsg
	default:
		return ssdpUnknown, nil
	}
	hdr = make(map[string]string, 8)
	for _, line := range lines[1:] {
		if len(hdr) >= 32 {
			break
		}
		i := strings.IndexByte(line, ':')
		if i <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		if _, dup := hdr[key]; dup || key == "" {
			continue
		}
		hdr[key] = cleanString(line[i+1:], 512)
	}
	return kind, hdr
}

type upnpXMLRoot struct {
	URLBase string        `xml:"URLBase"`
	Device  upnpXMLDevice `xml:"device"`
}

type upnpXMLDevice struct {
	DeviceType       string `xml:"deviceType"`
	FriendlyName     string `xml:"friendlyName"`
	Manufacturer     string `xml:"manufacturer"`
	ModelName        string `xml:"modelName"`
	ModelNumber      string `xml:"modelNumber"`
	ModelDescription string `xml:"modelDescription"`
	SerialNumber     string `xml:"serialNumber"`
	UDN              string `xml:"UDN"`
	PresentationURL  string `xml:"presentationURL"`
	Services         []struct {
		ServiceType string `xml:"serviceType"`
	} `xml:"serviceList>service"`
	Devices []upnpXMLDevice `xml:"deviceList>device"`
}

// parseUPnPDescription analyse le document de description d'un équipement.
// base sert à résoudre une presentationURL relative.
func parseUPnPDescription(body []byte, base *url.URL) (model.UPnPDevice, bool) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	dec.Strict = false
	// Les encodages déclarés autres qu'UTF-8 sont lus tels quels ; les
	// chaînes sont assainies ensuite.
	dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var root upnpXMLRoot
	if err := dec.Decode(&root); err != nil && root.Device.DeviceType == "" && root.Device.FriendlyName == "" {
		return model.UPnPDevice{}, false
	}
	x := &root.Device
	if x.DeviceType == "" && x.FriendlyName == "" && x.UDN == "" {
		return model.UPnPDevice{}, false
	}
	dev := model.UPnPDevice{
		DeviceType:       cleanString(x.DeviceType, 200),
		FriendlyName:     cleanString(x.FriendlyName, 200),
		Manufacturer:     cleanString(x.Manufacturer, 120),
		ModelName:        cleanString(x.ModelName, 120),
		ModelNumber:      cleanString(x.ModelNumber, 80),
		ModelDescription: cleanString(x.ModelDescription, 255),
		SerialNumber:     cleanString(x.SerialNumber, 80),
		UDN:              cleanString(x.UDN, 120),
	}
	if p := cleanString(x.PresentationURL, 400); p != "" {
		ref := base
		if b, err := url.Parse(strings.TrimSpace(root.URLBase)); err == nil && b.IsAbs() {
			ref = b
		}
		if pu, err := url.Parse(p); err == nil {
			if ref != nil {
				pu = ref.ResolveReference(pu)
			}
			if pu.Scheme == "http" || pu.Scheme == "https" {
				dev.PresentationURL = pu.String()
			}
		}
	}
	collectUPnPServices(x, &dev.Services, 0)
	return dev, true
}

// collectUPnPServices rassemble les types de service de l'équipement racine
// et de ses équipements imbriqués.
func collectUPnPServices(x *upnpXMLDevice, out *[]string, depth int) {
	if depth > 4 {
		return
	}
	for _, s := range x.Services {
		*out = appendUnique(*out, 40, cleanString(s.ServiceType, 200))
	}
	for i := range x.Devices {
		collectUPnPServices(&x.Devices[i], out, depth+1)
	}
}
