package discovery

import (
	"context"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/ipv4"

	"github.com/altzone/lanterne/internal/model"
)

// mDNS / DNS-SD (RFC 6762, RFC 6763).
//
// Les requêtes partent d'un port éphémère : au sens de la RFC ce sont des
// requêtes « unicast héritées », auxquelles les répondeurs répondent
// directement à notre port. Le bit QU est posé au premier passage (réponse
// unicast demandée) puis retiré au passage suivant pour les répondeurs qui
// comparent strictement la classe. En parallèle, un socket partagé sur 5353
// capte les annonces et les réponses envoyées en multicast.

var (
	mdnsDst          = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	mdnsPort         = 5353 // port des sondes unicast
	mdnsSharedListen = true // écoute partagée sur 5353 (désactivée dans les tests)
)

const (
	mdnsEnumName     = "_services._dns-sd._udp.local."
	mdnsMaxInstances = 4000
	mdnsMaxTypes     = 300
)

// mdnsKnownTypes : types interrogés d'emblée, sans attendre l'énumération
// (certains équipements ne répondent pas à _services._dns-sd._udp).
var mdnsKnownTypes = []string{
	"_airplay._tcp", "_raop._tcp", "_companion-link._tcp", "_device-info._tcp", "_apple-mobdev2._tcp",
	"_googlecast._tcp", "_androidtvremote2._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_amzn-wplay._tcp",
	"_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_scanner._tcp", "_uscan._tcp", "_privet._tcp",
	"_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp", "_nfs._tcp", "_ssh._tcp", "_sftp-ssh._tcp", "_rfb._tcp",
	"_http._tcp", "_https._tcp", "_workstation._tcp",
	"_hap._tcp", "_hap._udp", "_homekit._tcp", "_matter._tcp", "_matterc._udp", "_meshcop._udp",
	"_hue._tcp", "_esphomelib._tcp", "_shelly._tcp", "_miio._udp", "_ewelink._tcp", "_home-assistant._tcp", "_mqtt._tcp",
	"_axis-video._tcp", "_daap._tcp", "_plexmediasvr._tcp", "_qdiscover._tcp", "_nvstream._tcp", "_octoprint._tcp",
	"_sleep-proxy._udp", "_airport._tcp",
}

func init() {
	register(&protocol{
		info:     ProtocolInfo{ID: "mdns", Name: "mDNS / DNS-SD (Bonjour)", Transport: "multicast"},
		order:    10,
		discover: mdnsDiscover,
		probe:    mdnsProbe,
	})
}

// mdnsDiscover interroge le groupe multicast et écoute les réponses.
func mdnsDiscover(ctx context.Context, s *session) error {
	conn, err := s.openSocket(ctx, 0, false)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = ipv4.NewPacketConn(conn).SetMulticastTTL(255)

	b := newMDNSBrowser(s, "")
	b.send = func(m *dns.Msg) {
		if buf, err := m.Pack(); err == nil {
			_, _ = conn.WriteToUDP(buf, mdnsDst)
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer s.recoverPanic("mdns")
		readLoop(ctx, conn, func(data []byte, src *net.UDPAddr) { b.handlePacket(data, src.IP) })
	}()
	if mdnsSharedListen {
		if shared, err := s.openGroupListener(ctx, mdnsDst.Port, mdnsDst.IP); err != nil {
			s.logf("mdns : écoute partagée sur %d impossible (%v), réponses unicast seulement", mdnsDst.Port, err)
		} else {
			defer shared.Close()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer s.recoverPanic("mdns")
				readLoop(ctx, shared, func(data []byte, src *net.UDPAddr) { b.handlePacket(data, src.IP) })
			}()
		}
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(250 * time.Millisecond)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				b.flush(false)
			}
		}
	}()

	pass := 0
	s.repeat(ctx, func() {
		b.queryPass(pass)
		pass++
	})
	wg.Wait()
	b.flush(true)
	return nil
}

// mdnsProbe interroge directement un hôte sur son port 5353 : nom inverse et
// liste de ses services, puis détail de chaque service.
func mdnsProbe(ctx context.Context, s *session, ip net.IP) {
	conn, err := s.openSocket(ctx, 0, false)
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	dst := &net.UDPAddr{IP: ip, Port: mdnsPort}
	b := newMDNSBrowser(s, ip.String())
	b.send = func(m *dns.Msg) {
		if buf, err := m.Pack(); err == nil {
			_, _ = conn.WriteToUDP(buf, dst)
		}
	}
	if rev, err := dns.ReverseAddr(ip.String()); err == nil {
		b.ask(rev, dns.TypePTR, false)
	}
	b.ask(mdnsEnumName, dns.TypePTR, false)

	const (
		firstWait = 600 * time.Millisecond // délai accordé à la première réponse
		idleWait  = 400 * time.Millisecond // silence qui met fin à l'échange
		maxWait   = 1300 * time.Millisecond
	)
	start := time.Now()
	deadline := start.Add(firstWait)
	buf := make([]byte, 65536)
	for ctx.Err() == nil {
		if limit := start.Add(maxWait); deadline.After(limit) {
			deadline = limit
		}
		_ = conn.SetReadDeadline(deadline)
		n, src, err := conn.ReadFromUDP(buf)
		if err != nil {
			// Délai écoulé, ou (Windows) ICMP « port inaccessible » : pas de mDNS.
			break
		}
		if src == nil || !src.IP.Equal(ip) {
			continue
		}
		b.handlePacket(buf[:n], src.IP)
		deadline = time.Now().Add(idleWait)
	}
	b.flush(true)
}

// mdnsBrowser accumule les enregistrements reçus et en tire des services.
type mdnsBrowser struct {
	s       *session
	fixedIP string           // sonde unicast : tout est attribué à cet hôte
	send    func(m *dns.Msg) // émission d'une requête
	mu      sync.Mutex
	types   map[string]bool // types de service connus ("_ipp._tcp")
	asked   map[string]bool // questions déjà posées ("12|nom")
	inst    map[string]*mdnsInstance
	hosts   map[string]*mdnsHost
	named   map[string]bool // "ip|nom" déjà émis
}

type mdnsInstance struct {
	svc     model.MDNSService
	target  string // cible SRV, fqdn en minuscules
	src     string // IP source du paquet qui l'a annoncée
	seen    time.Time
	dirty   bool
	lastSig string
}

type mdnsHost struct {
	name  string // nom tel qu'annoncé, sans point final
	v4    []string
	v6    []string
	src   string
	dirty bool
}

func newMDNSBrowser(s *session, fixedIP string) *mdnsBrowser {
	return &mdnsBrowser{
		s:       s,
		fixedIP: fixedIP,
		types:   map[string]bool{},
		asked:   map[string]bool{},
		inst:    map[string]*mdnsInstance{},
		hosts:   map[string]*mdnsHost{},
		named:   map[string]bool{},
	}
}

// ask pose une question si elle ne l'a pas déjà été. Retourne false sinon.
func (b *mdnsBrowser) ask(name string, qtype uint16, plainClass bool) bool {
	key := strconv.Itoa(int(qtype)) + "|" + strings.ToLower(name)
	b.mu.Lock()
	if b.asked[key] {
		b.mu.Unlock()
		return false
	}
	b.asked[key] = true
	b.mu.Unlock()
	b.sendQuestion(name, qtype, plainClass)
	return true
}

func (b *mdnsBrowser) sendQuestion(name string, qtype uint16, plainClass bool) {
	if b.send == nil {
		return
	}
	class := uint16(dns.ClassINET) | 0x8000 // bit QU : réponse unicast souhaitée
	if plainClass {
		class = dns.ClassINET
	}
	m := new(dns.Msg)
	m.Id = dns.Id()
	m.Question = []dns.Question{{Name: name, Qtype: qtype, Qclass: class}}
	b.send(m)
}

// queryPass envoie l'énumération des services et une question PTR par type
// connu, puis relance ce qui n'est pas encore résolu.
func (b *mdnsBrowser) queryPass(pass int) {
	plain := pass%2 == 1
	b.mu.Lock()
	names := make([]string, 0, len(mdnsKnownTypes)+len(b.types))
	seen := map[string]bool{}
	for _, t := range mdnsKnownTypes {
		seen[t] = true
		names = append(names, t)
	}
	for t := range b.types {
		if !seen[t] {
			names = append(names, t)
		}
	}
	var pendingInst, pendingHost []string
	for fqdn, in := range b.inst {
		if in.target == "" {
			pendingInst = append(pendingInst, fqdn)
		} else if h := b.hosts[in.target]; h == nil || len(h.v4) == 0 {
			pendingHost = append(pendingHost, in.target)
		}
	}
	b.mu.Unlock()

	b.sendQuestion(mdnsEnumName, dns.TypePTR, plain)
	for i, t := range names {
		b.sendQuestion(t+".local.", dns.TypePTR, plain)
		if i%16 == 15 {
			time.Sleep(2 * time.Millisecond) // évite de saturer le tampon d'émission
		}
	}
	for _, fqdn := range pendingInst {
		b.sendQuestion(fqdn, dns.TypeSRV, plain)
		b.sendQuestion(fqdn, dns.TypeTXT, plain)
	}
	for _, h := range pendingHost {
		b.sendQuestion(h, dns.TypeA, plain)
	}
}

// handlePacket analyse une réponse mDNS et programme les questions de suivi.
func (b *mdnsBrowser) handlePacket(data []byte, srcIP net.IP) {
	msg := new(dns.Msg)
	if err := msg.Unpack(data); err != nil || !msg.Response {
		return
	}
	src := ipv4String(srcIP)
	if b.fixedIP != "" {
		src = b.fixedIP
	}
	if src == "" {
		return
	}
	type question struct {
		name  string
		qtype uint16
	}
	var follow []question

	b.mu.Lock()
	if len(b.inst) > mdnsMaxInstances {
		// Garde-fou pour une écoute de longue durée : on repart d'un état vide.
		b.inst = map[string]*mdnsInstance{}
		b.hosts = map[string]*mdnsHost{}
		b.named = map[string]bool{}
		b.asked = map[string]bool{}
	}
	rrs := make([]dns.RR, 0, len(msg.Answer)+len(msg.Extra))
	rrs = append(rrs, msg.Answer...)
	rrs = append(rrs, msg.Extra...)
	if len(rrs) > 600 {
		rrs = rrs[:600]
	}
	for _, rr := range rrs {
		if rr == nil || rr.Header() == nil {
			continue
		}
		owner := strings.ToLower(rr.Header().Name)
		switch r := rr.(type) {
		case *dns.PTR:
			switch {
			case owner == mdnsEnumName:
				if t := mdnsTypeOf(r.Ptr); t != "" && !b.types[t] && len(b.types) < mdnsMaxTypes {
					b.types[t] = true
					follow = append(follow, question{t + ".local.", dns.TypePTR})
				}
			case strings.HasSuffix(owner, ".in-addr.arpa."):
				ip := reverseIPv4(owner)
				if b.fixedIP != "" {
					ip = b.fixedIP
				}
				if ip != "" {
					h := b.host(strings.ToLower(r.Ptr), r.Ptr, src)
					h.v4 = appendUnique(h.v4, 8, ip)
					h.dirty = true
				}
			default:
				t := mdnsTypeOf(owner)
				if t == "" {
					continue // sous-type (_sub) ou autre PTR
				}
				if !b.types[t] && len(b.types) < mdnsMaxTypes {
					b.types[t] = true
				}
				in := b.instance(r.Ptr, src)
				if in != nil && in.target == "" {
					fq := strings.ToLower(r.Ptr)
					follow = append(follow, question{fq, dns.TypeSRV}, question{fq, dns.TypeTXT})
				}
			}
		case *dns.SRV:
			in := b.instance(rr.Header().Name, src)
			if in == nil {
				continue
			}
			target := strings.ToLower(r.Target)
			host := cleanString(dnsUnescape(strings.TrimSuffix(r.Target, ".")), 255)
			if in.target != target || in.svc.Port != int(r.Port) {
				in.target, in.svc.Host, in.svc.Port = target, host, int(r.Port)
				in.dirty = true
			}
			if h := b.hosts[target]; h == nil || len(h.v4) == 0 {
				follow = append(follow, question{target, dns.TypeA})
			}
		case *dns.TXT:
			in := b.instance(rr.Header().Name, src)
			if in == nil {
				continue
			}
			if txt := parseMDNSTXT(r.Txt); len(txt) > 0 {
				mergeMap(&in.svc.TXT, txt)
				in.dirty = true
			}
		case *dns.A:
			if ip := ipv4String(r.A); ip != "" {
				h := b.host(owner, rr.Header().Name, src)
				before := len(h.v4)
				h.v4 = appendUnique(h.v4, 8, ip)
				if len(h.v4) != before {
					h.dirty = true
					b.touchTarget(owner)
				}
			}
		case *dns.AAAA:
			if r.AAAA != nil && r.AAAA.To4() == nil {
				h := b.host(owner, rr.Header().Name, src)
				before := len(h.v6)
				h.v6 = appendUnique(h.v6, 8, r.AAAA.String())
				if len(h.v6) != before {
					h.dirty = true
					b.touchTarget(owner)
				}
			}
		}
	}
	b.mu.Unlock()

	for _, q := range follow {
		b.ask(q.name, q.qtype, false)
	}
}

// touchTarget marque à réémettre les instances qui pointent vers cet hôte.
func (b *mdnsBrowser) touchTarget(target string) {
	for _, in := range b.inst {
		if in.target == target {
			in.dirty = true
		}
	}
}

// host retourne (en la créant) l'entrée d'un nom d'hôte. Appelé verrou tenu.
func (b *mdnsBrowser) host(key, raw, src string) *mdnsHost {
	h := b.hosts[key]
	if h == nil {
		h = &mdnsHost{name: cleanString(dnsUnescape(strings.TrimSuffix(raw, ".")), 255), src: src}
		b.hosts[key] = h
	}
	return h
}

// instance retourne (en la créant) l'instance de service désignée par son
// nom complet, ou nil si le nom n'est pas celui d'une instance DNS-SD.
// Appelé verrou tenu.
func (b *mdnsBrowser) instance(fqdn, src string) *mdnsInstance {
	key := strings.ToLower(fqdn)
	if in := b.inst[key]; in != nil {
		return in
	}
	name, typ, ok := parseMDNSInstance(fqdn)
	if !ok {
		return nil
	}
	in := &mdnsInstance{svc: model.MDNSService{Instance: name, Type: typ}, src: src, seen: time.Now(), dirty: true}
	b.inst[key] = in
	return in
}

// resolveIP choisit l'IPv4 à laquelle rattacher un nom, d'après ses
// enregistrements A et l'IP source du paquet.
func (b *mdnsBrowser) resolveIP(v4 []string, src string) string {
	if b.fixedIP != "" {
		return b.fixedIP
	}
	if len(v4) == 0 {
		return src
	}
	for _, ip := range v4 {
		if ip == src {
			return src
		}
	}
	// L'émetteur annonce un autre hôte (proxy, réflecteur mDNS) : on préfère
	// une adresse du sous-réseau local, sinon la première adresse routable.
	if n := b.s.opts.Subnet; n != nil {
		for _, ip := range v4 {
			if n.Contains(net.ParseIP(ip)) {
				return ip
			}
		}
	}
	for _, ip := range v4 {
		p := net.ParseIP(ip)
		if p != nil && !p.IsLoopback() && !p.IsLinkLocalUnicast() {
			return ip
		}
	}
	return src
}

// flush émet les services et les noms d'hôtes modifiés. Hors mode final, un
// service attend brièvement l'adresse de son hôte pour être rattaché à la
// bonne IP du premier coup.
func (b *mdnsBrowser) flush(final bool) {
	var out []Finding
	now := time.Now()
	b.mu.Lock()
	for _, in := range b.inst {
		if !in.dirty {
			continue
		}
		var h *mdnsHost
		if in.target != "" {
			h = b.hosts[in.target]
		}
		resolved := h != nil && len(h.v4) > 0
		if !final && b.fixedIP == "" && !resolved && now.Sub(in.seen) < 900*time.Millisecond {
			continue
		}
		in.dirty = false
		var v4, v6 []string
		if h != nil {
			v4, v6 = h.v4, h.v6
		}
		ip := b.resolveIP(v4, in.src)
		sig := ip + "|" + mdnsSignature(&in.svc) + "|" + strings.Join(v6, ",")
		if sig == in.lastSig {
			continue
		}
		in.lastSig = sig
		out = append(out, mdnsServiceFinding(ip, in.svc, v6))
	}
	for _, h := range b.hosts {
		if !h.dirty {
			continue
		}
		h.dirty = false
		if len(h.v4) == 0 && b.fixedIP == "" {
			continue
		}
		ip := b.resolveIP(h.v4, h.src)
		key := ip + "|" + strings.ToLower(h.name) + "|" + strings.Join(h.v6, ",")
		if b.named[key] || h.name == "" {
			continue
		}
		b.named[key] = true
		out = append(out, mdnsHostFinding(ip, h.name, h.v6))
	}
	b.mu.Unlock()
	sort.SliceStable(out, func(i, j int) bool { return out[i].Summary < out[j].Summary })
	for _, f := range out {
		b.s.emit(f)
	}
}

// mdnsSignature résume un service pour détecter les changements.
func mdnsSignature(svc *model.MDNSService) string {
	keys := make([]string, 0, len(svc.TXT))
	for k := range svc.TXT {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var sb strings.Builder
	sb.WriteString(svc.Type + "|" + svc.Instance + "|" + svc.Host + "|" + strconv.Itoa(svc.Port))
	for _, k := range keys {
		sb.WriteString("|" + k + "=" + svc.TXT[k])
	}
	return sb.String()
}

// mdnsServiceFinding construit l'observation d'un service DNS-SD.
func mdnsServiceFinding(ip string, svc model.MDNSService, v6 []string) Finding {
	svc.TXT = copyMap(svc.TXT)
	v6 = append([]string(nil), v6...)
	summary := svc.Type
	if svc.Instance != "" {
		summary += " « " + svc.Instance + " »"
	}
	detail := map[string]string{"type": svc.Type}
	if svc.Instance != "" {
		detail["instance"] = svc.Instance
	}
	if svc.Host != "" {
		detail["host"] = svc.Host
		summary += " " + svc.Host
		if svc.Port != 0 {
			detail["port"] = strconv.Itoa(svc.Port)
			summary += ":" + strconv.Itoa(svc.Port)
		}
	}
	if len(svc.TXT) > 0 {
		keys := make([]string, 0, len(svc.TXT))
		for k := range svc.TXT {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, k+"="+svc.TXT[k])
		}
		detail["txt"] = cleanString(strings.Join(parts, "; "), 400)
	}
	hostName := stripLocal(svc.Host)
	vendor, modelName := mdnsHardware(&svc)
	return Finding{
		Protocol: "mdns",
		IP:       ip,
		Summary:  summary,
		Detail:   detail,
		apply: func(d *model.Device) {
			d.AddSource("mdns")
			upsertMDNS(d, svc)
			d.AddName("mdns", hostName)
			addIPv6(d, v6...)
			setIfEmpty(&d.Vendor, vendor)
			setIfEmpty(&d.Model, modelName)
		},
	}
}

// mdnsHostFinding construit l'observation « ce nom .local désigne cette IP ».
func mdnsHostFinding(ip, name string, v6 []string) Finding {
	v6 = append([]string(nil), v6...)
	short := stripLocal(name)
	return Finding{
		Protocol: "mdns",
		IP:       ip,
		Summary:  name + " → " + ip,
		Detail:   map[string]string{"host": name},
		apply: func(d *model.Device) {
			d.AddSource("mdns")
			d.AddName("mdns", short)
			addIPv6(d, v6...)
		},
	}
}

// mdnsHardware tire constructeur et modèle des seuls champs TXT qui décrivent
// à coup sûr le matériel. Sont volontairement laissés au classifieur, qui
// dispose de la fiche complète : _device-info (souvent falsifié par Samba ou
// netatalk pour choisir une icône), _raop et _hap (valeurs logicielles pour
// shairport-sync, Homebridge...).
func mdnsHardware(svc *model.MDNSService) (vendor, modelName string) {
	txt := svc.TXT
	switch svc.Type {
	case "_airplay._tcp":
		modelName = txt["model"]
	case "_googlecast._tcp":
		modelName = txt["md"]
	case "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp":
		// Une file d'impression partagée par un ordinateur (CUPS) s'annonce
		// comme une imprimante : ce n'est pas le matériel de l'hôte.
		if strings.Contains(svc.Instance, " @ ") || strings.HasPrefix(txt["rp"], "printers/") {
			return "", ""
		}
		modelName = txt["ty"]
		vendor = txt["usb_mfg"]
		if modelName == "" {
			modelName = txt["usb_mdl"]
		}
	}
	return cleanString(vendor, 80), cleanString(modelName, 120)
}

// mdnsTypeOf retourne "_ipp._tcp" pour "_ipp._tcp.local." et "" pour tout
// nom qui n'est pas exactement un type de service.
func mdnsTypeOf(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) != 3 || !strings.EqualFold(labels[2], "local") {
		return ""
	}
	if !strings.HasPrefix(labels[0], "_") || len(labels[0]) < 2 {
		return ""
	}
	proto := strings.ToLower(labels[1])
	if proto != "_tcp" && proto != "_udp" {
		return ""
	}
	return strings.ToLower(labels[0]) + "." + proto
}

// parseMDNSInstance découpe "Mon imprimante._ipp._tcp.local." en nom
// d'instance et type de service.
func parseMDNSInstance(fqdn string) (instance, typ string, ok bool) {
	labels := dns.SplitDomainName(fqdn)
	for i := 1; i+1 < len(labels); i++ {
		proto := strings.ToLower(labels[i+1])
		if !strings.HasPrefix(labels[i], "_") || (proto != "_tcp" && proto != "_udp") {
			continue
		}
		if strings.EqualFold(labels[i-1], "_sub") {
			return "", "", false
		}
		parts := make([]string, 0, i)
		for _, l := range labels[:i] {
			parts = append(parts, dnsUnescape(l))
		}
		instance = cleanString(strings.Join(parts, "."), 200)
		if instance == "" {
			return "", "", false
		}
		return instance, strings.ToLower(labels[i]) + "." + proto, true
	}
	return "", "", false
}

// parseMDNSTXT convertit les chaînes "clé=valeur" d'un enregistrement TXT.
func parseMDNSTXT(strs []string) map[string]string {
	out := map[string]string{}
	for _, raw := range strs {
		if len(out) >= 48 {
			break
		}
		s := dnsUnescape(raw)
		if s == "" {
			continue
		}
		key, val := s, ""
		if i := strings.IndexByte(s, '='); i >= 0 {
			key, val = s[:i], s[i+1:]
		}
		key = strings.ToLower(cleanString(key, 64))
		if key == "" {
			continue
		}
		out[key] = cleanString(val, 255)
	}
	return out
}

// dnsUnescape défait l'échappement de présentation DNS (\DDD et \X).
func dnsUnescape(s string) string {
	if strings.IndexByte(s, '\\') < 0 {
		return s
	}
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '\\' || i+1 >= len(s) {
			out = append(out, c)
			continue
		}
		if i+3 < len(s) && isDigit(s[i+1]) && isDigit(s[i+2]) && isDigit(s[i+3]) {
			v := int(s[i+1]-'0')*100 + int(s[i+2]-'0')*10 + int(s[i+3]-'0')
			if v <= 255 {
				out = append(out, byte(v))
				i += 3
				continue
			}
		}
		out = append(out, s[i+1])
		i++
	}
	return string(out)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

// reverseIPv4 convertit "4.3.2.1.in-addr.arpa." en "1.2.3.4".
func reverseIPv4(name string) string {
	labels := dns.SplitDomainName(name)
	if len(labels) != 6 {
		return ""
	}
	ip := net.ParseIP(labels[3] + "." + labels[2] + "." + labels[1] + "." + labels[0])
	return ipv4String(ip)
}
