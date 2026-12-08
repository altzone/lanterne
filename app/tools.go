package app

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/oui"
	"github.com/altzone/lanterne/internal/portscan"
	"github.com/altzone/lanterne/internal/services"
	"github.com/altzone/lanterne/internal/udpscan"
)

// Boîte à outils : les gestes d'un administrateur sur une adresse, connue du
// scan ou saisie à la main. Tout y reste en lecture : on interroge, on ne
// règle rien sur les appareils.

// ---------------------------------------------------------------------------
// Cible

// ToolTarget est une cible d'outil résolue.
type ToolTarget struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"` // nom saisi, ou nom de l'appareil connu
	// OnLink : l'adresse est sur un réseau directement connecté ; le ping ARP
	// y est possible.
	OnLink bool `json:"onLink"`
	// Known : l'appareil figure dans le scan affiché.
	Known bool   `json:"known"`
	MAC   string `json:"mac,omitempty"`
	// Ports : ports TCP relevés ouverts sur cet appareil lors du scan.
	Ports []int `json:"ports,omitempty"`
}

// localLinks retourne les réseaux locaux du poste où l'ARP fait foi.
func localLinks() []hostdisc.Link {
	nets, _ := netinfo.Networks()
	var links []hostdisc.Link
	for _, n := range nets {
		if n.MAC == "" || n.Kind == "vpn" {
			continue
		}
		prefix, err := netip.ParsePrefix(n.CIDR)
		if err != nil {
			continue
		}
		src, err := netip.ParseAddr(n.IP)
		if err != nil {
			continue
		}
		links = append(links, hostdisc.Link{Prefix: prefix, Source: src, Index: n.Index})
	}
	return links
}

// linksFn est remplacée dans les essais.
var linksFn = localLinks

// device retourne la fiche affichée pour une adresse : de quoi nommer la
// cible et savoir quels ports essayer.
func (a *App) device(ip string) (model.Device, bool) {
	if a.live != nil {
		return a.live(ip)
	}
	return a.engine.Shown(ip)
}

// parseTarget lit une adresse IPv4.
func parseTarget(ip string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || !addr.Is4() {
		return netip.Addr{}, errors.New("adresse IPv4 invalide")
	}
	return addr, nil
}

// ResolveTarget transforme ce que l'utilisateur a saisi (adresse ou nom) en
// cible : son adresse IPv4 et ce que le scan en sait.
func (a *App) ResolveTarget(target string) (ToolTarget, error) {
	target = strings.TrimSpace(target)
	if target == "" {
		return ToolTarget{}, errors.New("indiquez une adresse ou un nom")
	}
	out := ToolTarget{}
	addr, err := netip.ParseAddr(target)
	if err == nil {
		if !addr.Is4() {
			return ToolTarget{}, errors.New("adresse IPv4 attendue")
		}
	} else {
		if len(target) > 253 || strings.ContainsAny(target, " /\\:@") {
			return ToolTarget{}, errors.New("nom ou adresse invalide")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		ips, lerr := net.DefaultResolver.LookupIPAddr(ctx, target)
		if lerr != nil {
			return ToolTarget{}, fmt.Errorf("nom introuvable : %s", target)
		}
		for _, ip := range ips {
			if v4, ok := netip.AddrFromSlice(ip.IP.To4()); ok {
				addr = v4
				break
			}
		}
		if !addr.IsValid() {
			return ToolTarget{}, fmt.Errorf("%s n'a pas d'adresse IPv4", target)
		}
		out.Name = target
	}
	out.IP = addr.String()
	if a.demo.Load() {
		out.OnLink = true
	} else {
		out.OnLink = hostdisc.ARPSupported() && hostdisc.LinkOf(linksFn(), addr) != nil
	}
	if d, ok := a.device(out.IP); ok {
		out.Known = true
		out.MAC = d.MAC
		if out.Name == "" {
			out.Name = d.Name
		}
		for _, p := range d.Ports {
			if p.Proto != "udp" {
				out.Ports = append(out.Ports, p.Number)
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Tâches longues

// toolRun est une tâche d'outil en cours.
type toolRun struct{ cancel context.CancelFunc }

// startTool enregistre une tâche d'outil annulable ; une tâche du même nom
// déjà en cours est arrêtée. La fonction rendue clôt la tâche.
func (a *App) startTool(id string, timeout time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	run := &toolRun{cancel: cancel}
	a.mu.Lock()
	if prev := a.tools[id]; prev != nil {
		prev.cancel()
	}
	a.tools[id] = run
	a.mu.Unlock()
	return ctx, func() {
		cancel()
		a.mu.Lock()
		// Ne retire que sa propre inscription : une relance a pu la remplacer.
		if a.tools[id] == run {
			delete(a.tools, id)
		}
		a.mu.Unlock()
	}
}

// StopTool arrête une tâche d'outil en cours ("ports:<ip>", "wake:<ip>").
func (a *App) StopTool(id string) {
	a.mu.Lock()
	if run := a.tools[id]; run != nil {
		run.cancel()
	}
	a.mu.Unlock()
}

// ---------------------------------------------------------------------------
// Ping : ICMP, ARP, TCP

// Modes de ping.
const (
	PingAuto = "auto" // ICMP, sinon ARP, sinon TCP
	PingICMP = "icmp"
	PingARP  = "arp"
	PingTCP  = "tcp"
)

// PingReply est un résultat du ping continu (événement "ping:reply").
type PingReply struct {
	IP    string  `json:"ip"`
	Seq   int     `json:"seq"`
	OK    bool    `json:"ok"`
	RTTMs float64 `json:"rttMs,omitempty"`
	TTL   int     `json:"ttl,omitempty"`
	// Method : ce qui a répondu ("icmp", "arp", "tcp") ; vide si rien.
	Method string `json:"method,omitempty"`
	// Port : port TCP qui a répondu ; Open dit s'il a accepté la connexion
	// (sinon il l'a refusée, ce qui prouve aussi que l'hôte est là).
	Port int  `json:"port,omitempty"`
	Open bool `json:"open,omitempty"`
	// MAC : adresse rendue par la réponse ARP.
	MAC string `json:"mac,omitempty"`
}

// pingProbes regroupe les trois façons de sonder ; remplacées dans les essais.
type pingProbes struct {
	icmp func(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, int, bool)
	arp  func(ctx context.Context, ip netip.Addr, link *hostdisc.Link, timeout time.Duration) (string, time.Duration, bool, error)
	tcp  func(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) (hostdisc.TCPResult, bool)
}

var systemPing = pingProbes{icmp: hostdisc.Ping, arp: hostdisc.ARPPing, tcp: hostdisc.TCPPing}

// pingTimeout tient dans la seconde qui sépare deux pings.
const pingTimeout = 950 * time.Millisecond

// pingRecheck : en mode automatique, nombre de pertes d'affilée après
// lesquelles les trois méthodes sont de nouveau essayées.
const pingRecheck = 3

// pinger sonde une adresse selon un mode. En mode automatique, il retient la
// première méthode qui répond, dans l'ordre ICMP, ARP, TCP.
type pinger struct {
	probes pingProbes
	addr   netip.Addr
	mode   string
	ports  []int          // ports du ping TCP
	link   *hostdisc.Link // réseau local de la cible, nil si elle est ailleurs
	method string         // mode automatique : méthode retenue
	misses int
}

func (p *pinger) once(ctx context.Context) PingReply {
	if p.mode != PingAuto {
		return p.try(ctx, p.mode)
	}
	if p.method == "" {
		return p.elect(ctx)
	}
	r := p.try(ctx, p.method)
	if r.OK {
		p.misses = 0
	} else if p.misses++; p.misses >= pingRecheck {
		p.method, p.misses = "", 0
	}
	return r
}

// elect essaie les trois méthodes en même temps et retient la première qui
// répond, dans l'ordre de préférence.
func (p *pinger) elect(ctx context.Context) PingReply {
	methods := []string{PingICMP}
	if p.link != nil {
		methods = append(methods, PingARP)
	}
	if len(p.ports) > 0 {
		methods = append(methods, PingTCP)
	}
	results := make([]chan PingReply, len(methods))
	for i, m := range methods {
		results[i] = make(chan PingReply, 1)
		go func(m string, ch chan PingReply) {
			defer crashlog.Recover("app.pinger")
			ch <- p.try(ctx, m)
		}(m, results[i])
	}
	for i, m := range methods {
		select {
		case r := <-results[i]:
			if r.OK {
				p.method = m
				return r
			}
		case <-ctx.Done():
			return PingReply{}
		}
	}
	return PingReply{}
}

func (p *pinger) try(ctx context.Context, method string) PingReply {
	switch method {
	case PingARP:
		mac, rtt, ok, _ := p.probes.arp(ctx, p.addr, p.link, pingTimeout)
		if ok {
			return PingReply{OK: true, Method: PingARP, RTTMs: ms(rtt), MAC: mac}
		}
	case PingTCP:
		if r, ok := p.probes.tcp(ctx, p.addr, p.ports, pingTimeout); ok {
			return PingReply{OK: true, Method: PingTCP, RTTMs: ms(r.RTT), Port: r.Port, Open: r.Open}
		}
	default:
		if rtt, ttl, ok := p.probes.icmp(ctx, p.addr, pingTimeout); ok {
			return PingReply{OK: true, Method: PingICMP, RTTMs: ms(rtt), TTL: ttl}
		}
	}
	return PingReply{}
}

func ms(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }

// pingPorts choisit les ports du ping TCP : celui demandé, sinon les ports
// ouverts connus de l'appareil puis les plus courants.
func (a *App) pingPorts(ip string, port int) []int {
	if port != 0 {
		return []int{port}
	}
	var ports []int
	seen := map[int]bool{}
	add := func(p int) {
		if !seen[p] && len(ports) < 12 {
			seen[p] = true
			ports = append(ports, p)
		}
	}
	if d, ok := a.device(ip); ok {
		for _, p := range d.Ports {
			if p.Proto != "udp" && len(ports) < 4 {
				add(p.Number)
			}
		}
	}
	for _, p := range hostdisc.DefaultTCPPorts {
		add(p)
	}
	return ports
}

// StartPing lance un ping continu en mode automatique ; les réponses
// arrivent par l'événement "ping:reply".
func (a *App) StartPing(ip string) error {
	return a.StartPingMode(ip, PingAuto, 0)
}

// StartPingMode lance un ping continu selon un mode : "auto" (ICMP, sinon
// ARP, sinon TCP), "icmp", "arp" ou "tcp". port précise le port du ping TCP
// (0 = les ports connus de l'appareil, puis les plus courants). Un ping déjà
// en cours vers cette adresse est remplacé.
func (a *App) StartPingMode(ip, mode string, port int) error {
	addr, err := parseTarget(ip)
	if err != nil {
		return err
	}
	ip = addr.String()
	if port < 0 || port > 65535 {
		return errors.New("port invalide")
	}
	switch mode {
	case "":
		mode = PingAuto
	case PingAuto, PingICMP, PingARP, PingTCP:
	default:
		return errors.New("mode de ping inconnu")
	}
	demo := a.demo.Load()
	p := &pinger{probes: systemPing, addr: addr, mode: mode}
	if demo {
		p.probes = a.demoPing()
		p.link = &hostdisc.Link{}
	} else if hostdisc.ARPSupported() {
		p.link = hostdisc.LinkOf(linksFn(), addr)
	}
	if mode == PingARP && p.link == nil {
		if !hostdisc.ARPSupported() {
			return hostdisc.ErrARPUnsupported
		}
		return hostdisc.ErrARPOffLink
	}
	if mode == PingAuto || mode == PingTCP {
		p.ports = a.pingPorts(ip, port)
	}

	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	if prev := a.pings[ip]; prev != nil {
		prev()
	}
	a.pings[ip] = cancel
	a.mu.Unlock()
	go func() {
		defer crashlog.Recover("app.StartPing")
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for seq := 1; ; seq++ {
			r := p.once(ctx)
			if ctx.Err() != nil {
				return
			}
			r.IP, r.Seq = ip, seq
			a.platform.Emit("ping:reply", r)
			select {
			case <-t.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

// StopPing arrête le ping continu.
func (a *App) StopPing(ip string) {
	a.mu.Lock()
	if c := a.pings[ip]; c != nil {
		c()
		delete(a.pings, ip)
	}
	a.mu.Unlock()
}

// demoPing répond à la place du réseau de démonstration : aucune trame ne
// part vers des adresses qui, sur le vrai réseau, sont celles d'autres
// appareils.
func (a *App) demoPing() pingProbes {
	var n atomic.Int64 // les trois sondes peuvent être lancées ensemble
	rtt := func(ip netip.Addr) (time.Duration, model.Device, bool) {
		d, ok := a.device(ip.String())
		if !ok || !d.Online {
			return 0, d, false
		}
		base := d.RTTMs
		if base <= 0 {
			base = 1.2
		}
		wobble := 0.8 + 0.5*math.Abs(math.Sin(float64(n.Add(1))*1.7))
		return time.Duration(base * wobble * float64(time.Millisecond)), d, true
	}
	wait := func(ctx context.Context, d time.Duration) {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
	return pingProbes{
		icmp: func(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, int, bool) {
			r, d, ok := rtt(ip)
			// Les téléphones et les objets connectés de la démonstration
			// ignorent l'écho, comme souvent les vrais.
			if !ok || d.Type == model.TypePhone || d.Type == model.TypeIoT {
				wait(ctx, timeout/4)
				return 0, 0, false
			}
			return r, 64, true
		},
		arp: func(ctx context.Context, ip netip.Addr, _ *hostdisc.Link, timeout time.Duration) (string, time.Duration, bool, error) {
			r, d, ok := rtt(ip)
			if !ok || d.MAC == "" {
				wait(ctx, timeout/4)
				return "", 0, false, nil
			}
			return d.MAC, r, true, nil
		},
		tcp: func(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) (hostdisc.TCPResult, bool) {
			r, d, ok := rtt(ip)
			if !ok || len(ports) == 0 {
				wait(ctx, timeout/4)
				return hostdisc.TCPResult{}, false
			}
			for _, p := range ports {
				if d.HasPort(p) {
					return hostdisc.TCPResult{Port: p, RTT: r, Open: true}, true
				}
			}
			return hostdisc.TCPResult{Port: ports[0], RTT: r}, true
		},
	}
}

// ---------------------------------------------------------------------------
// Ports TCP

// PortState est l'état d'un port TCP testé.
type PortState struct {
	Port int `json:"port"`
	// State : "open" (connexion acceptée), "closed" (refusée : l'hôte est là,
	// rien n'écoute) ou "filtered" (aucune réponse : pare-feu, ou hôte absent).
	State   string  `json:"state"`
	Service string  `json:"service,omitempty"`
	RTTMs   float64 `json:"rttMs,omitempty"`
}

// PortCheck est le résultat d'un test de ports TCP sur un hôte.
type PortCheck struct {
	IP    string `json:"ip"`
	Total int    `json:"total"`
	// Detailed : chaque port a son état. Au-delà de portDetailMax ports,
	// seuls les ports ouverts sont listés : fermé et filtré ne sont pas
	// distingués, ce qui demanderait d'attendre chaque refus.
	Detailed bool        `json:"detailed"`
	Ports    []PortState `json:"ports"`
	Open     int         `json:"open"`
	Closed   int         `json:"closed"`
	Filtered int         `json:"filtered"`
	Stopped  bool        `json:"stopped,omitempty"`
	Seconds  float64     `json:"seconds"`
}

// portDetailMax : nombre de ports jusqu'auquel chaque état est établi.
const portDetailMax = 64

// portDetailTimeout couvre le délai que met Windows à signaler un refus.
const portDetailTimeout = 2600 * time.Millisecond

// CheckPorts teste des ports TCP sur un hôte : "443", "22,80,443",
// "8000-8100", ou tous avec "1-65535". L'avancement est publié par
// l'événement "tool:ports" ; StopTool("ports:<ip>") arrête le test.
func (a *App) CheckPorts(ip, spec string) (PortCheck, error) {
	addr, err := parseTarget(ip)
	if err != nil {
		return PortCheck{}, err
	}
	ip = addr.String()
	ports, err := portscan.ParsePorts(spec)
	if err != nil {
		return PortCheck{}, err
	}
	if len(ports) == 0 {
		return PortCheck{}, errors.New("indiquez au moins un port")
	}
	res := PortCheck{IP: ip, Total: len(ports), Detailed: len(ports) <= portDetailMax, Ports: []PortState{}}
	start := time.Now()
	ctx, done := a.startTool("ports:"+ip, 20*time.Minute)
	defer done()

	var mu sync.Mutex
	progress := func(doneCount int) {
		mu.Lock()
		open := append([]PortState(nil), res.Ports...)
		mu.Unlock()
		a.platform.Emit("tool:ports", map[string]any{"ip": ip, "done": doneCount, "total": res.Total, "ports": open})
	}

	switch {
	case a.demo.Load():
		d, _ := a.device(ip)
		for _, p := range ports {
			if d.Online && d.HasPort(p) {
				res.Ports = append(res.Ports, PortState{Port: p, State: "open", Service: services.ServiceName(p), RTTMs: d.RTTMs})
			} else if res.Detailed {
				state := "filtered"
				if d.Online {
					state = "closed"
				}
				res.Ports = append(res.Ports, PortState{Port: p, State: state, Service: services.ServiceName(p)})
			}
		}
	case res.Detailed:
		sem := make(chan struct{}, 32)
		var wg sync.WaitGroup
		var doneCount int
		for _, p := range ports {
			wg.Add(1)
			sem <- struct{}{}
			go func(p int) {
				defer wg.Done()
				defer func() { <-sem }()
				defer crashlog.Recover("app.CheckPorts")
				st := PortState{Port: p, State: "filtered", Service: services.ServiceName(p)}
				if r, ok := hostdisc.TCPPing(ctx, addr, []int{p}, portDetailTimeout); ok {
					st.State, st.RTTMs = "closed", ms(r.RTT)
					if r.Open {
						st.State = "open"
					}
				}
				mu.Lock()
				res.Ports = append(res.Ports, st)
				doneCount++
				n := doneCount
				mu.Unlock()
				progress(n)
			}(p)
		}
		wg.Wait()
	default:
		var lastEmit time.Time
		found := 0
		portscan.Scan(ctx, ip, ports, portscan.Options{Timeout: time.Second, Concurrency: 128}, func(p int) {
			mu.Lock()
			res.Ports = append(res.Ports, PortState{Port: p, State: "open", Service: services.ServiceName(p)})
			found++
			emit := time.Since(lastEmit) > 300*time.Millisecond
			if emit {
				lastEmit = time.Now()
			}
			mu.Unlock()
			if emit {
				progress(0)
			}
		})
	}
	res.Stopped = ctx.Err() != nil
	sort.Slice(res.Ports, func(i, j int) bool { return res.Ports[i].Port < res.Ports[j].Port })
	for _, p := range res.Ports {
		switch p.State {
		case "open":
			res.Open++
		case "closed":
			res.Closed++
		default:
			res.Filtered++
		}
	}
	res.Seconds = math.Round(time.Since(start).Seconds()*10) / 10
	return res, nil
}

// ---------------------------------------------------------------------------
// Scan UDP léger

// UDPScan est le résultat d'un scan UDP léger.
type UDPScan struct {
	IP string `json:"ip"`
	// Asked : nombre de services interrogés.
	Asked    int              `json:"asked"`
	Services []udpscan.Result `json:"services"`
	Seconds  float64          `json:"seconds"`
}

// ScanUDP interroge les services UDP connus d'un hôte, chacun dans son
// propre protocole, et retourne ceux qui ont répondu. Le résultat est aussi
// porté sur la fiche de l'appareil s'il figure dans le scan.
func (a *App) ScanUDP(ip string) (UDPScan, error) {
	addr, err := parseTarget(ip)
	if err != nil {
		return UDPScan{}, err
	}
	ip = addr.String()
	catalog := udpscan.Services()
	out := UDPScan{IP: ip, Asked: len(catalog), Services: []udpscan.Result{}}
	start := time.Now()
	if a.demo.Load() {
		d, _ := a.device(ip)
		out.Services = demoUDP(d)
		out.Seconds = 1.5
		return out, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	found, err := udpscan.Scan(ctx, addr, udpscan.Options{})
	if err != nil {
		return UDPScan{}, err
	}
	out.Services = append(out.Services, found...)
	out.Seconds = math.Round(time.Since(start).Seconds()*10) / 10

	probed := make([]int, 0, len(catalog))
	for _, s := range catalog {
		probed = append(probed, s.Port)
	}
	ports := make([]model.Port, 0, len(found))
	for _, r := range found {
		ports = append(ports, model.Port{Number: r.Port, Proto: "udp", Service: r.ID, Banner: r.Value})
	}
	a.engine.SetUDP(ip, probed, ports)
	return out, nil
}

// UDPServices retourne la liste des services que le scan UDP interroge.
func (a *App) UDPServices() []udpscan.Service { return udpscan.Services() }

// demoUDP invente des réponses plausibles pour un appareil de démonstration.
func demoUDP(d model.Device) []udpscan.Result {
	out := []udpscan.Result{}
	if !d.Online {
		return out
	}
	if d.IsGateway {
		out = append(out,
			udpscan.Result{Port: 53, ID: "dns", Name: "DNS", Note: "dns.recursive"},
			udpscan.Result{Port: 123, ID: "ntp", Name: "NTP", Note: "ntp.stratum", Value: "3"},
			udpscan.Result{Port: 500, ID: "ike", Name: "IKE", Note: "version", Value: "IKEv2"},
			udpscan.Result{Port: 1900, ID: "ssdp", Name: "SSDP (UPnP)", Note: "server", Value: "RouterOS UPnP/1.0"},
			udpscan.Result{Port: 5351, ID: "nat-pmp", Name: "NAT-PMP", Note: "natpmp"},
		)
	}
	if d.SNMP != nil {
		out = append(out, udpscan.Result{Port: 161, ID: "snmp", Name: "SNMP", Note: "snmp.public", Value: d.SNMP.SysDescr})
	}
	if d.NetBIOS != nil {
		out = append(out, udpscan.Result{Port: 137, ID: "netbios", Name: "NetBIOS", Note: "name", Value: d.NetBIOS.Name})
	}
	if len(d.MDNS) > 0 {
		out = append(out, udpscan.Result{Port: 5353, ID: "mdns", Name: "mDNS", Note: "mdns.services", Value: strconv.Itoa(len(d.MDNS))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// ---------------------------------------------------------------------------
// DNS

// DNSRecord est un enregistrement rendu par une recherche DNS.
type DNSRecord struct {
	Type  string `json:"type"` // "A","AAAA","CNAME","MX","NS","TXT","PTR"
	Value string `json:"value"`
}

// DNSAnswer est le résultat d'une recherche DNS.
type DNSAnswer struct {
	Query string `json:"query"`
	// Server : serveur interrogé ; vide = ceux du système.
	Server  string      `json:"server,omitempty"`
	Reverse bool        `json:"reverse"` // recherche du nom d'une adresse
	Records []DNSRecord `json:"records"`
	Ms      float64     `json:"ms"`
}

// LookupDNS résout un nom (adresses, alias, serveurs de messagerie, serveurs
// de noms, textes) ou, pour une adresse, cherche son nom. server désigne un
// serveur DNS précis ("192.168.1.1") ; vide, ce sont ceux du système qui
// répondent.
func (a *App) LookupDNS(query, server string) (DNSAnswer, error) {
	query = strings.TrimSpace(query)
	server = strings.TrimSpace(server)
	if query == "" || len(query) > 253 || strings.ContainsAny(query, " /\\@") {
		return DNSAnswer{}, errors.New("indiquez un nom ou une adresse")
	}
	res := net.DefaultResolver
	if server != "" {
		sa, err := netip.ParseAddr(server)
		if err != nil {
			return DNSAnswer{}, errors.New("serveur DNS : adresse invalide")
		}
		target := netip.AddrPortFrom(sa, 53).String()
		res = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: 3 * time.Second}
			return d.DialContext(ctx, network, target)
		}}
	}
	out := DNSAnswer{Query: query, Server: server, Records: []DNSRecord{}}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	start := time.Now()

	if addr, err := netip.ParseAddr(query); err == nil {
		out.Reverse = true
		names, lerr := res.LookupAddr(ctx, addr.String())
		out.Ms = ms(time.Since(start))
		if lerr != nil && len(names) == 0 {
			if isNotFound(lerr) {
				return out, nil
			}
			return out, dnsError(lerr)
		}
		for _, n := range names {
			out.Records = append(out.Records, DNSRecord{Type: "PTR", Value: strings.TrimSuffix(n, ".")})
		}
		return out, nil
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		mainErr error
	)
	add := func(typ, value string) {
		mu.Lock()
		out.Records = append(out.Records, DNSRecord{Type: typ, Value: value})
		mu.Unlock()
	}
	run := func(f func()) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer crashlog.Recover("app.LookupDNS")
			f()
		}()
	}
	run(func() {
		ips, err := res.LookupIPAddr(ctx, query)
		if err != nil {
			mu.Lock()
			mainErr = err
			mu.Unlock()
		}
		for _, ip := range ips {
			if ip.IP.To4() != nil {
				add("A", ip.IP.String())
			} else {
				add("AAAA", ip.IP.String())
			}
		}
	})
	run(func() {
		if c, err := res.LookupCNAME(ctx, query); err == nil {
			if c = strings.TrimSuffix(c, "."); c != "" && !strings.EqualFold(c, strings.TrimSuffix(query, ".")) {
				add("CNAME", c)
			}
		}
	})
	// Les autres types n'ont de sens que pour un nom de domaine.
	if strings.Contains(query, ".") {
		run(func() {
			mxs, _ := res.LookupMX(ctx, query)
			for _, mx := range mxs {
				add("MX", fmt.Sprintf("%d %s", mx.Pref, strings.TrimSuffix(mx.Host, ".")))
			}
		})
		run(func() {
			nss, _ := res.LookupNS(ctx, query)
			for _, ns := range nss {
				add("NS", strings.TrimSuffix(ns.Host, "."))
			}
		})
		run(func() {
			txts, _ := res.LookupTXT(ctx, query)
			for _, txt := range txts {
				if r := []rune(txt); len(r) > 300 {
					txt = string(r[:300]) + "…"
				}
				add("TXT", txt)
			}
		})
	}
	wg.Wait()
	out.Ms = ms(time.Since(start))
	order := map[string]int{"A": 0, "AAAA": 1, "CNAME": 2, "MX": 3, "NS": 4, "TXT": 5}
	sort.SliceStable(out.Records, func(i, j int) bool {
		if oi, oj := order[out.Records[i].Type], order[out.Records[j].Type]; oi != oj {
			return oi < oj
		}
		return out.Records[i].Value < out.Records[j].Value
	})
	if len(out.Records) == 0 && mainErr != nil && !isNotFound(mainErr) {
		return out, dnsError(mainErr)
	}
	return out, nil
}

func isNotFound(err error) bool {
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

func dnsError(err error) error {
	var de *net.DNSError
	if errors.As(err, &de) && de.IsTimeout {
		return errors.New("le serveur DNS n'a pas répondu")
	}
	return errors.New("la recherche DNS a échoué")
}

// ---------------------------------------------------------------------------
// Calcul de sous-réseau

// Subnet décrit un sous-réseau IPv4.
type Subnet struct {
	Address   string `json:"address"` // adresse saisie
	CIDR      string `json:"cidr"`    // "192.168.1.0/26"
	Network   string `json:"network"`
	Broadcast string `json:"broadcast,omitempty"`
	Mask      string `json:"mask"`     // "255.255.255.192"
	Wildcard  string `json:"wildcard"` // masque inversé (listes d'accès)
	Bits      int    `json:"bits"`
	First     string `json:"first"` // première adresse d'hôte
	Last      string `json:"last"`
	Hosts     int64  `json:"hosts"` // adresses d'hôtes utilisables
	Total     int64  `json:"total"`
	// Scope : "private", "public", "cgnat", "linklocal", "loopback",
	// "multicast", "documentation" ou "reserved".
	Scope string `json:"scope"`
	// Halves : les deux moitiés du sous-réseau (vide pour un /31 ou un /32).
	Halves []string `json:"halves,omitempty"`
	// Parent : le sous-réseau deux fois plus grand qui le contient.
	Parent string `json:"parent,omitempty"`
}

// SubnetCalc calcule un sous-réseau à partir de "192.168.1.37/26", de
// "192.168.1.37 255.255.255.192" ou de "192.168.1.37" (un /24 est supposé).
func (a *App) SubnetCalc(input string) (Subnet, error) {
	return subnetCalc(input)
}

func subnetCalc(input string) (Subnet, error) {
	fields := strings.Fields(strings.ReplaceAll(strings.TrimSpace(input), "/", " "))
	if len(fields) == 0 || len(fields) > 2 {
		return Subnet{}, errors.New("écrivez par exemple 192.168.1.37/26")
	}
	addr, err := netip.ParseAddr(fields[0])
	if err != nil || !addr.Is4() {
		return Subnet{}, errors.New("adresse IPv4 invalide")
	}
	bits := 24
	if len(fields) == 2 {
		if n, err := strconv.Atoi(fields[1]); err == nil {
			if n < 0 || n > 32 {
				return Subnet{}, errors.New("la longueur du préfixe va de 0 à 32")
			}
			bits = n
		} else {
			m, err := netip.ParseAddr(fields[1])
			if err != nil || !m.Is4() {
				return Subnet{}, errors.New("masque invalide")
			}
			m4 := m.As4()
			ones, size := net.IPMask(m4[:]).Size()
			if size == 0 {
				// Masque inversé (0.0.0.63) ?
				inv := net.IPMask{^m4[0], ^m4[1], ^m4[2], ^m4[3]}
				if ones, size = inv.Size(); size == 0 {
					return Subnet{}, errors.New("masque invalide : ses bits à 1 doivent se suivre")
				}
			}
			bits = ones
		}
	}
	prefix := netip.PrefixFrom(addr, bits).Masked()
	u := func(a netip.Addr) uint32 {
		b := a.As4()
		return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	}
	ip := func(v uint32) netip.Addr {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
	}
	var mask uint32
	if bits > 0 {
		mask = ^uint32(0) << (32 - bits)
	}
	network := u(prefix.Addr())
	last := network | ^mask
	out := Subnet{
		Address: addr.String(), CIDR: prefix.String(), Network: prefix.Addr().String(), Bits: bits,
		Mask: ip(mask).String(), Wildcard: ip(^mask).String(), Total: int64(1) << (32 - bits),
		Scope: scopeOf(prefix.Addr()),
	}
	switch {
	case bits == 32:
		out.First, out.Last, out.Hosts = out.Network, out.Network, 1
	case bits == 31: // lien point à point (RFC 3021) : pas de diffusion
		out.First, out.Last, out.Hosts = out.Network, ip(last).String(), 2
	default:
		out.Broadcast = ip(last).String()
		out.First, out.Last, out.Hosts = ip(network+1).String(), ip(last-1).String(), out.Total-2
	}
	if bits < 31 {
		half := uint32(1) << (31 - bits)
		out.Halves = []string{
			netip.PrefixFrom(ip(network), bits+1).String(),
			netip.PrefixFrom(ip(network+half), bits+1).String(),
		}
	}
	if bits > 0 {
		out.Parent = netip.PrefixFrom(addr, bits-1).Masked().String()
	}
	return out, nil
}

var scopes = []struct {
	prefix netip.Prefix
	scope  string
}{
	{netip.MustParsePrefix("10.0.0.0/8"), "private"},
	{netip.MustParsePrefix("172.16.0.0/12"), "private"},
	{netip.MustParsePrefix("192.168.0.0/16"), "private"},
	{netip.MustParsePrefix("100.64.0.0/10"), "cgnat"},
	{netip.MustParsePrefix("169.254.0.0/16"), "linklocal"},
	{netip.MustParsePrefix("127.0.0.0/8"), "loopback"},
	{netip.MustParsePrefix("192.0.2.0/24"), "documentation"},
	{netip.MustParsePrefix("198.51.100.0/24"), "documentation"},
	{netip.MustParsePrefix("203.0.113.0/24"), "documentation"},
	{netip.MustParsePrefix("224.0.0.0/4"), "multicast"},
	{netip.MustParsePrefix("240.0.0.0/4"), "reserved"},
	{netip.MustParsePrefix("0.0.0.0/8"), "reserved"},
}

func scopeOf(a netip.Addr) string {
	for _, s := range scopes {
		if s.prefix.Contains(a) {
			return s.scope
		}
	}
	return "public"
}

// ---------------------------------------------------------------------------
// Adresse MAC

// MACLookup décrit une adresse MAC saisie à la main.
type MACLookup struct {
	MAC string `json:"mac"` // forme normalisée AA:BB:CC:DD:EE:FF
	// Partial : seul le préfixe constructeur a été saisi.
	Partial bool           `json:"partial,omitempty"`
	Vendor  string         `json:"vendor,omitempty"` // nom court du constructeur
	Info    *model.MACInfo `json:"info"`
	// Devices : appareils du scan qui portent cette adresse (ou ce préfixe).
	Devices []MACDevice `json:"devices,omitempty"`
}

// MACDevice est un appareil du scan retrouvé par son adresse MAC.
type MACDevice struct {
	IP   string `json:"ip"`
	Name string `json:"name,omitempty"`
	MAC  string `json:"mac"`
}

// LookupMAC identifie une adresse MAC, ou un préfixe d'au moins six
// chiffres : constructeur, nature (usine, aléatoire, virtuelle, routeur
// redondant), et les appareils du scan qui la portent. Toutes les écritures
// sont admises : AA:BB:CC:DD:EE:FF, aa-bb-cc-dd-ee-ff, aabb.ccdd.eeff.
func (a *App) LookupMAC(mac string) (MACLookup, error) {
	hex := strings.Map(func(r rune) rune {
		switch {
		case r >= '0' && r <= '9', r >= 'A' && r <= 'F':
			return r
		case r >= 'a' && r <= 'f':
			return r - 32
		case r == ':' || r == '-' || r == '.' || r == ' ':
			return -1
		}
		return 'X'
	}, strings.TrimSpace(mac))
	if strings.ContainsRune(hex, 'X') || len(hex) < 6 || len(hex) > 12 {
		return MACLookup{}, errors.New("adresse MAC invalide : au moins les six premiers chiffres hexadécimaux")
	}
	out := MACLookup{Partial: len(hex) < 12}
	prefix := hex
	hex += strings.Repeat("0", 12-len(hex))
	parts := make([]string, 0, 6)
	for i := 0; i < 12; i += 2 {
		parts = append(parts, hex[i:i+2])
	}
	out.MAC = strings.Join(parts, ":")
	out.Info = oui.Analyze(out.MAC)
	if out.Info == nil {
		return MACLookup{}, errors.New("adresse MAC invalide")
	}
	out.Vendor = oui.ShortName(out.Info.Vendor)
	if out.Partial {
		// D'un préfixe, on ne tire que le constructeur.
		out.Info = &model.MACInfo{Vendor: out.Info.Vendor, Kind: out.Info.Kind, LocallyAdministered: out.Info.LocallyAdministered, Virtual: out.Info.Virtual}
		out.MAC = strings.Join(parts[:(len(prefix)+1)/2], ":")
	}
	for _, d := range a.engine.Devices() {
		if flat := strings.ReplaceAll(strings.ToUpper(d.MAC), ":", ""); flat != "" && strings.HasPrefix(flat, prefix) {
			out.Devices = append(out.Devices, MACDevice{IP: d.IP, Name: d.Name, MAC: d.MAC})
			if len(out.Devices) >= 50 {
				break
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// Réveil

// WakeResult est l'issue d'un réveil suivi.
type WakeResult struct {
	IP      string  `json:"ip"`
	Up      bool    `json:"up"`
	Seconds float64 `json:"seconds"`
	Method  string  `json:"method,omitempty"` // ce qui a répondu
	Stopped bool    `json:"stopped,omitempty"`
}

// wakeWait : durée maximale d'attente du réveil.
var wakeWait = 3 * time.Minute

// WakeAndWait envoie un paquet de réveil puis guette l'appareil jusqu'à ce
// qu'il réponde (ICMP, ARP ou TCP) ou que trois minutes passent. L'attente
// est publiée chaque seconde par l'événement "tool:wake" ;
// StopTool("wake:<ip>") l'interrompt.
func (a *App) WakeAndWait(mac, ip string) (WakeResult, error) {
	addr, err := parseTarget(ip)
	if err != nil {
		return WakeResult{}, err
	}
	ip = addr.String()
	out := WakeResult{IP: ip}
	p := &pinger{probes: systemPing, addr: addr, mode: PingAuto, ports: a.pingPorts(ip, 0)}
	if a.demo.Load() {
		p.probes, p.link = a.demoPing(), &hostdisc.Link{}
	} else {
		if err := a.WakeOnLAN(mac); err != nil {
			return WakeResult{}, err
		}
		if hostdisc.ARPSupported() {
			p.link = hostdisc.LinkOf(linksFn(), addr)
		}
	}
	ctx, done := a.startTool("wake:"+ip, wakeWait)
	defer done()
	start := time.Now()
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		r := p.once(ctx)
		el := math.Round(time.Since(start).Seconds())
		if r.OK {
			out.Up, out.Seconds, out.Method = true, el, r.Method
			a.platform.Emit("tool:wake", map[string]any{"ip": ip, "seconds": el, "up": true})
			return out, nil
		}
		if ctx.Err() != nil {
			out.Seconds = el
			out.Stopped = time.Since(start) < wakeWait
			return out, nil
		}
		a.platform.Emit("tool:wake", map[string]any{"ip": ip, "seconds": el, "up": false})
		select {
		case <-t.C:
		case <-ctx.Done():
		}
	}
}

// ---------------------------------------------------------------------------
// Plan d'adressage

// PlanAddr est une adresse occupée du plan d'adressage.
type PlanAddr struct {
	IP     string `json:"ip"`
	Name   string `json:"name,omitempty"`
	Online bool   `json:"online"`
	Role   string `json:"role,omitempty"` // "gateway" ou "self"
}

// PlanRange est une plage d'adresses libres d'un seul tenant.
type PlanRange struct {
	From  string `json:"from"`
	To    string `json:"to"`
	Count int    `json:"count"`
}

// AddressPlan est l'occupation d'un sous-réseau d'après le scan affiché.
type AddressPlan struct {
	CIDR  string     `json:"cidr"`
	First string     `json:"first"`
	Hosts int        `json:"hosts"` // adresses d'hôtes du sous-réseau
	Used  []PlanAddr `json:"used"`
	Free  int        `json:"free"`
	// Ranges : plages libres, de la plus grande à la plus petite.
	Ranges []PlanRange `json:"ranges"`
}

// planMaxBits : plus grand sous-réseau détaillé (un /20, 4094 hôtes).
const planMaxBits = 20

// GetAddressPlan dresse le plan d'adressage d'un sous-réseau : adresses
// prises par les appareils du scan affiché, adresses libres et plages
// libres. « Libre » veut dire « rien n'y a répondu » : un appareil éteint
// ou muet le jour du scan n'y figure pas.
func (a *App) GetAddressPlan(cidr string) (AddressPlan, error) {
	return addressPlan(cidr, a.engine.Devices())
}

func addressPlan(cidr string, devices []model.Device) (AddressPlan, error) {
	sub, err := subnetCalc(cidr)
	if err != nil {
		return AddressPlan{}, err
	}
	if sub.Bits < planMaxBits {
		return AddressPlan{}, fmt.Errorf("sous-réseau trop grand : au plus un /%d", planMaxBits)
	}
	if sub.Bits > 30 {
		return AddressPlan{}, errors.New("sous-réseau trop petit")
	}
	prefix := netip.MustParsePrefix(sub.CIDR)
	out := AddressPlan{CIDR: sub.CIDR, First: sub.First, Hosts: int(sub.Hosts), Used: []PlanAddr{}, Ranges: []PlanRange{}}
	used := map[netip.Addr]bool{}
	for _, d := range devices {
		addr, err := netip.ParseAddr(d.IP)
		if err != nil || !prefix.Contains(addr) || d.Status == model.StatusGone || used[addr] {
			continue
		}
		used[addr] = true
		role := ""
		if d.IsGateway {
			role = "gateway"
		} else if d.IsSelf {
			role = "self"
		}
		out.Used = append(out.Used, PlanAddr{IP: d.IP, Name: d.Name, Online: d.Online, Role: role})
	}
	sort.Slice(out.Used, func(i, j int) bool {
		ai, _ := netip.ParseAddr(out.Used[i].IP)
		aj, _ := netip.ParseAddr(out.Used[j].IP)
		return ai.Less(aj)
	})
	first := netip.MustParseAddr(sub.First)
	last := netip.MustParseAddr(sub.Last)
	var from, prev netip.Addr
	count := 0
	flush := func() {
		if count > 0 {
			out.Ranges = append(out.Ranges, PlanRange{From: from.String(), To: prev.String(), Count: count})
			out.Free += count
		}
		count = 0
	}
	for addr := first; ; addr = addr.Next() {
		if used[addr] {
			flush()
		} else {
			if count == 0 {
				from = addr
			}
			prev = addr
			count++
		}
		if addr == last {
			break
		}
	}
	flush()
	sort.SliceStable(out.Ranges, func(i, j int) bool { return out.Ranges[i].Count > out.Ranges[j].Count })
	return out, nil
}
