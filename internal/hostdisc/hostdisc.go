// Package hostdisc trouve les hôtes actifs : résolution ARP sur le lien
// local, écho ICMP, et sondes TCP en dernier recours.
package hostdisc

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
)

// Host est un hôte détecté actif.
type Host struct {
	IP     netip.Addr
	MAC    string        // AA:BB:CC:DD:EE:FF, vide si inconnue
	RTT    time.Duration // 0 si non mesuré
	TTL    int           // TTL de la réponse ICMP, 0 si inconnu
	Method string        // "arp", "icmp", "tcp" ou "neighbor"
}

// Link est un sous-réseau directement connecté où une réponse ARP fait
// preuve : celui d'une carte Ethernet ou Wi-Fi. Les tunnels n'en sont pas :
// une carte VPN répond elle-même en ARP pour toutes les adresses, ou n'a pas
// d'ARP du tout.
type Link struct {
	Prefix netip.Prefix // sous-réseau de l'interface
	Source netip.Addr   // adresse du poste sur cette interface : source de l'ARP
	Index  int          // index de l'interface dans le système, 0 si inconnu
}

// edge dit si a est l'adresse de réseau ou l'adresse de diffusion du lien :
// aucun hôte ne les porte.
func (l Link) edge(a netip.Addr) bool {
	if !l.Prefix.Addr().Is4() || l.Prefix.Bits() >= 31 {
		return false
	}
	sub := l.Prefix.Masked()
	if a == sub.Addr() {
		return true
	}
	last := sub.Addr().As4()
	for i := sub.Bits(); i < 32; i++ {
		last[i/8] |= 1 << (7 - i%8)
	}
	return a == netip.AddrFrom4(last)
}

// Neighbor est une ligne de la table de voisinage du système.
type Neighbor struct {
	IP    netip.Addr
	MAC   string // AA:BB:CC:DD:EE:FF
	Index int    // index de l'interface qui a appris l'adresse, 0 si inconnu
}

// Options règle le balayage.
type Options struct {
	Timeout     time.Duration // délai d'un écho ICMP
	TCPTimeout  time.Duration // délai d'une sonde TCP
	Concurrency int           // adresses sondées en parallèle
	// Liens où tenter l'ARP. Quand deux liens contiennent la même cible (deux
	// cartes sur le même réseau), le premier de la liste est utilisé : mettre
	// en tête l'interface choisie pour le scan.
	Links    []Link
	TCPPorts []int // ports des sondes TCP de dernier recours
	// Pace : délai entre deux adresses mises en route. Une demande ARP part
	// en diffusion ; lancées toutes au même instant, une borne Wi-Fi n'en
	// relaie qu'une partie à ses clients. Sweep applique DefaultPace quand
	// la valeur est nulle ; une valeur négative supprime l'étalement.
	Pace time.Duration
}

// DefaultPace étale le départ des sondes : un réseau de 254 adresses est
// lancé en une seconde au lieu d'un instant.
const DefaultPace = 4 * time.Millisecond

// secondChanceMax : nombre de cibles au-delà duquel les adresses restées
// muettes à l'ARP ne sont pas réinterrogées — le balayage d'une grande plage
// presque vide y doublerait de durée.
const secondChanceMax = 1024

// DefaultTCPPorts : ports sondés quand ni l'ARP ni l'ICMP ne répondent.
var DefaultTCPPorts = []int{80, 443, 22, 445, 3389, 135, 8080, 53}

// arpVerdict est l'issue d'une interrogation ARP.
type arpVerdict int

const (
	arpFound    arpVerdict = iota // l'hôte a répondu
	arpAbsent                     // personne n'a répondu : l'hôte n'est pas sur le lien
	arpUnusable                   // l'ARP n'a pas pu être tenté depuis ce poste
)

// outcome est la conclusion du sondage d'une adresse.
type outcome int

const (
	hostFound  outcome = iota // l'hôte a répondu
	hostSilent                // rien n'a répondu, sans preuve qu'il soit absent
	hostAbsent                // preuve d'absence : pas de réponse à l'ARP direct
)

// probes réunit ce que le balayage demande au système ; les tests y
// substituent un réseau imaginaire.
type probes struct {
	// arp interroge l'hôte en ARP depuis l'adresse src du poste ; nil quand
	// le système n'offre pas d'ARP actif.
	arp       func(ip, src netip.Addr) (string, arpVerdict)
	ping      func(ctx context.Context, ip netip.Addr, timeout time.Duration) (time.Duration, int, bool)
	tcp       func(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) (time.Duration, bool)
	neighbors func() []Neighbor
}

func systemProbes() probes {
	p := probes{ping: Ping, tcp: tcpAlive, neighbors: Neighbors}
	if arpSupported {
		p.arp = arpResolve
	}
	return p
}

func (o *Options) defaults() {
	if o.Timeout <= 0 {
		o.Timeout = 900 * time.Millisecond
	}
	if o.TCPTimeout <= 0 {
		o.TCPTimeout = tcpProbeTimeout
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 192
	}
	if len(o.TCPPorts) == 0 {
		o.TCPPorts = DefaultTCPPorts
	}
}

// link rend le lien sur lequel se trouve a, nil si l'adresse est ailleurs
// (derrière un routeur, ou sur un tunnel).
func (o *Options) link(a netip.Addr) *Link { return LinkOf(o.Links, a) }

// LinkOf rend, parmi links, le lien sur lequel se trouve a (le premier s'il
// y en a plusieurs) ; nil si l'adresse est ailleurs : derrière un routeur ou
// sur un tunnel, là où son adresse MAC ne parvient pas à ce poste.
func LinkOf(links []Link, a netip.Addr) *Link {
	for i := range links {
		if links[i].Prefix.Contains(a) {
			return &links[i]
		}
	}
	return nil
}

// LateMAC cherche l'adresse MAC d'un hôte dont on sait déjà, par un autre
// moyen, qu'il est là : il s'est annoncé, ou il répond au ping ou en TCP. Le
// balayage peut l'avoir manqué — certains appareils ne répondent pas à la
// salve d'interrogations ARP (veille Wi-Fi, borne qui filtre la diffusion) —
// alors que Windows, lui, a dû apprendre sa MAC pour lui parler.
//
// ask : interroger d'abord l'hôte en ARP, seul cette fois ; sinon, ou sans
// réponse, la table de voisinage du système est lue, sur l'interface du lien
// seulement. method vaut "arp" ou "neighbor" ; mac est vide si l'hôte n'est
// sur aucun des liens ou si rien ne donne son adresse.
func LateMAC(ip netip.Addr, links []Link, ask bool) (mac, method string) {
	return lateMAC(ip, links, ask, systemProbes())
}

func lateMAC(ip netip.Addr, links []Link, ask bool, sys probes) (mac, method string) {
	link := LinkOf(links, ip)
	if link == nil || link.edge(ip) {
		return "", ""
	}
	if ask && sys.arp != nil {
		if mac, verdict := sys.arp(ip, link.Source); verdict == arpFound && mac != "" {
			return mac, "arp"
		}
	}
	for _, n := range sys.neighbors() {
		if n.IP == ip && n.MAC != "" && link.learned(n) {
			return n.MAC, "neighbor"
		}
	}
	return "", ""
}

// learned dit si une ligne de la table de voisinage a été apprise par
// l'interface de ce lien. Une carte VPN remplit la table d'adresses qu'elle
// invente, et une seconde carte sur le même réseau a ses propres souvenirs.
// Sans index d'un côté ou de l'autre, la ligne est acceptée.
func (l Link) learned(n Neighbor) bool {
	return l.Index == 0 || n.Index == 0 || n.Index == l.Index
}

// Sweep sonde toutes les cibles. onHost est appelé pour chaque hôte actif
// (éventuellement une seconde fois si sa MAC est apprise après coup) ;
// onProgress reçoit le nombre d'adresses déjà traitées. Les deux peuvent
// être appelés depuis plusieurs goroutines.
func Sweep(ctx context.Context, targets []netip.Addr, opts Options, onHost func(Host), onProgress func(done int)) {
	if opts.Pace == 0 {
		opts.Pace = DefaultPace
	}
	sweep(ctx, targets, opts, systemProbes(), onHost, onProgress)
}

func sweep(ctx context.Context, targets []netip.Addr, opts Options, sys probes, onHost func(Host), onProgress func(done int)) {
	opts.defaults()
	// Ce que le système savait avant le balayage : voir plus bas.
	before := map[Neighbor]struct{}{}
	for _, n := range sys.neighbors() {
		before[n] = struct{}{}
	}
	var (
		done   atomic.Int64
		mu     sync.Mutex
		alive  = map[netip.Addr]string{}   // IP → MAC connue
		absent = map[netip.Addr]struct{}{} // l'ARP direct a conclu à l'absence
	)
	// pass sonde une liste d'adresses, en étalant leur mise en route.
	pass := func(list []netip.Addr, count bool) {
		var wg sync.WaitGroup
		jobs := make(chan netip.Addr)
		workers := opts.Concurrency
		if workers > len(list) {
			workers = len(list)
		}
		for i := 0; i < workers; i++ {
			wg.Add(1)
			go func() {
				defer crashlog.Recover("hostdisc.Sweep")
				defer wg.Done()
				for ip := range jobs {
					func() {
						// Une erreur interne sur une adresse n'arrête pas le balayage.
						defer crashlog.Recover("détection d'un hôte")
						switch h, result := probe(ctx, ip, &opts, sys); result {
						case hostFound:
							mu.Lock()
							alive[ip] = h.MAC
							delete(absent, ip)
							mu.Unlock()
							onHost(h)
						case hostAbsent:
							mu.Lock()
							absent[ip] = struct{}{}
							mu.Unlock()
						}
					}()
					if count && onProgress != nil {
						onProgress(int(done.Add(1)))
					}
				}
			}()
		}
		var pace <-chan time.Time
		if opts.Pace > 0 {
			tick := time.NewTicker(opts.Pace)
			defer tick.Stop()
			pace = tick.C
		}
	feed:
		for i, ip := range list {
			if pace != nil && i > 0 {
				select {
				case <-pace:
				case <-ctx.Done():
					break feed
				}
			}
			select {
			case jobs <- ip:
			case <-ctx.Done():
				break feed
			}
		}
		close(jobs)
		wg.Wait()
	}
	pass(targets, true)
	if ctx.Err() != nil {
		return
	}

	// Seconde demande aux adresses du lien restées muettes. Une demande ARP
	// part en diffusion, sans accusé de réception : sur un réseau Wi-Fi, un
	// appareil en veille peut manquer les trois essais que Windows enchaîne
	// en trois secondes. Reposée quelques secondes plus tard, la question
	// trouve la plupart de ceux que la première a manqués.
	if len(targets) <= secondChanceMax {
		mu.Lock()
		again := make([]netip.Addr, 0, len(absent))
		for ip := range absent {
			again = append(again, ip)
		}
		mu.Unlock()
		sort.Slice(again, func(i, j int) bool { return again[i].Less(again[j]) })
		pass(again, false)
		if ctx.Err() != nil {
			return
		}
	}

	// La table de voisinage du système complète le tableau : MAC des hôtes
	// vus sans ARP explicite, et hôtes silencieux à l'ICMP mais présents sur
	// le lien.
	table := sys.neighbors()
	if len(table) == 0 {
		return
	}
	inScope := make(map[netip.Addr]struct{}, len(targets))
	for _, t := range targets {
		inScope[t] = struct{}{}
	}
	for _, n := range table {
		if _, ok := inScope[n.IP]; !ok {
			continue
		}
		// L'ARP direct vient de conclure à l'absence : il est plus récent
		// que la table, qui garde un moment le souvenir d'un hôte parti. Une
		// ligne qui n'y était pas avant le balayage, ou dont la MAC a changé
		// depuis, n'est pas un souvenir : l'hôte a parlé pendant le balayage
		// (il a lui-même interrogé ce poste, ou répondu trop tard à l'ARP).
		if _, gone := absent[n.IP]; gone {
			if _, old := before[n]; old {
				continue
			}
		}
		// Seules comptent les lignes apprises par l'interface du lien.
		link := opts.link(n.IP)
		if link == nil || link.edge(n.IP) || !link.learned(n) {
			continue
		}
		if known, isAlive := alive[n.IP]; !isAlive || known == "" {
			onHost(Host{IP: n.IP, MAC: n.MAC, Method: "neighbor"})
		}
	}
}

func probe(ctx context.Context, ip netip.Addr, opts *Options, sys probes) (Host, outcome) {
	h := Host{IP: ip}
	if ctx.Err() != nil {
		return h, hostSilent
	}
	link := opts.link(ip)
	if link != nil && link.edge(ip) {
		// Adresse de réseau ou de diffusion : tout le monde y répond,
		// personne ne la porte.
		return h, hostAbsent
	}
	alive := false
	if link != nil && sys.arp != nil {
		switch mac, verdict := sys.arp(ip, link.Source); verdict {
		case arpFound:
			alive = true
			h.MAC = mac
			h.Method = "arp"
		case arpAbsent:
			// Sur le lien local, un hôte qui ne répond pas à l'ARP est absent.
			return h, hostAbsent
		case arpUnusable:
			// L'ARP ne fonctionne pas depuis ce poste : l'ICMP et le TCP
			// décident, comme pour un hôte hors du lien.
		}
	}
	tries := 1
	if link == nil {
		tries = 2
	}
	for i := 0; i < tries && ctx.Err() == nil; i++ {
		if rtt, ttl, ok := sys.ping(ctx, ip, opts.Timeout); ok {
			h.RTT, h.TTL = rtt, ttl
			if !alive {
				h.Method = "icmp"
			}
			alive = true
			break
		}
	}
	if !alive && ctx.Err() == nil {
		if rtt, ok := sys.tcp(ctx, ip, opts.TCPPorts, opts.TCPTimeout); ok {
			h.RTT = rtt
			h.Method = "tcp"
			alive = true
		}
	}
	if alive {
		return h, hostFound
	}
	return h, hostSilent
}

// tcpAlive tente des connexions TCP : un port ouvert ou un refus explicite
// (RST) prouvent tous deux que l'hôte existe.
func tcpAlive(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) (time.Duration, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type res struct {
		rtt time.Duration
		ok  bool
	}
	ch := make(chan res, len(ports))
	for _, p := range ports {
		go func(p int) {
			defer crashlog.Recover("hostdisc.tcpAlive")
			start := time.Now()
			d := net.Dialer{}
			c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), strconv.Itoa(p)))
			if err == nil {
				c.Close()
				ch <- res{time.Since(start), true}
				return
			}
			ch <- res{time.Since(start), isRefused(err)}
		}(p)
	}
	for range ports {
		if r := <-ch; r.ok {
			return r.rtt, true
		}
	}
	return 0, false
}

// Hop est une étape d'un traceroute.
type Hop struct {
	N       int     `json:"n"`
	IP      string  `json:"ip,omitempty"`
	RTTMs   float64 `json:"rttMs,omitempty"`
	Timeout bool    `json:"timeout,omitempty"`
	Final   bool    `json:"final,omitempty"`
}

// Traceroute suit le chemin jusqu'à la cible, saut par saut.
func Traceroute(ctx context.Context, ip netip.Addr, maxHops int, timeout time.Duration, onHop func(Hop)) error {
	if maxHops <= 0 {
		maxHops = 30
	}
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	misses := 0
	for ttl := 1; ttl <= maxHops; ttl++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hop, err := traceHop(ctx, ip, ttl, timeout)
		if err != nil {
			return err
		}
		hop.N = ttl
		onHop(hop)
		if hop.Final {
			return nil
		}
		if hop.Timeout {
			misses++
			if misses >= 8 {
				return nil // chemin filtré : inutile d'insister
			}
		} else {
			misses = 0
		}
	}
	return nil
}
