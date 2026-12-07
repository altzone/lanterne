// Package hostdisc trouve les hôtes actifs : résolution ARP sur le lien
// local, écho ICMP, et sondes TCP en dernier recours.
package hostdisc

import (
	"context"
	"github.com/altzone/lanterne/internal/crashlog"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Host est un hôte détecté actif.
type Host struct {
	IP     netip.Addr
	MAC    string        // AA:BB:CC:DD:EE:FF, vide si inconnue
	RTT    time.Duration // 0 si non mesuré
	TTL    int           // TTL de la réponse ICMP, 0 si inconnu
	Method string        // "arp", "icmp", "tcp" ou "neighbor"
}

// Options règle le balayage.
type Options struct {
	Timeout     time.Duration  // délai d'un écho ICMP
	TCPTimeout  time.Duration  // délai d'une sonde TCP
	Concurrency int            // adresses sondées en parallèle
	OnLink      []netip.Prefix // sous-réseaux directement connectés (ARP possible)
	SourceIP    netip.Addr     // adresse locale à utiliser pour l'ARP
	TCPPorts    []int          // ports des sondes TCP de dernier recours
}

// DefaultTCPPorts : ports sondés quand ni l'ARP ni l'ICMP ne répondent.
var DefaultTCPPorts = []int{80, 443, 22, 445, 3389, 135, 8080, 53}

// arpVerdict est l'issue d'une interrogation ARP.
type arpVerdict int

const (
	arpFound    arpVerdict = iota // l'hôte a répondu
	arpAbsent                     // personne n'a répondu : l'hôte n'est pas sur le lien
	arpUnusable                   // l'ARP n'a pas pu être tenté depuis ce poste
)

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

func (o *Options) onLink(a netip.Addr) bool {
	for _, p := range o.OnLink {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// Sweep sonde toutes les cibles. onHost est appelé pour chaque hôte actif
// (éventuellement une seconde fois si sa MAC est apprise après coup) ;
// onProgress reçoit le nombre d'adresses déjà traitées. Les deux peuvent
// être appelés depuis plusieurs goroutines.
func Sweep(ctx context.Context, targets []netip.Addr, opts Options, onHost func(Host), onProgress func(done int)) {
	opts.defaults()
	var (
		wg    sync.WaitGroup
		done  atomic.Int64
		mu    sync.Mutex
		alive = map[netip.Addr]string{} // IP → MAC connue
	)
	jobs := make(chan netip.Addr)
	workers := opts.Concurrency
	if workers > len(targets) {
		workers = len(targets)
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
					if h, ok := probe(ctx, ip, &opts); ok {
						mu.Lock()
						alive[ip] = h.MAC
						mu.Unlock()
						onHost(h)
					}
				}()
				if onProgress != nil {
					onProgress(int(done.Add(1)))
				}
			}
		}()
	}
feed:
	for _, ip := range targets {
		select {
		case jobs <- ip:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if ctx.Err() != nil {
		return
	}

	// La table de voisinage du système complète le tableau : MAC des hôtes
	// vus sans ARP explicite, et hôtes silencieux à l'ICMP mais présents sur
	// le lien.
	table := Neighbors()
	if len(table) == 0 {
		return
	}
	inScope := make(map[netip.Addr]struct{}, len(targets))
	for _, t := range targets {
		inScope[t] = struct{}{}
	}
	for ip, mac := range table {
		if _, ok := inScope[ip]; !ok {
			continue
		}
		known, isAlive := alive[ip]
		switch {
		case !isAlive:
			onHost(Host{IP: ip, MAC: mac, Method: "neighbor"})
		case known == "":
			onHost(Host{IP: ip, MAC: mac, Method: "neighbor"})
		}
	}
}

func probe(ctx context.Context, ip netip.Addr, opts *Options) (Host, bool) {
	h := Host{IP: ip}
	if ctx.Err() != nil {
		return h, false
	}
	onLink := opts.onLink(ip)
	alive := false
	if onLink && arpSupported {
		switch mac, verdict := arpResolve(ip, opts.SourceIP); verdict {
		case arpFound:
			alive = true
			h.MAC = mac
			h.Method = "arp"
		case arpAbsent:
			// Sur le lien local, un hôte qui ne répond pas à l'ARP est absent.
			return h, false
		case arpUnusable:
			// L'ARP ne fonctionne pas depuis ce poste : l'ICMP et le TCP
			// décident, comme pour un hôte hors du lien.
		}
	}
	tries := 1
	if !onLink {
		tries = 2
	}
	for i := 0; i < tries && ctx.Err() == nil; i++ {
		if rtt, ttl, ok := Ping(ctx, ip, opts.Timeout); ok {
			h.RTT, h.TTL = rtt, ttl
			if !alive {
				h.Method = "icmp"
			}
			alive = true
			break
		}
	}
	if !alive && ctx.Err() == nil {
		if rtt, ok := tcpAlive(ctx, ip, opts.TCPPorts, opts.TCPTimeout); ok {
			h.RTT = rtt
			h.Method = "tcp"
			alive = true
		}
	}
	return h, alive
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
