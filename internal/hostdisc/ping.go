package hostdisc

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
)

// Pings qui ne passent pas par ICMP. Beaucoup d'appareils ignorent l'écho
// ICMP (pare-feu de Windows, téléphones, objets connectés) alors qu'ils sont
// bien là : sur le même réseau, aucun ne peut refuser de répondre en ARP, et
// au-delà d'un routeur, un port TCP répond, ouvert ou fermé.

// ErrARPUnsupported : le ping ARP n'existe pas sur ce système.
var ErrARPUnsupported = errors.New("ping ARP indisponible sur ce système")

// ErrARPOffLink : l'adresse n'est pas sur un réseau directement connecté.
var ErrARPOffLink = errors.New("ping ARP impossible : cette adresse n'est pas sur le même réseau que ce poste")

// ARPSupported dit si le ping ARP existe sur ce système.
func ARPSupported() bool { return arpSupported }

// arpProbeFn est remplacée dans les essais.
var arpProbeFn = arpProbe

type arpCall struct {
	done    chan struct{}
	start   time.Time
	mac     string
	verdict arpVerdict
}

// arpCalls : questions ARP en cours, par adresse. L'appel au système ne peut
// pas être interrompu et dure plusieurs secondes quand personne ne répond :
// un ping qui revient chaque seconde attend la question en cours au lieu
// d'en empiler de nouvelles.
var arpCalls sync.Map

// ARPPing demande à un hôte du même réseau son adresse MAC, sur le fil, et
// mesure le temps de la réponse. link est le réseau local qui porte
// l'adresse (LinkOf) ; ErrARPOffLink s'il n'y en a pas.
func ARPPing(ctx context.Context, ip netip.Addr, link *Link, timeout time.Duration) (mac string, rtt time.Duration, ok bool, err error) {
	if !arpSupported {
		return "", 0, false, ErrARPUnsupported
	}
	if link == nil || !ip.Is4() || link.edge(ip) {
		return "", 0, false, ErrARPOffLink
	}
	c := &arpCall{done: make(chan struct{}), start: time.Now()}
	if prev, running := arpCalls.LoadOrStore(ip, c); running {
		c = prev.(*arpCall)
	} else {
		l := *link
		go func() {
			defer close(c.done)
			defer arpCalls.Delete(ip)
			defer crashlog.Recover("hostdisc.ARPPing")
			var took time.Duration
			c.mac, took, c.verdict = arpProbeFn(ip, l)
			if took > 0 {
				c.start = time.Now().Add(-took)
			}
		}()
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-c.done:
		if c.verdict == arpFound {
			return c.mac, time.Since(c.start), true, nil
		}
		if c.verdict == arpUnusable {
			return "", 0, false, ErrARPOffLink
		}
	case <-t.C:
	case <-ctx.Done():
	}
	return "", 0, false, nil
}

// TCPResult est la réponse d'un ping TCP.
type TCPResult struct {
	Port int
	RTT  time.Duration
	// Open : la connexion a été acceptée. Faux : elle a été refusée, ce qui
	// prouve tout autant que l'hôte est là.
	Open bool
}

// TCPPing tente une connexion TCP sur chacun des ports, en parallèle, et
// retourne la première réponse : une connexion acceptée ou un refus
// explicite. Le temps mesuré est celui de la poignée de main.
func TCPPing(ctx context.Context, ip netip.Addr, ports []int, timeout time.Duration) (TCPResult, bool) {
	if len(ports) == 0 {
		return TCPResult{}, false
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	type res struct {
		r  TCPResult
		ok bool
	}
	ch := make(chan res, len(ports))
	for _, p := range ports {
		go func(p int) {
			defer crashlog.Recover("hostdisc.TCPPing")
			start := time.Now()
			d := net.Dialer{}
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), strconv.Itoa(p)))
			if err == nil {
				// Fermeture franche : pas de demi-connexion laissée à l'hôte.
				if tc, ok := c.(*net.TCPConn); ok {
					_ = tc.SetLinger(0)
				}
				c.Close()
				ch <- res{TCPResult{Port: p, RTT: time.Since(start), Open: true}, true}
				return
			}
			ch <- res{TCPResult{Port: p, RTT: time.Since(start)}, isRefused(err)}
		}(p)
	}
	var refused *TCPResult
	for range ports {
		r := <-ch
		if !r.ok {
			continue
		}
		if r.r.Open {
			return r.r, true
		}
		if refused == nil {
			rr := r.r
			refused = &rr
		}
	}
	if refused != nil {
		return *refused, true
	}
	return TCPResult{}, false
}
