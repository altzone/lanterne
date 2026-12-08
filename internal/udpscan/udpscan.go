// Package udpscan cherche les services UDP d'un hôte en leur parlant leur
// propre langue.
//
// Un port UDP fermé ne répond pas toujours, un port ouvert ne répond qu'à
// une requête qu'il comprend : balayer des ports UDP « à vide » ne donne que
// des « peut-être ». Ici, chaque service connu reçoit une vraie requête de
// son protocole, anodine et en lecture seule ; n'est rapporté que ce qui a
// répondu. Le résultat est court, sûr, et tombe en une à deux secondes.
package udpscan

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
)

// Result est un service UDP qui a répondu.
type Result struct {
	Port int `json:"port"`
	// ID : identifiant stable du service ("dns", "ntp", "ike"...).
	ID   string `json:"id"`
	Name string `json:"name"` // nom du protocole ("DNS", "IKE NAT-T")
	// Note : ce que la réponse apprend, sous forme de code ("ntp.stratum",
	// "dns.recursive", "server"...), et Value la valeur qui l'accompagne.
	Note  string `json:"note,omitempty"`
	Value string `json:"value,omitempty"`
}

// Service décrit une sonde du catalogue (pour l'interface).
type Service struct {
	Port int    `json:"port"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Options règle un scan.
type Options struct {
	// Timeout : attente totale des réponses (1,5 s si nul).
	Timeout time.Duration
}

// probe est une sonde : une ou plusieurs requêtes pour un port, et la
// lecture de la réponse.
type probe struct {
	port     int
	id       string
	name     string
	payloads func() [][]byte
	// read valide une réponse et en tire une description : un code, puis
	// éventuellement « | » et une valeur. Une réponse refusée est ignorée :
	// un écho ou un datagramme égaré ne compte pas.
	read func(resp []byte) (info string, ok bool)
	// claim reconnaît une réponse venue d'un autre port que celui de la
	// sonde (TFTP et SSDP répondent depuis un port éphémère).
	claim func(resp []byte) bool
}

// Services retourne le catalogue des services interrogés, par port.
func Services() []Service {
	out := make([]Service, 0, len(catalog))
	for _, p := range catalog {
		out = append(out, Service{Port: p.port, ID: p.id, Name: p.name})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out
}

// Scan interroge tous les services du catalogue sur un hôte et retourne ceux
// qui ont répondu, par port croissant.
func Scan(ctx context.Context, ip netip.Addr, opts Options) ([]Result, error) {
	return scan(ctx, ip, catalog, opts)
}

const (
	defaultTimeout = 1500 * time.Millisecond
	// resendAfter : délai avant de reposer la question aux ports restés muets.
	resendAfter = 450 * time.Millisecond
	// pace : intervalle entre deux envois, pour ne pas saturer un petit appareil.
	pace = 2 * time.Millisecond
)

func scan(ctx context.Context, ip netip.Addr, probes []probe, opts Options) ([]Result, error) {
	if !ip.Is4() {
		return nil, errIPv4
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	deadline, _ := ctx.Deadline()
	_ = conn.SetReadDeadline(deadline)
	stop := context.AfterFunc(ctx, func() { _ = conn.SetReadDeadline(time.Now()) })
	defer stop()

	byPort := make(map[int]*probe, len(probes))
	for i := range probes {
		byPort[probes[i].port] = &probes[i]
	}
	var (
		mu    sync.Mutex
		found = map[int]Result{}
	)
	answered := func(port int) bool {
		mu.Lock()
		defer mu.Unlock()
		_, ok := found[port]
		return ok
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		defer crashlog.Recover("udpscan.read")
		buf := make([]byte, 65535)
		target := net.IP(ip.AsSlice())
		for errs := 0; errs < 1000; {
			n, src, err := conn.ReadFromUDP(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					return
				}
				if ctx.Err() != nil {
					return
				}
				// Windows signale ainsi un « port inaccessible » ICMP : ce
				// n'est pas une réponse, et ce n'est pas une panne du socket.
				errs++
				continue
			}
			if !src.IP.Equal(target) || n == 0 {
				continue
			}
			resp := append([]byte(nil), buf[:n]...)
			p := byPort[src.Port]
			if p == nil || (p.read != nil && !accepts(p, resp)) {
				p = nil
				for i := range probes {
					if probes[i].claim != nil && probes[i].claim(resp) {
						p = &probes[i]
						break
					}
				}
			}
			if p == nil {
				continue
			}
			info := ""
			if p.read != nil {
				var ok bool
				if info, ok = p.read(resp); !ok {
					continue
				}
			}
			note, value, _ := strings.Cut(info, "|")
			mu.Lock()
			if old, seen := found[p.port]; !seen || (old.Note == "" && note != "") {
				found[p.port] = Result{Port: p.port, ID: p.id, Name: p.name, Note: note, Value: value}
			}
			mu.Unlock()
		}
	}()

	send := func(onlySilent bool) {
		for i := range probes {
			p := &probes[i]
			if onlySilent && answered(p.port) {
				continue
			}
			dst := &net.UDPAddr{IP: net.IP(ip.AsSlice()), Port: p.port}
			for _, payload := range p.payloads() {
				if ctx.Err() != nil {
					return
				}
				_, _ = conn.WriteToUDP(payload, dst)
				time.Sleep(pace)
			}
		}
	}
	send(false)
	select {
	case <-time.After(resendAfter):
		send(true)
	case <-ctx.Done():
	}
	<-done

	out := make([]Result, 0, len(found))
	for _, r := range found {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Port < out[j].Port })
	return out, nil
}

func accepts(p *probe, resp []byte) bool {
	_, ok := p.read(resp)
	return ok
}

type scanError string

func (e scanError) Error() string { return string(e) }

const errIPv4 = scanError("adresse IPv4 attendue")
