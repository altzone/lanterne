package engine

import (
	"context"
	"net"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/discovery"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/nmap"
	"github.com/altzone/lanterne/internal/portscan"
	"github.com/altzone/lanterne/internal/services"
	"github.com/altzone/lanterne/internal/snmp"
	"github.com/altzone/lanterne/internal/tlsaudit"
)

// hostBudget borne le temps total consacré à un hôte.
func hostBudget(profile string) time.Duration {
	switch profile {
	case model.ProfileQuick:
		return 30 * time.Second
	case model.ProfileDeep:
		return 6 * time.Minute
	}
	return 90 * time.Second
}

func snmpConfig(s model.Settings) snmp.Config {
	return snmp.Config{
		Port:        s.SNMP.Port,
		Communities: s.SNMP.Communities,
		V3:          s.SNMP.V3,
		Timeout:     time.Duration(s.SNMP.TimeoutMs) * time.Millisecond,
		Retries:     s.SNMP.Retries,
	}
}

func (e *Engine) enrich(sc *scan, ip string) { e.enrichKey(sc, ip, ip) }

// enrichKey analyse un hôte : noms, SNMP, ports, services, TLS, Nmap.
func (e *Engine) enrichKey(sc *scan, key, ip string) {
	ctx, cancel := context.WithTimeout(sc.ctx, hostBudget(sc.profile))
	defer cancel()
	var wg sync.WaitGroup

	// Adresse MAC d'un hôte que le balayage n'a pas vu répondre à l'ARP : il
	// est interrogé de nouveau, seul cette fois.
	wg.Add(1)
	go func() {
		defer crashlog.Recover("engine.enrichKey")
		defer wg.Done()
		e.resolveMAC(sc, key, ip, true)
	}()

	// Nom DNS inverse.
	wg.Add(1)
	go func() {
		defer crashlog.Recover("engine.enrichKey")
		defer wg.Done()
		rctx, rcancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer rcancel()
		names, err := net.DefaultResolver.LookupAddr(rctx, ip)
		if err != nil || len(names) == 0 {
			return
		}
		e.update(sc, key, func(d *model.Device) {
			for _, n := range names {
				n = strings.TrimSuffix(n, ".")
				if n != "" && n != ip {
					d.AddName("dns", n)
				}
			}
		})
	}()

	// Sondes de découverte unicast (NetBIOS...).
	if sc.settings.Discovery.Enabled {
		wg.Add(1)
		go func() {
			defer crashlog.Recover("engine.enrichKey")
			defer wg.Done()
			opts := e.discoveryOptions(sc.network, sc.settings)
			for _, f := range discovery.ProbeHost(ctx, ip, opts) {
				f := f
				if f.IP == "" {
					f.IP = ip
				}
				e.addFeed(f.Feed())
				e.update(sc, key, func(d *model.Device) {
					if f.MAC != "" && d.MAC == "" {
						d.MAC = f.MAC
					}
					f.Apply(d)
					d.AddSource(f.Protocol)
				})
			}
		}()
	}

	// SNMP.
	if sc.settings.SNMP.Enabled {
		wg.Add(1)
		go func() {
			defer crashlog.Recover("engine.enrichKey")
			defer wg.Done()
			depth := snmp.DepthFull
			if sc.profile == model.ProfileQuick {
				depth = snmp.DepthIdentity
			}
			info, err := snmp.Probe(ctx, ip, snmpConfig(sc.settings), depth)
			if err != nil || info == nil {
				return
			}
			e.update(sc, key, func(d *model.Device) {
				if d.SNMP != nil && info.Topology == nil {
					info.Topology = d.SNMP.Topology
				}
				d.SNMP = info
				d.AddSource("snmp")
				d.AddName("snmp", info.SysName)
				if info.Model != "" {
					d.Model = info.Model
				}
				if info.Serial != "" {
					d.Serial = info.Serial
				}
				if info.Firmware != "" {
					d.Firmware = info.Firmware
				}
			})
		}()
	}

	// Ports, services, TLS.
	timeout := time.Duration(sc.settings.ConnectTimeoutMs) * time.Millisecond
	open := portscan.Scan(ctx, ip, sc.ports, portscan.Options{Timeout: timeout}, func(p int) {
		e.update(sc, key, func(d *model.Device) {
			if !d.HasPort(p) {
				d.Ports = append(d.Ports, model.Port{Number: p, Proto: "tcp", Service: services.ServiceName(p)})
			}
		})
	})
	// Pour sonder ces ports, Windows a dû apprendre l'adresse MAC de l'hôte :
	// sa table de voisinage la donne, même s'il ne répond pas à l'ARP direct.
	e.resolveMAC(sc, key, ip, false)
	if ctx.Err() == nil {
		// Les ports relevés lors d'une analyse précédente et désormais fermés
		// disparaissent de la fiche.
		isOpen := make(map[int]bool, len(open))
		for _, p := range open {
			isOpen[p] = true
		}
		e.update(sc, key, func(d *model.Device) {
			ports := d.Ports[:0]
			for _, p := range d.Ports {
				if p.Proto == "udp" || isOpen[p.Number] {
					ports = append(ports, p)
				}
			}
			d.Ports = ports
			reports := d.TLS[:0]
			for _, r := range d.TLS {
				if isOpen[r.Port] {
					reports = append(reports, r)
				}
			}
			d.TLS = reports
			if len(open) > 0 {
				d.AddSource("tcp")
			}
		})
	}

	hostname := e.fqdnOf(key)
	var (
		idWG   sync.WaitGroup
		idSem  = make(chan struct{}, 6)
		tlsMu  sync.Mutex
		tlsSet = map[int]string{} // port → préambule STARTTLS ("" : TLS direct)
	)
	for _, p := range open {
		idWG.Add(1)
		go func(p int) {
			defer crashlog.Recover("engine.enrichKey")
			defer idWG.Done()
			select {
			case idSem <- struct{}{}:
				defer func() { <-idSem }()
			case <-ctx.Done():
				return
			}
			// Le PJL n'est jamais envoyé : sur une imprimante à tickets, il
			// sortirait sur papier.
			res := services.Identify(ctx, ip, p, services.Options{Timeout: 2 * timeout, Hostname: hostname, SkipPJL: true})
			res.Number = p
			if res.Proto == "" {
				res.Proto = "tcp"
			}
			if res.Service == "" {
				res.Service = services.ServiceName(p)
			}
			if startTLS, ok := tlsaudit.ForPort(res); ok {
				tlsMu.Lock()
				tlsSet[p] = startTLS
				tlsMu.Unlock()
			}
			e.update(sc, key, func(d *model.Device) {
				upsertPort(d, res)
				if n := res.Extra["ntlm.computer"]; n != "" {
					d.AddName("smb", n)
				}
				if n := res.Extra["ntlm.dnsComputer"]; n != "" {
					d.AddName("dns", n)
				}
			})
		}(p)
	}
	idWG.Wait()

	if sc.settings.TLS.Enabled && ctx.Err() == nil {
		var tlsPorts []int
		for p := range tlsSet {
			tlsPorts = append(tlsPorts, p)
		}
		sort.Ints(tlsPorts)
		names := e.namesOf(key)
		deep := sc.profile == model.ProfileDeep || sc.settings.TLS.Deep
		tlsSem := make(chan struct{}, 3)
		var tlsWG sync.WaitGroup
		for _, p := range tlsPorts {
			tlsWG.Add(1)
			go func(p int, startTLS string) {
				defer crashlog.Recover("engine.enrichKey")
				defer tlsWG.Done()
				select {
				case tlsSem <- struct{}{}:
					defer func() { <-tlsSem }()
				case <-ctx.Done():
					return
				}
				rep := tlsaudit.Audit(ctx, ip, p, tlsaudit.Options{
					ServerName: hostname, Names: names, StartTLS: startTLS, Deep: deep, Timeout: 3 * timeout,
				})
				if rep == nil || (rep.Error != "" && rep.Cert == nil) {
					return // pas de TLS sur ce port finalement
				}
				rep.Port = p
				e.update(sc, key, func(d *model.Device) {
					upsertTLS(d, *rep)
					if rep.Cert != nil {
						if cn := rep.Cert.CommonName; looksLikeHostname(cn) {
							d.AddName("tls", cn)
						}
					}
					for i := range d.Ports {
						if d.Ports[i].Number == p {
							d.Ports[i].TLS = true
						}
					}
				})
			}(p, tlsSet[p])
		}
		tlsWG.Wait()
	}
	wg.Wait()

	full := sc.profile != model.ProfileQuick
	// Partages de fichiers et d'imprimantes.
	if full && sc.settings.Shares.Enabled && ctx.Err() == nil {
		e.scanShares(ctx, sc, key, ip, open)
	}
	// Réglages lisibles d'une passerelle (UPnP IGD, NAT-PMP). La surveillance
	// les relit à chaque passage, bien qu'elle scanne en profil rapide : une
	// redirection de port qui apparaît est justement ce qu'elle doit signaler.
	if (full || sc.opts.Monitor) && sc.settings.Discovery.Gateway && ctx.Err() == nil {
		e.readGateway(ctx, sc, key, ip)
	}

	// Nmap, si installé et demandé (profil approfondi).
	if sc.nmapPath != "" && ctx.Err() == nil {
		select {
		case sc.nmapSem <- struct{}{}:
			res, err := nmap.Run(ctx, sc.nmapPath, ip, nmap.Options{
				OSDetect: true, ServiceDetect: true, Ports: open, Timeout: 4 * time.Minute,
			})
			<-sc.nmapSem
			if res != nil {
				if err != nil && res.Error == "" {
					res.Error = err.Error()
				}
				e.update(sc, key, func(d *model.Device) { d.Nmap = res })
			}
		case <-ctx.Done():
		}
	}
}

func upsertPort(d *model.Device, p model.Port) {
	for i := range d.Ports {
		if d.Ports[i].Number == p.Number && d.Ports[i].Proto == p.Proto {
			d.Ports[i] = p
			return
		}
	}
	d.Ports = append(d.Ports, p)
}

func upsertTLS(d *model.Device, r model.TLSReport) {
	for i := range d.TLS {
		if d.TLS[i].Port == r.Port {
			d.TLS[i] = r
			return
		}
	}
	d.TLS = append(d.TLS, r)
}

// namesOf retourne tous les noms connus d'un hôte.
func (e *Engine) namesOf(key string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.devices[key]
	if d == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, n := range d.Names {
		k := strings.ToLower(n.Name)
		if n.Source == "tls" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, n.Name)
	}
	return out
}

// fqdnOf retourne un nom DNS complet de l'hôte s'il en a un (pour le SNI et
// l'en-tête Host), sinon "".
func (e *Engine) fqdnOf(key string) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	d := e.devices[key]
	if d == nil {
		return ""
	}
	for _, n := range d.Names {
		if n.Source == "dns" && strings.Contains(n.Name, ".") {
			return n.Name
		}
	}
	return ""
}

func looksLikeHostname(s string) bool {
	if s == "" || len(s) > 253 || strings.ContainsAny(s, " *@/\\") {
		return false
	}
	if net.ParseIP(s) != nil {
		return false
	}
	letters := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') {
			letters = true
		}
	}
	return letters
}
