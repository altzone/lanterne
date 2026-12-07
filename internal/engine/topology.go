package engine

import (
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/oui"
	"github.com/altzone/lanterne/internal/snmp"
)

// wantsTopology : seuls les équipements d'infrastructure ont des tables
// utiles (ARP d'un routeur, commutation d'un switch, voisins LLDP/CDP).
func wantsTopology(d *model.Device) bool {
	s := d.SNMP
	if s == nil || s.Printer != nil || s.UPS != nil {
		return false
	}
	if s.IPForwarding || s.BridgePorts > 0 || s.SysServices&0x06 != 0 {
		return true
	}
	switch d.Type {
	case model.TypeRouter, model.TypeSwitch, model.TypeAccessPoint, model.TypeFirewall:
		return true
	}
	return false
}

// topology lit les tables SNMP des équipements d'infrastructure puis en
// déduit les MAC manquantes, les voisinages et le port de rattachement de
// chaque appareil.
func (e *Engine) topology(sc *scan) {
	type target struct {
		key, ip string
		info    model.SNMPInfo
	}
	var targets []target
	e.mu.Lock()
	for key, d := range e.devices {
		if d.Status == model.StatusGone || !wantsTopology(d) {
			continue
		}
		targets = append(targets, target{key, d.IP, *d.SNMP})
	}
	e.mu.Unlock()
	if len(targets) == 0 {
		return
	}

	cfg := snmpConfig(sc.settings)
	cfg.Timeout += time.Second // les parcours de tables sont plus lourds qu'un GET
	results := make(map[string]*model.SNMPTopology, len(targets))
	var (
		mu  sync.Mutex
		wg  sync.WaitGroup
		sem = make(chan struct{}, 6)
	)
	for _, t := range targets {
		wg.Add(1)
		go func(t target) {
			defer crashlog.Recover("engine.topology")
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-sc.ctx.Done():
				return
			}
			info := t.info
			topo, err := snmp.Topology(sc.ctx, t.ip, cfg, &info)
			if err != nil || topo == nil {
				return
			}
			mu.Lock()
			results[t.key] = topo
			mu.Unlock()
			e.update(sc, t.key, func(d *model.Device) {
				if d.SNMP != nil {
					d.SNMP.Topology = topo
				}
				for _, n := range topo.Neighbors {
					addNeighbor(d, n)
				}
			})
		}(t)
	}
	wg.Wait()
	if sc.ctx.Err() != nil || len(results) == 0 {
		return
	}
	e.correlate(sc, results)
}

func addNeighbor(d *model.Device, n model.Neighbor) {
	for _, x := range d.Neighbors {
		if x.Protocol == n.Protocol && x.LocalPort == n.LocalPort && x.ChassisID == n.ChassisID && x.PortID == n.PortID && x.SysName == n.SysName {
			return
		}
	}
	d.Neighbors = append(d.Neighbors, n)
}

// isBridgeNeighbor : le voisin est lui-même un équipement de transit.
func isBridgeNeighbor(n model.Neighbor) bool {
	for _, c := range n.Capabilities {
		switch strings.ToLower(c) {
		case "bridge", "router", "switch", "repeater", "wlan-ap", "wlan":
			return true
		}
	}
	return false
}

type attachCandidate struct {
	port   model.SwitchPort
	uplink bool
}

// correlate exploite les tables collectées (verrou non tenu à l'entrée).
func (e *Engine) correlate(sc *scan, results map[string]*model.SNMPTopology) {
	// 1. Tables ARP : MAC des hôtes hors du lien local, et hôtes inconnus.
	for _, topo := range results {
		for _, a := range topo.ARP {
			mac := oui.Normalize(a.MAC)
			addr, err := netip.ParseAddr(a.IP)
			if mac == "" || err != nil {
				continue
			}
			if _, ok := sc.targetSet[addr]; !ok {
				continue
			}
			ip := addr.String()
			e.mu.Lock()
			d := e.devices[ip]
			known := d != nil
			hasMAC := known && d.MAC != ""
			e.mu.Unlock()
			if hasMAC {
				continue
			}
			e.update(sc, ip, func(d *model.Device) {
				if d.MAC == "" {
					d.MAC = mac
				}
				if !known {
					// Présent dans la table ARP d'un routeur : vu récemment,
					// même s'il ne répond à aucune sonde.
					d.Online = true
				}
				d.AddSource("snmp-arp")
			})
			if !known {
				sc.mu.Lock()
				sc.seen[ip] = true
				sc.mu.Unlock()
			}
		}
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	byMAC := map[string]*model.Device{}
	byIP := map[string]*model.Device{}
	for _, d := range e.devices {
		if d.Status == model.StatusGone {
			continue
		}
		byIP[d.IP] = d
		if d.MAC != "" {
			byMAC[d.MAC] = d
		}
	}
	// Un switch porte plusieurs MAC (une par interface) : toutes le désignent.
	for key := range results {
		sw := e.devices[key]
		if sw == nil || sw.SNMP == nil {
			continue
		}
		for _, ifc := range sw.SNMP.Interfaces {
			if m := oui.Normalize(ifc.MAC); m != "" {
				if _, taken := byMAC[m]; !taken {
					byMAC[m] = sw
				}
			}
		}
	}

	findNeighbor := func(n model.Neighbor) *model.Device {
		for _, ip := range n.MgmtIPs {
			if d := byIP[ip]; d != nil {
				return d
			}
		}
		if m := oui.Normalize(n.MAC); m != "" {
			if d := byMAC[m]; d != nil {
				return d
			}
		}
		if m := oui.Normalize(n.ChassisID); m != "" {
			if d := byMAC[m]; d != nil {
				return d
			}
		}
		return nil
	}

	candidates := map[*model.Device][]attachCandidate{}
	direct := map[*model.Device]model.SwitchPort{}

	for key, topo := range results {
		sw := e.devices[key]
		if sw == nil {
			continue
		}
		ifName := map[int]string{}
		if sw.SNMP != nil {
			for _, ifc := range sw.SNMP.Interfaces {
				name := ifc.Name
				if name == "" {
					name = ifc.Descr
				}
				ifName[ifc.Index] = name
			}
		}
		// 2. Voisins LLDP/CDP : liens directs et ports de liaison montante.
		uplinkIdx := map[int]bool{}
		uplinkName := map[string]bool{}
		for _, n := range topo.Neighbors {
			peer := findNeighbor(n)
			if isBridgeNeighbor(n) || (peer != nil && peer.SNMP != nil && peer.SNMP.BridgePorts > 0) {
				if n.LocalIfIndex > 0 {
					uplinkIdx[n.LocalIfIndex] = true
				}
				if n.LocalPort != "" {
					uplinkName[n.LocalPort] = true
				}
			}
			if peer == nil || peer == sw {
				continue
			}
			if n.SysName != "" {
				peer.AddName(n.Protocol, n.SysName)
			}
			if peer.Model == "" && n.Platform != "" {
				peer.Model = n.Platform
			}
			port := model.SwitchPort{
				SwitchID: sw.ID, SwitchIP: sw.IP, SwitchName: sw.Name,
				IfIndex: n.LocalIfIndex, IfName: n.LocalPort, VLAN: n.VLAN, MACCount: 1,
			}
			if port.IfName == "" {
				port.IfName = ifName[n.LocalIfIndex]
			}
			direct[peer] = port
			e.dirty[peer.Key] = struct{}{}
		}
		// 3. Table de commutation : nombre de MAC par port.
		count := map[int]int{}
		for _, f := range topo.FDB {
			if f.IfIndex > 0 {
				count[f.IfIndex]++
			}
		}
		for _, f := range topo.FDB {
			mac := oui.Normalize(f.MAC)
			if mac == "" || f.IfIndex <= 0 {
				continue
			}
			d := byMAC[mac]
			if d == nil || d == sw {
				continue
			}
			name := f.IfName
			if name == "" {
				name = ifName[f.IfIndex]
			}
			candidates[d] = append(candidates[d], attachCandidate{
				port: model.SwitchPort{
					SwitchID: sw.ID, SwitchIP: sw.IP, SwitchName: sw.Name,
					IfIndex: f.IfIndex, IfName: name, VLAN: f.VLAN, MACCount: count[f.IfIndex],
				},
				uplink: uplinkIdx[f.IfIndex] || uplinkName[name],
			})
		}
	}

	// Le port de rattachement est celui où l'appareil est vu avec le moins
	// d'autres MAC, hors liaisons entre commutateurs.
	for d, list := range candidates {
		if _, ok := direct[d]; ok {
			continue
		}
		var best *attachCandidate
		for i := range list {
			c := &list[i]
			if c.uplink {
				continue
			}
			if best == nil || c.port.MACCount < best.port.MACCount {
				best = c
			}
		}
		if best == nil || best.port.MACCount > 24 {
			continue // seulement vu derrière des liaisons : emplacement inconnu
		}
		p := best.port
		d.Attachment = &p
		e.dirty[d.Key] = struct{}{}
	}
	for d, p := range direct {
		p := p
		d.Attachment = &p
	}
}
