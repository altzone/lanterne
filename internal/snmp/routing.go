package snmp

import (
	"net"
	"sort"
	"strconv"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

// Routage : ce qu'un routeur dit de ses protocoles (OSPF, BGP), de ses
// groupes de redondance (VRRP, HSRP) et de sa table de routage. Rien n'est lu
// sur un appareil qui ne route pas : ipForwarding le dit dès l'identité.

const (
	oidOSPF           = "1.3.6.1.2.1.14"
	oidOspfRouterID   = oidOSPF + ".1.1.0"
	oidOspfAdminStat  = oidOSPF + ".1.2.0"
	oidOspfAreaBdr    = oidOSPF + ".1.4.0"
	oidOspfASBdr      = oidOSPF + ".1.5.0"
	oidOspfAreaEntry  = oidOSPF + ".2.1"
	oidOspfIfEntry    = oidOSPF + ".7.1"
	oidOspfIfMetric   = oidOSPF + ".8.1.4"
	oidOspfNbrEntry   = oidOSPF + ".10.1"
	oidBGP            = "1.3.6.1.2.1.15"
	oidBgpLocalAS     = oidBGP + ".2.0"
	oidBgpIdentifier  = oidBGP + ".4.0"
	oidBgpPeerEntry   = oidBGP + ".3.1"
	oidVrrpOperEntry  = "1.3.6.1.2.1.68.1.3.1"
	oidVrrpAssoStatus = "1.3.6.1.2.1.68.1.4.1.2"
	oidVrrp3OperEntry = "1.3.6.1.2.1.207.1.1.1.1"
	oidVrrp3AssoStat  = "1.3.6.1.2.1.207.1.1.2.1.2"
	oidHsrpGrpEntry   = "1.3.6.1.4.1.9.9.106.1.2.1.1"
	oidIPCidrRoute    = "1.3.6.1.2.1.4.24.4.1"
	oidInetCidrRoute  = "1.3.6.1.2.1.4.24.7.1"
	oidIPRouteEntry   = "1.3.6.1.2.1.4.21.1"

	// Bornes : une table BGP complète compte plus d'un million de routes.
	maxRoutes       = 256
	maxRoutingRows  = 256
	maxOSPFNeighbor = 512
)

var (
	ospfNbrStates = map[int64]string{1: "Down", 2: "Attempt", 3: "Init", 4: "2-Way", 5: "ExStart", 6: "Exchange", 7: "Loading", 8: "Full"}
	ospfIfStates  = map[int64]string{1: "Down", 2: "Loopback", 3: "Waiting", 4: "Point-to-Point", 5: "DR", 6: "BDR", 7: "DROther"}
	ospfIfKinds   = map[int64]string{1: "broadcast", 2: "nbma", 3: "point-to-point", 5: "point-to-multipoint"}
	ospfAreaKinds = map[int64]string{1: "normal", 2: "stub", 3: "nssa"}
	bgpStates     = map[int64]string{1: "Idle", 2: "Connect", 3: "Active", 4: "OpenSent", 5: "OpenConfirm", 6: "Established"}
	vrrpStates    = map[int64]string{1: "Initialize", 2: "Backup", 3: "Master"}
	hsrpStates    = map[int64]string{1: "Initial", 2: "Learn", 3: "Listen", 4: "Speak", 5: "Standby", 6: "Active"}
	// ipCidrRouteProto / ipRouteProto (RFC 1213, RFC 4292).
	routeProtos = map[int64]string{
		1: "other", 2: "local", 3: "static", 4: "icmp", 5: "egp", 6: "ggp", 7: "hello", 8: "rip",
		9: "isis", 10: "esis", 11: "igrp", 12: "bbn", 13: "ospf", 14: "bgp", 15: "idpr", 16: "eigrp", 17: "dvmrp",
	}
)

func cols(entry string, ids ...int) []string {
	out := make([]string, len(ids))
	for i, n := range ids {
		out[i] = entry + "." + strconv.Itoa(n)
	}
	return out
}

// realIP écarte l'adresse nulle, que les agents donnent pour « aucune ».
func realIP(s string) string {
	if s == "0.0.0.0" || s == "::" {
		return ""
	}
	return s
}

// routing lit les protocoles de routage d'un appareil qui route.
func (c *collector) routing() error {
	if !c.info.IPForwarding {
		return nil
	}
	r := &model.SNMPRouting{}
	steps := []func(*model.SNMPRouting) error{c.ospf, c.bgp, c.vrrp, c.vrrp3, c.hsrp, c.routes}
	var first error
	for _, step := range steps {
		if !c.s.usable() {
			break
		}
		if err := step(r); err != nil && first == nil {
			first = err
		}
	}
	names := map[int]string{}
	for _, itf := range c.info.Interfaces {
		name := itf.Name
		if name == "" {
			name = itf.Descr
		}
		names[itf.Index] = name
	}
	for i := range r.Redundancy {
		r.Redundancy[i].IfName = names[r.Redundancy[i].IfIndex]
	}
	for i := range r.Routes {
		r.Routes[i].IfName = names[r.Routes[i].IfIndex]
	}
	if r.OSPF != nil || r.BGP != nil || len(r.Redundancy) > 0 || len(r.Routes) > 0 {
		c.info.Routing = r
	}
	return first
}

func (c *collector) ospf(r *model.SNMPRouting) error {
	id, ok, err := c.s.getOne(oidOspfRouterID)
	if err != nil || !ok {
		return err
	}
	o := &model.OSPFInfo{RouterID: realIP(pduIP(id))}
	vals, err := c.s.get(oidOspfAdminStat, oidOspfAreaBdr, oidOspfASBdr)
	flag := func(oid string) bool {
		n, ok := pduInt(vals[oid])
		return ok && n == 1
	}
	o.Enabled, o.AreaBorder, o.ASBorder = flag(oidOspfAdminStat), flag(oidOspfAreaBdr), flag(oidOspfASBdr)
	if err != nil {
		return err
	}
	// Un agent qui expose la MIB sans faire tourner OSPF : rien à montrer.
	if !o.Enabled && o.RouterID == "" {
		return nil
	}
	r.OSPF = o

	// Aires : type, calculs SPF, nombre de LSA.
	areas, err := c.s.readTable(cols(oidOspfAreaEntry, 3, 4, 7), maxRoutingRows)
	for _, idx := range areas.order {
		a := model.OSPFArea{ID: ipFromIndex(splitIndex(idx)), SPFRuns: areas.uint(idx, 1), LSACount: areas.uint(idx, 2)}
		if a.ID == "" {
			continue
		}
		if n, ok := areas.int(idx, 0); ok {
			a.Kind = ospfAreaKinds[n]
		}
		o.Areas = append(o.Areas, a)
	}
	if err != nil {
		return err
	}

	// Interfaces : aire, type, état, routeurs désignés.
	ifs, err := c.s.readTable(cols(oidOspfIfEntry, 3, 4, 5, 6, 9, 10, 12, 13, 14), maxRoutingRows)
	costs := map[string]int{}
	if err == nil {
		// ospfIfMetricValue, indexé par adresse, interface et TOS (0 seul retenu).
		_, err = c.s.walk(oidOspfIfMetric, maxRoutingRows*2, func(index string, p gosnmp.SnmpPDU) {
			parts := splitIndex(index)
			if n, ok := pduInt(p); ok && len(parts) == 6 && parts[5] == 0 && n > 0 && n < 1<<24 {
				costs[index[:len(index)-2]] = int(n)
			}
		})
	}
	for _, idx := range ifs.order {
		parts := splitIndex(idx)
		if len(parts) != 5 {
			continue
		}
		itf := model.OSPFInterface{
			IP: realIP(ipFromIndex(parts[:4])), IfIndex: parts[4], Cost: costs[idx],
			Area: pduIP(cellOf(ifs, idx, 0)), DesignatedIP: realIP(pduIP(cellOf(ifs, idx, 7))), BackupIP: realIP(pduIP(cellOf(ifs, idx, 8))),
		}
		if n, ok := ifs.int(idx, 1); ok {
			itf.Kind = ospfIfKinds[n]
		}
		if n, ok := ifs.int(idx, 2); ok && n == 2 {
			itf.AdminDisabled = true
		}
		if n, ok := ifs.int(idx, 3); ok && n >= 0 && n <= 255 {
			itf.Priority = int(n)
		}
		if n, ok := ifs.int(idx, 4); ok && n > 0 && n < 1<<16 {
			itf.HelloSeconds = int(n)
		}
		if n, ok := ifs.int(idx, 5); ok && n > 0 && n < 1<<24 {
			itf.DeadSeconds = int(n)
		}
		if n, ok := ifs.int(idx, 6); ok {
			itf.State = ospfIfStates[n]
		}
		o.Interfaces = append(o.Interfaces, itf)
	}
	if err != nil {
		return err
	}

	// Voisins : identifiant, priorité, état.
	nbrs, err := c.s.readTable(cols(oidOspfNbrEntry, 3, 5, 6, 7), maxOSPFNeighbor)
	for _, idx := range nbrs.order {
		parts := splitIndex(idx)
		if len(parts) != 5 {
			continue
		}
		n := model.OSPFNeighbor{IP: ipFromIndex(parts[:4]), RouterID: realIP(pduIP(cellOf(nbrs, idx, 0))), Events: nbrs.uint(idx, 3)}
		if v, ok := nbrs.int(idx, 1); ok && v >= 0 && v <= 255 {
			n.Priority = int(v)
		}
		if v, ok := nbrs.int(idx, 2); ok {
			n.State = ospfNbrStates[v]
		}
		o.Neighbors = append(o.Neighbors, n)
	}
	return err
}

// cellOf retourne une cellule, vide si elle manque.
func cellOf(t *table, index string, col int) gosnmp.SnmpPDU {
	p, _ := t.cell(index, col)
	return p
}

func (c *collector) bgp(r *model.SNMPRouting) error {
	as, ok, err := c.s.getOne(oidBgpLocalAS)
	if err != nil || !ok {
		return err
	}
	b := &model.BGPInfo{}
	if n, ok := pduUint(as); ok {
		b.LocalAS = n
	}
	if id, ok, _ := c.s.getOne(oidBgpIdentifier); ok {
		b.RouterID = realIP(pduIP(id))
	}
	// identifiant, état, état administratif, adresse locale, AS distant,
	// mises à jour reçues et envoyées, durée dans l'état établi.
	peers, err := c.s.readTable(cols(oidBgpPeerEntry, 1, 2, 3, 5, 9, 10, 11, 16), maxRoutingRows)
	for _, idx := range peers.order {
		ip := ipFromIndex(splitIndex(idx))
		if ip == "" {
			continue
		}
		p := model.BGPPeer{
			IP: ip, RouterID: realIP(pduIP(cellOf(peers, idx, 0))), LocalIP: realIP(pduIP(cellOf(peers, idx, 3))),
			RemoteAS: peers.uint(idx, 4), InUpdates: peers.uint(idx, 5), OutUpdates: peers.uint(idx, 6),
		}
		if n, ok := peers.int(idx, 1); ok {
			p.State = bgpStates[n]
		}
		if n, ok := peers.int(idx, 2); ok && n == 1 {
			p.AdminDown = true
		}
		if p.State == "Established" {
			p.EstablishedSeconds = int64(peers.uint(idx, 7)) //nolint:gosec // durée en secondes
		}
		b.Peers = append(b.Peers, p)
	}
	// Un agent qui expose la MIB sans BGP configuré : AS 0, aucun pair.
	if b.LocalAS != 0 || len(b.Peers) > 0 {
		r.BGP = b
	}
	return err
}

// vrrp lit les groupes VRRP version 2 (VRRP-MIB, RFC 2787).
func (c *collector) vrrp(r *model.SNMPRouting) error {
	// MAC virtuelle, état, priorité, maître, intervalle d'annonce (ignoré),
	// préemption, durée.
	t, err := c.s.readTable(cols(oidVrrpOperEntry, 2, 3, 5, 7, 12, 13), maxRoutingRows)
	if len(t.order) == 0 {
		return err
	}
	vips := map[string][]string{}
	_, werr := c.s.walk(oidVrrpAssoStatus, maxRoutingRows*4, func(index string, _ gosnmp.SnmpPDU) {
		parts := splitIndex(index)
		if len(parts) == 6 {
			key := strconv.Itoa(parts[0]) + "." + strconv.Itoa(parts[1])
			vips[key] = append(vips[key], ipFromIndex(parts[2:]))
		}
	})
	if err == nil {
		err = werr
	}
	for _, idx := range t.order {
		parts := splitIndex(idx)
		if len(parts) != 2 {
			continue
		}
		g := model.FHRPGroup{
			Protocol: "VRRP", IfIndex: parts[0], Group: parts[1], VirtualIPs: vips[idx],
			VirtualMAC: formatMAC(t.bytes(idx, 0)), MasterIP: realIP(pduIP(cellOf(t, idx, 3))),
		}
		fillFHRP(&g, t, idx, 1, 2, 4, 5, vrrpStates)
		r.Redundancy = append(r.Redundancy, g)
	}
	return err
}

// vrrp3 lit les groupes VRRP version 3 (VRRPV3-MIB, RFC 6527), IPv4 et IPv6.
func (c *collector) vrrp3(r *model.SNMPRouting) error {
	// maître, MAC virtuelle, état, priorité, préemption, durée.
	t, err := c.s.readTable(cols(oidVrrp3OperEntry, 3, 5, 6, 7, 10, 12), maxRoutingRows)
	if len(t.order) == 0 {
		return err
	}
	vips := map[string][]string{}
	_, werr := c.s.walk(oidVrrp3AssoStat, maxRoutingRows*4, func(index string, _ gosnmp.SnmpPDU) {
		// ifIndex, groupe, type d'adresse, puis l'adresse précédée de sa longueur.
		parts := splitIndex(index)
		if len(parts) < 5 || parts[3] != len(parts)-4 {
			return
		}
		if ip := ipFromIndex(parts[4:]); ip != "" {
			key := strconv.Itoa(parts[0]) + "." + strconv.Itoa(parts[1]) + "." + strconv.Itoa(parts[2])
			vips[key] = append(vips[key], ip)
		}
	})
	if err == nil {
		err = werr
	}
	for _, idx := range t.order {
		parts := splitIndex(idx)
		if len(parts) != 3 {
			continue
		}
		g := model.FHRPGroup{
			Protocol: "VRRPv3", IfIndex: parts[0], Group: parts[1], VirtualIPs: vips[idx],
			VirtualMAC: formatMAC(t.bytes(idx, 1)), MasterIP: realIP(pduIP(cellOf(t, idx, 0))),
		}
		fillFHRP(&g, t, idx, 2, 3, 4, 5, vrrpStates)
		r.Redundancy = append(r.Redundancy, g)
	}
	return err
}

// fillFHRP lit les colonnes communes aux groupes de redondance : état,
// priorité, préemption (TruthValue) et durée en centièmes de seconde.
func fillFHRP(g *model.FHRPGroup, t *table, idx string, cState, cPriority, cPreempt, cUptime int, states map[int64]string) {
	if n, ok := t.int(idx, cState); ok {
		g.State = states[n]
	}
	if n, ok := t.int(idx, cPriority); ok && n >= 0 && n <= 255 {
		g.Priority = int(n)
	}
	if n, ok := t.int(idx, cPreempt); ok && n == 1 {
		g.Preempt = true
	}
	if cUptime >= 0 {
		g.UptimeSeconds = int64(t.uint(idx, cUptime) / 100) //nolint:gosec // durée
	}
}

// hsrp lit les groupes HSRP d'un équipement Cisco (CISCO-HSRP-MIB).
func (c *collector) hsrp(r *model.SNMPRouting) error {
	if c.info.EnterpriseID != enterpriseCisco {
		return nil
	}
	// priorité, préemption, adresse virtuelle, routeur actif, routeur de
	// secours, état, MAC virtuelle.
	t, err := c.s.readTable(cols(oidHsrpGrpEntry, 3, 4, 11, 13, 14, 15, 16), maxRoutingRows)
	for _, idx := range t.order {
		parts := splitIndex(idx)
		if len(parts) != 2 {
			continue
		}
		g := model.FHRPGroup{
			Protocol: "HSRP", IfIndex: parts[0], Group: parts[1],
			MasterIP: realIP(pduIP(cellOf(t, idx, 3))), StandbyIP: realIP(pduIP(cellOf(t, idx, 4))),
			VirtualMAC: formatMAC(t.bytes(idx, 6)),
		}
		if vip := realIP(pduIP(cellOf(t, idx, 2))); vip != "" {
			g.VirtualIPs = []string{vip}
		}
		fillFHRP(&g, t, idx, 5, 0, 1, -1, hsrpStates)
		r.Redundancy = append(r.Redundancy, g)
	}
	return err
}

// routes lit la table de routage IPv4, par la première des trois tables
// normalisées que l'agent connaît.
func (c *collector) routes(r *model.SNMPRouting) error {
	readers := []func(*model.SNMPRouting) error{c.routesCidr, c.routesInet, c.routesLegacy}
	for _, read := range readers {
		err := read(r)
		if len(r.Routes) > 0 || err != nil {
			sortRoutes(r.Routes)
			return err
		}
		if !c.s.usable() {
			return nil
		}
	}
	return nil
}

func prefix(dest string, bits int) string {
	if dest == "" || bits < 0 || bits > 128 {
		return ""
	}
	return dest + "/" + strconv.Itoa(bits)
}

func maskBits(mask string) int {
	ip := net.ParseIP(mask).To4()
	if ip == nil {
		return -1
	}
	ones, bits := net.IPMask(ip).Size()
	if bits == 0 {
		return -1 // masque non contigu
	}
	return ones
}

// routeFrom lit les colonnes communes aux trois tables : interface, type,
// origine, âge, métrique.
func routeFrom(t *table, idx string, cIf, cKind, cProto, cAge, cMetric int, kinds map[int64]string) model.SNMPRoute {
	var rt model.SNMPRoute
	if n, ok := t.int(idx, cIf); ok && n > 0 && n < 1<<31 {
		rt.IfIndex = int(n)
	}
	if n, ok := t.int(idx, cKind); ok {
		rt.Kind = kinds[n]
	}
	if n, ok := t.int(idx, cProto); ok {
		rt.Proto = routeProtos[n]
	}
	if n, ok := t.int(idx, cAge); ok && n > 0 {
		rt.AgeSeconds = n
	}
	if n, ok := t.int(idx, cMetric); ok && n > 0 && n < 1<<31 {
		rt.Metric = int(n)
	}
	return rt
}

var (
	cidrKinds   = map[int64]string{2: "reject", 3: "local", 4: "remote", 5: "blackhole"}
	legacyKinds = map[int64]string{3: "local", 4: "remote"}
)

// routesCidr : ipCidrRouteTable (RFC 2096), indexée par destination, masque,
// TOS et prochain saut.
func (c *collector) routesCidr(r *model.SNMPRouting) error {
	t, err := c.s.readTable(cols(oidIPCidrRoute, 5, 6, 7, 8, 11), maxRoutes)
	for _, idx := range t.order {
		parts := splitIndex(idx)
		if len(parts) != 13 {
			continue
		}
		rt := routeFrom(t, idx, 0, 1, 2, 3, 4, cidrKinds)
		rt.Dest = prefix(ipFromIndex(parts[0:4]), maskBits(ipFromIndex(parts[4:8])))
		rt.NextHop = realIP(ipFromIndex(parts[9:13]))
		if rt.Dest != "" {
			r.Routes = append(r.Routes, rt)
		}
	}
	r.RoutesTruncated = t.truncated
	return err
}

// routesInet : inetCidrRouteTable (RFC 4292). L'index porte le type et la
// longueur de chaque adresse, et une « politique » de longueur variable.
func (c *collector) routesInet(r *model.SNMPRouting) error {
	t, err := c.s.readTable(cols(oidInetCidrRoute, 7, 8, 9, 10, 12), maxRoutes)
	for _, idx := range t.order {
		parts := splitIndex(idx)
		// type, longueur, adresse, préfixe, politique (longueur + éléments),
		// type du saut, longueur, adresse.
		if len(parts) < 9 || parts[0] != 1 || parts[1] != 4 {
			continue // IPv4 seulement
		}
		dest, bits := ipFromIndex(parts[2:6]), parts[6]
		rest := parts[7:]
		if rest[0] < 0 || len(rest) < 1+rest[0]+2 {
			continue
		}
		rest = rest[1+rest[0]:]
		rt := routeFrom(t, idx, 0, 1, 2, 3, 4, cidrKinds)
		rt.Dest = prefix(dest, bits)
		if rest[0] == 1 && rest[1] == 4 && len(rest) == 6 {
			rt.NextHop = realIP(ipFromIndex(rest[2:]))
		}
		if rt.Dest != "" && bits <= 32 {
			r.Routes = append(r.Routes, rt)
		}
	}
	r.RoutesTruncated = t.truncated
	return err
}

// routesLegacy : ipRouteTable (RFC 1213), que beaucoup de petits routeurs
// sont seuls à connaître.
func (c *collector) routesLegacy(r *model.SNMPRouting) error {
	// interface, métrique, prochain saut, type, origine, âge, masque.
	t, err := c.s.readTable(cols(oidIPRouteEntry, 2, 3, 7, 8, 9, 10, 11), maxRoutes)
	for _, idx := range t.order {
		dest := ipFromIndex(splitIndex(idx))
		if dest == "" {
			continue
		}
		rt := routeFrom(t, idx, 0, 3, 4, 5, 1, legacyKinds)
		rt.Dest = prefix(dest, maskBits(pduIP(cellOf(t, idx, 6))))
		rt.NextHop = realIP(pduIP(cellOf(t, idx, 2)))
		if rt.Dest != "" {
			r.Routes = append(r.Routes, rt)
		}
	}
	r.RoutesTruncated = t.truncated
	return err
}

// sortRoutes range la route par défaut en tête, puis par adresse.
func sortRoutes(routes []model.SNMPRoute) {
	key := func(dest string) (uint32, int) {
		ip, network, err := net.ParseCIDR(dest)
		if err != nil || ip.To4() == nil {
			return 1<<32 - 1, 0
		}
		v4 := ip.To4()
		ones, _ := network.Mask.Size()
		return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3]), ones
	}
	sort.SliceStable(routes, func(i, j int) bool {
		a, abits := key(routes[i].Dest)
		b, bbits := key(routes[j].Dest)
		if a != b {
			return a < b
		}
		return abits < bbits
	})
}
