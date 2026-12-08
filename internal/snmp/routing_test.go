package snmp

import (
	"reflect"
	"strconv"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

// routingMIB : un routeur de cœur avec OSPF, BGP, VRRP et sa table de routage.
func routingMIB() mib {
	m := mib{}
	addSystem(m, "Core router", "1.3.6.1.4.1.2636.1.1.1.2.21", "core-1", 500000)
	m.num(oidIPForwarding, 1)
	addInterfaces(m, []testInterface{
		{1, "ge-0/0/0", "ge-0/0/0", "Transit", 6, "00:11:22:00:00:01", true, 1000},
		{2, "ge-0/0/1", "ge-0/0/1", "LAN", 6, "00:11:22:00:00:02", true, 1000},
	})

	// OSPF : routeur de bordure d'aire, deux aires, deux interfaces, deux voisins.
	m.ip(oidOspfRouterID, "10.255.0.1")
	m.num(oidOspfAdminStat, 1)
	m.num(oidOspfAreaBdr, 1)
	m.num(oidOspfASBdr, 2)
	for area, kind := range map[string]int{"0.0.0.0": 1, "0.0.0.10": 2} {
		m.num(oidOspfAreaEntry+".3."+area, kind)
		m.counter(oidOspfAreaEntry+".4."+area, 12)
		m.gauge(oidOspfAreaEntry+".7."+area, 40)
	}
	ifc := "10.0.0.1.0"
	m.ip(oidOspfIfEntry+".3."+ifc, "0.0.0.0")
	m.num(oidOspfIfEntry+".4."+ifc, 1)
	m.num(oidOspfIfEntry+".5."+ifc, 1)
	m.num(oidOspfIfEntry+".6."+ifc, 100)
	m.num(oidOspfIfEntry+".9."+ifc, 10)
	m.num(oidOspfIfEntry+".10."+ifc, 40)
	m.num(oidOspfIfEntry+".12."+ifc, 5)
	m.ip(oidOspfIfEntry+".13."+ifc, "10.0.0.1")
	m.ip(oidOspfIfEntry+".14."+ifc, "10.0.0.2")
	m.num(oidOspfIfMetric+"."+ifc+".0", 10)
	p2p := "10.0.10.1.0"
	m.ip(oidOspfIfEntry+".3."+p2p, "0.0.0.10")
	m.num(oidOspfIfEntry+".4."+p2p, 3)
	m.num(oidOspfIfEntry+".5."+p2p, 2) // désactivée par l'administrateur
	m.num(oidOspfIfEntry+".12."+p2p, 1)
	m.ip(oidOspfIfEntry+".13."+p2p, "0.0.0.0")
	m.ip(oidOspfNbrEntry+".3.10.0.0.2.0", "10.255.0.2")
	m.num(oidOspfNbrEntry+".5.10.0.0.2.0", 1)
	m.num(oidOspfNbrEntry+".6.10.0.0.2.0", 8)
	m.counter(oidOspfNbrEntry+".7.10.0.0.2.0", 6)
	m.ip(oidOspfNbrEntry+".3.10.0.0.3.0", "10.255.0.3")
	m.num(oidOspfNbrEntry+".6.10.0.0.3.0", 4)

	// BGP : un pair établi, un pair arrêté.
	m.num(oidBgpLocalAS, 65001)
	m.ip(oidBgpIdentifier, "10.255.0.1")
	up, down := "198.51.100.1", "198.51.100.5"
	m.ip(oidBgpPeerEntry+".1."+up, "198.51.100.1")
	m.num(oidBgpPeerEntry+".2."+up, 6)
	m.num(oidBgpPeerEntry+".3."+up, 2)
	m.ip(oidBgpPeerEntry+".5."+up, "198.51.100.2")
	m.num(oidBgpPeerEntry+".9."+up, 64500)
	m.counter(oidBgpPeerEntry+".10."+up, 1200)
	m.counter(oidBgpPeerEntry+".11."+up, 30)
	m.gauge(oidBgpPeerEntry+".16."+up, 86400)
	m.ip(oidBgpPeerEntry+".1."+down, "0.0.0.0")
	m.num(oidBgpPeerEntry+".2."+down, 1)
	m.num(oidBgpPeerEntry+".3."+down, 1)
	m.num(oidBgpPeerEntry+".9."+down, 64501)
	m.gauge(oidBgpPeerEntry+".16."+down, 999) // sans objet hors de l'état établi

	// VRRP : groupe 10 sur l'interface 2, maître, deux adresses virtuelles.
	g := "2.10"
	m.bytes(oidVrrpOperEntry+".2."+g, mac("00:00:5E:00:01:0A"))
	m.num(oidVrrpOperEntry+".3."+g, 3)
	m.num(oidVrrpOperEntry+".5."+g, 120)
	m.ip(oidVrrpOperEntry+".7."+g, "192.168.1.2")
	m.num(oidVrrpOperEntry+".12."+g, 1)
	m.ticks(oidVrrpOperEntry+".13."+g, 360000)
	m.num(oidVrrpAssoStatus+"."+g+".192.168.1.1", 1)
	m.num(oidVrrpAssoStatus+"."+g+".192.168.1.254", 1)

	// Table de routage (ipCidrRouteTable) : défaut statique, réseau connecté,
	// route OSPF, route BGP rejetée.
	route := func(dest, mask, hop string, ifIndex, kind, proto, metric int) {
		idx := dest + "." + mask + ".0." + hop
		m.num(oidIPCidrRoute+".5."+idx, ifIndex)
		m.num(oidIPCidrRoute+".6."+idx, kind)
		m.num(oidIPCidrRoute+".7."+idx, proto)
		m.num(oidIPCidrRoute+".8."+idx, 600)
		m.num(oidIPCidrRoute+".11."+idx, metric)
	}
	route("172.16.0.0", "255.255.0.0", "10.0.0.2", 1, 4, 13, 20)
	route("0.0.0.0", "0.0.0.0", "198.51.100.1", 1, 4, 3, 1)
	route("192.168.1.0", "255.255.255.0", "0.0.0.0", 2, 3, 2, 0)
	route("203.0.113.0", "255.255.255.0", "0.0.0.0", 0, 2, 14, -1)
	return m
}

func TestProbeRouting(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": routingMIB()})
	info := mustProbe(t, a, testConfig(a), DepthFull)
	if len(info.Errors) != 0 {
		t.Errorf("erreurs de collecte : %v", info.Errors)
	}
	r := info.Routing
	if r == nil {
		t.Fatal("aucune information de routage")
	}

	o := r.OSPF
	if o == nil {
		t.Fatal("OSPF absent")
	}
	eq(t, "ospf.RouterID", o.RouterID, "10.255.0.1")
	eq(t, "ospf.Enabled", o.Enabled, true)
	eq(t, "ospf.AreaBorder", o.AreaBorder, true)
	eq(t, "ospf.ASBorder", o.ASBorder, false)
	wantAreas := []model.OSPFArea{{ID: "0.0.0.0", Kind: "normal", SPFRuns: 12, LSACount: 40}, {ID: "0.0.0.10", Kind: "stub", SPFRuns: 12, LSACount: 40}}
	if !reflect.DeepEqual(o.Areas, wantAreas) {
		t.Errorf("aires : %+v", o.Areas)
	}
	wantIfs := []model.OSPFInterface{
		{IP: "10.0.0.1", Area: "0.0.0.0", Kind: "broadcast", State: "DR", Cost: 10, Priority: 100, HelloSeconds: 10, DeadSeconds: 40, DesignatedIP: "10.0.0.1", BackupIP: "10.0.0.2"},
		{IP: "10.0.10.1", Area: "0.0.0.10", Kind: "point-to-point", State: "Down", AdminDisabled: true},
	}
	if !reflect.DeepEqual(o.Interfaces, wantIfs) {
		t.Errorf("interfaces OSPF : %+v", o.Interfaces)
	}
	wantNbrs := []model.OSPFNeighbor{
		{IP: "10.0.0.2", RouterID: "10.255.0.2", State: "Full", Priority: 1, Events: 6},
		{IP: "10.0.0.3", RouterID: "10.255.0.3", State: "2-Way"},
	}
	if !reflect.DeepEqual(o.Neighbors, wantNbrs) {
		t.Errorf("voisins OSPF : %+v", o.Neighbors)
	}

	b := r.BGP
	if b == nil {
		t.Fatal("BGP absent")
	}
	eq(t, "bgp.LocalAS", b.LocalAS, uint64(65001))
	eq(t, "bgp.RouterID", b.RouterID, "10.255.0.1")
	wantPeers := []model.BGPPeer{
		{IP: "198.51.100.1", RemoteAS: 64500, RouterID: "198.51.100.1", State: "Established", EstablishedSeconds: 86400, InUpdates: 1200, OutUpdates: 30, LocalIP: "198.51.100.2"},
		{IP: "198.51.100.5", RemoteAS: 64501, State: "Idle", AdminDown: true},
	}
	if !reflect.DeepEqual(b.Peers, wantPeers) {
		t.Errorf("pairs BGP : %+v", b.Peers)
	}

	wantGroups := []model.FHRPGroup{{
		Protocol: "VRRP", Group: 10, IfIndex: 2, IfName: "ge-0/0/1", State: "Master", Priority: 120, Preempt: true,
		VirtualIPs: []string{"192.168.1.1", "192.168.1.254"}, VirtualMAC: "00:00:5E:00:01:0A", MasterIP: "192.168.1.2", UptimeSeconds: 3600,
	}}
	if !reflect.DeepEqual(r.Redundancy, wantGroups) {
		t.Errorf("redondance : %+v", r.Redundancy)
	}

	// La route par défaut vient en tête, les autres par adresse.
	wantRoutes := []model.SNMPRoute{
		{Dest: "0.0.0.0/0", NextHop: "198.51.100.1", IfIndex: 1, IfName: "ge-0/0/0", Proto: "static", Kind: "remote", Metric: 1, AgeSeconds: 600},
		{Dest: "172.16.0.0/16", NextHop: "10.0.0.2", IfIndex: 1, IfName: "ge-0/0/0", Proto: "ospf", Kind: "remote", Metric: 20, AgeSeconds: 600},
		{Dest: "192.168.1.0/24", IfIndex: 2, IfName: "ge-0/0/1", Proto: "local", Kind: "local", AgeSeconds: 600},
		{Dest: "203.0.113.0/24", Proto: "bgp", Kind: "reject", AgeSeconds: 600},
	}
	if !reflect.DeepEqual(r.Routes, wantRoutes) {
		t.Errorf("routes : %+v", r.Routes)
	}
	if r.RoutesTruncated {
		t.Error("table annoncée tronquée à tort")
	}
}

// Un équipement Cisco : HSRP, VRRPv3 et la table inetCidrRouteTable.
func TestProbeRoutingCisco(t *testing.T) {
	m := mib{}
	addSystem(m, "Cisco IOS Software, C3750", "1.3.6.1.4.1.9.1.516", "dist-1", 1000)
	m.num(oidIPForwarding, 1)
	addInterfaces(m, []testInterface{{10, "Vlan10", "Vlan10", "", 53, "00:11:22:00:00:0A", true, 1000}})

	g := "10.1"
	m.num(oidHsrpGrpEntry+".3."+g, 110)
	m.num(oidHsrpGrpEntry+".4."+g, 1)
	m.ip(oidHsrpGrpEntry+".11."+g, "192.168.10.1")
	m.ip(oidHsrpGrpEntry+".13."+g, "192.168.10.2")
	m.ip(oidHsrpGrpEntry+".14."+g, "192.168.10.3")
	m.num(oidHsrpGrpEntry+".15."+g, 6)
	m.bytes(oidHsrpGrpEntry+".16."+g, mac("00:00:0C:07:AC:01"))

	v3 := "10.20.1"
	m.bytes(oidVrrp3OperEntry+".3."+v3, []byte{192, 168, 20, 2})
	m.bytes(oidVrrp3OperEntry+".5."+v3, mac("00:00:5E:00:01:14"))
	m.num(oidVrrp3OperEntry+".6."+v3, 2)
	m.gauge(oidVrrp3OperEntry+".7."+v3, 90)
	m.num(oidVrrp3OperEntry+".10."+v3, 2)
	m.ticks(oidVrrp3OperEntry+".12."+v3, 12000)
	m.num(oidVrrp3AssoStat+"."+v3+".4.192.168.20.1", 1)

	// inetCidrRouteTable : IPv4, politique « 0.0 » (deux éléments), puis une
	// route IPv6 qui doit être ignorée.
	idx := "1.4.10.20.0.0.16.2.0.0.1.4.192.168.10.254"
	m.num(oidInetCidrRoute+".7."+idx, 10)
	m.num(oidInetCidrRoute+".8."+idx, 4)
	m.num(oidInetCidrRoute+".9."+idx, 16)
	m.gauge(oidInetCidrRoute+".10."+idx, 42)
	m.num(oidInetCidrRoute+".12."+idx, 3072)
	v6 := "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.0.32.2.0.0.2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1"
	m.num(oidInetCidrRoute+".7."+v6, 10)
	m.num(oidInetCidrRoute+".9."+v6, 2)

	a := startAgent(t, map[string]mib{"public": m})
	info := mustProbe(t, a, testConfig(a), DepthFull)
	r := info.Routing
	if r == nil {
		t.Fatalf("aucune information de routage (erreurs : %v)", info.Errors)
	}
	if r.OSPF != nil || r.BGP != nil {
		t.Errorf("OSPF ou BGP inventé : %+v %+v", r.OSPF, r.BGP)
	}
	want := []model.FHRPGroup{
		{Protocol: "VRRPv3", Group: 20, IfIndex: 10, IfName: "Vlan10", State: "Backup", Priority: 90, VirtualIPs: []string{"192.168.20.1"}, VirtualMAC: "00:00:5E:00:01:14", MasterIP: "192.168.20.2", UptimeSeconds: 120},
		{Protocol: "HSRP", Group: 1, IfIndex: 10, IfName: "Vlan10", State: "Active", Priority: 110, Preempt: true, VirtualIPs: []string{"192.168.10.1"}, VirtualMAC: "00:00:0C:07:AC:01", MasterIP: "192.168.10.2", StandbyIP: "192.168.10.3"},
	}
	if !reflect.DeepEqual(r.Redundancy, want) {
		t.Errorf("redondance : %+v", r.Redundancy)
	}
	wantRoutes := []model.SNMPRoute{{Dest: "10.20.0.0/16", NextHop: "192.168.10.254", IfIndex: 10, IfName: "Vlan10", Proto: "eigrp", Kind: "remote", Metric: 3072, AgeSeconds: 42}}
	if !reflect.DeepEqual(r.Routes, wantRoutes) {
		t.Errorf("routes : %+v", r.Routes)
	}
}

// Un petit routeur qui ne connaît que la table de routage d'origine
// (RFC 1213), et dont la table dépasse ce qui est lu.
func TestProbeRoutingLegacyTable(t *testing.T) {
	m := mib{}
	addSystem(m, "Petit routeur", "1.3.6.1.4.1.8072.3.2.10", "box", 1000)
	m.num(oidIPForwarding, 1)
	row := func(dest, mask, hop string, kind, proto int) {
		m.num(oidIPRouteEntry+".2."+dest, 1)
		m.num(oidIPRouteEntry+".3."+dest, 5)
		m.ip(oidIPRouteEntry+".7."+dest, hop)
		m.num(oidIPRouteEntry+".8."+dest, kind)
		m.num(oidIPRouteEntry+".9."+dest, proto)
		m.ip(oidIPRouteEntry+".11."+dest, mask)
	}
	row("0.0.0.0", "0.0.0.0", "192.168.0.254", 4, 3)
	row("192.168.0.0", "255.255.255.0", "0.0.0.0", 3, 2)
	a := startAgent(t, map[string]mib{"public": m})
	info := mustProbe(t, a, testConfig(a), DepthFull)
	if info.Routing == nil {
		t.Fatalf("aucune route (erreurs : %v)", info.Errors)
	}
	want := []model.SNMPRoute{
		{Dest: "0.0.0.0/0", NextHop: "192.168.0.254", IfIndex: 1, Proto: "static", Kind: "remote", Metric: 5},
		{Dest: "192.168.0.0/24", IfIndex: 1, Proto: "local", Kind: "local", Metric: 5},
	}
	if !reflect.DeepEqual(info.Routing.Routes, want) {
		t.Errorf("routes : %+v", info.Routing.Routes)
	}

	// Table plus longue que la borne : lue en partie, et signalée comme telle.
	for i := 0; i < maxRoutes+40; i++ {
		row("10."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250)+".0", "255.255.255.0", "192.168.0.1", 4, 13)
	}
	b := startAgent(t, map[string]mib{"public": m})
	big := mustProbe(t, b, testConfig(b), DepthFull)
	if big.Routing == nil || len(big.Routing.Routes) != maxRoutes || !big.Routing.RoutesTruncated {
		t.Errorf("table longue : %d routes, tronquée %v", len(big.Routing.Routes), big.Routing.RoutesTruncated)
	}
}

// Un appareil qui ne route pas n'est pas interrogé sur son routage, même s'il
// en expose les tables.
func TestProbeRoutingOnlyRouters(t *testing.T) {
	m := routingMIB()
	m.num(oidIPForwarding, 2)
	a := startAgent(t, map[string]mib{"public": m})
	info := mustProbe(t, a, testConfig(a), DepthFull)
	if info.Routing != nil {
		t.Errorf("routage lu sur un appareil qui ne route pas : %+v", info.Routing)
	}

	// Un routeur sans protocole ni table lisible : rien, plutôt qu'un onglet vide.
	plain := startAgent(t, map[string]mib{"public": routerMIB()})
	if info := mustProbe(t, plain, testConfig(plain), DepthFull); info.Routing != nil {
		t.Errorf("routage inventé : %+v", info.Routing)
	}
}

func TestRoutingHelpers(t *testing.T) {
	for mask, want := range map[string]int{"255.255.255.0": 24, "0.0.0.0": 0, "255.255.255.255": 32, "255.0.255.0": -1, "": -1} {
		if got := maskBits(mask); got != want {
			t.Errorf("maskBits(%q) = %d, attendu %d", mask, got, want)
		}
	}
	if prefix("", 24) != "" || prefix("10.0.0.0", -1) != "" || prefix("10.0.0.0", 8) != "10.0.0.0/8" {
		t.Error("prefix")
	}
}
