package snmp

import (
	"context"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

const testTimeout = 400 * time.Millisecond

func testConfig(a *fakeAgent, communities ...string) Config {
	if len(communities) == 0 {
		communities = []string{"public"}
	}
	return Config{Port: a.port, Communities: communities, Timeout: testTimeout}
}

func mustProbe(t *testing.T, a *fakeAgent, cfg Config, depth Depth) *model.SNMPInfo {
	t.Helper()
	info, err := Probe(context.Background(), "127.0.0.1", cfg, depth)
	if err != nil {
		t.Fatalf("Probe: %v", err)
	}
	if info == nil {
		t.Fatal("Probe: aucun agent détecté")
	}
	if len(info.Errors) > 0 {
		t.Fatalf("Probe: erreurs partielles inattendues: %v", info.Errors)
	}
	return info
}

func mustTopology(t *testing.T, cfg Config, info *model.SNMPInfo) *model.SNMPTopology {
	t.Helper()
	topo, err := Topology(context.Background(), "127.0.0.1", cfg, info)
	if err != nil {
		t.Fatalf("Topology: %v", err)
	}
	if topo == nil {
		t.Fatal("Topology: résultat nil")
	}
	return topo
}

func eq[T comparable](t *testing.T, what string, got, want T) {
	t.Helper()
	if got != want {
		t.Errorf("%s = %v, attendu %v", what, got, want)
	}
}

func findInterface(info *model.SNMPInfo, index int) *model.SNMPInterface {
	for i := range info.Interfaces {
		if info.Interfaces[i].Index == index {
			return &info.Interfaces[i]
		}
	}
	return nil
}

func findFDB(topo *model.SNMPTopology, mac string, vlan int) *model.FDBEntry {
	for i := range topo.FDB {
		if topo.FDB[i].MAC == mac && topo.FDB[i].VLAN == vlan {
			return &topo.FDB[i]
		}
	}
	return nil
}

func findNeighbor(topo *model.SNMPTopology, protocol, sysName string) *model.Neighbor {
	for i := range topo.Neighbors {
		if topo.Neighbors[i].Protocol == protocol && topo.Neighbors[i].SysName == sysName {
			return &topo.Neighbors[i]
		}
	}
	return nil
}

// --- Routeur de type MikroTik ----------------------------------------------

func TestProbeRouterFull(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": routerMIB()})
	cfg := testConfig(a)
	info := mustProbe(t, a, cfg, DepthFull)

	eq(t, "Version", info.Version, "2c")
	eq(t, "Community", info.Community, "public")
	eq(t, "Port", info.Port, a.port)
	eq(t, "SysName", info.SysName, "gw-bureau")
	eq(t, "SysDescr", info.SysDescr, "RouterOS RB4011iGS+")
	eq(t, "SysObjectID", info.SysObjectID, "1.3.6.1.4.1.14988.1")
	eq(t, "SysContact", info.SysContact, "admin@example.net")
	eq(t, "SysLocation", info.SysLocation, "Baie 1")
	eq(t, "SysServices", info.SysServices, 78)
	eq(t, "EnterpriseID", info.EnterpriseID, 14988)
	eq(t, "EnterpriseName", info.EnterpriseName, "MikroTik")
	eq(t, "UptimeSeconds", info.UptimeSeconds, int64(2000000))
	eq(t, "IPForwarding", info.IPForwarding, true)
	eq(t, "BridgePorts", info.BridgePorts, 0)
	eq(t, "Model", info.Model, "RB4011iGS+")
	eq(t, "Serial", info.Serial, "ABCD1234EFGH")
	eq(t, "Firmware", info.Firmware, "7.15.3")

	if len(info.Interfaces) != 4 {
		t.Fatalf("interfaces: %d, attendu 4", len(info.Interfaces))
	}
	wan := findInterface(info, 1)
	eq(t, "ether1.Name", wan.Name, "ether1")
	eq(t, "ether1.Alias", wan.Alias, "WAN fibre")
	eq(t, "ether1.Type", wan.Type, 6)
	eq(t, "ether1.TypeName", wan.TypeName, "ethernet")
	eq(t, "ether1.MTU", wan.MTU, 1500)
	eq(t, "ether1.SpeedMbps", wan.SpeedMbps, int64(1000))
	eq(t, "ether1.MAC", wan.MAC, "48:8F:5A:00:00:01")
	eq(t, "ether1.AdminUp", wan.AdminUp, true)
	eq(t, "ether1.OperUp", wan.OperUp, true)
	eq(t, "ether1.InOctets", wan.InOctets, uint64(5_000_000_001))
	eq(t, "ether1.OutOctets", wan.OutOctets, uint64(9_000_000_001))
	eq(t, "ether1.InErrors", wan.InErrors, uint64(3))
	eq(t, "ether1.LastChange", wan.LastChange, int64(3600))
	if !reflect.DeepEqual(wan.IPs, []string{"203.0.113.10/30"}) {
		t.Errorf("ether1.IPs = %v", wan.IPs)
	}
	bridge := findInterface(info, 3)
	eq(t, "bridge.SpeedMbps", bridge.SpeedMbps, int64(10000))
	eq(t, "bridge.TypeName", bridge.TypeName, "bridge")
	if !reflect.DeepEqual(bridge.IPs, []string{"192.168.88.1/24", "2001:db8::1/64"}) {
		t.Errorf("bridge.IPs = %v", bridge.IPs)
	}
	wlan := findInterface(info, 4)
	eq(t, "wlan1.OperUp", wlan.OperUp, false)
	eq(t, "wlan1.TypeName", wlan.TypeName, "wifi")

	if info.Printer != nil || info.UPS != nil {
		t.Errorf("imprimante/onduleur détectés à tort: %+v %+v", info.Printer, info.UPS)
	}
	if info.Host == nil {
		t.Fatal("Host manquant")
	}
	eq(t, "Host.MemoryMB", info.Host.MemoryMB, int64(1024))
	if !reflect.DeepEqual(info.Host.CPULoad, []int{5, 12, 7, 30}) {
		t.Errorf("Host.CPULoad = %v", info.Host.CPULoad)
	}
	if len(info.Host.Storage) != 2 {
		t.Fatalf("Host.Storage: %d entrées", len(info.Host.Storage))
	}
	ram := info.Host.Storage[0]
	eq(t, "Storage[0].Kind", ram.Kind, "ram")
	eq(t, "Storage[0].SizeBytes", ram.SizeBytes, uint64(1048576*1024))
	eq(t, "Storage[0].UsedBytes", ram.UsedBytes, uint64(262144*1024))
	eq(t, "Storage[1].Kind", info.Host.Storage[1].Kind, "disk")
	eq(t, "Storage[1].Descr", info.Host.Storage[1].Descr, "system disk")

	// Topologie.
	topo := mustTopology(t, cfg, info)
	if len(topo.Errors) > 0 {
		t.Errorf("Topology.Errors = %v", topo.Errors)
	}
	wantARP := []model.ARPEntry{
		{IP: "203.0.113.9", MAC: macISP, IfIndex: 1, IfName: "ether1"},
		{IP: "192.168.88.10", MAC: macPC, IfIndex: 3, IfName: "bridge"},
		{IP: "192.168.88.20", MAC: macNAS, IfIndex: 3, IfName: "bridge"},
	}
	if !reflect.DeepEqual(topo.ARP, wantARP) {
		t.Errorf("ARP = %+v", topo.ARP)
	}
	wantNDP := []model.ARPEntry{{IP: "2001:db8::20", MAC: macNAS, IfIndex: 3, IfName: "bridge"}}
	if !reflect.DeepEqual(topo.NDP, wantNDP) {
		t.Errorf("NDP = %+v", topo.NDP)
	}
	if len(topo.FDB) != 3 {
		t.Fatalf("FDB: %d entrées, attendu 3 (%+v)", len(topo.FDB), topo.FDB)
	}
	if e := findFDB(topo, macPhone, 0); e == nil || e.IfIndex != 4 || e.IfName != "wlan1" {
		t.Errorf("FDB téléphone = %+v", e)
	}
	if e := findFDB(topo, macPC, 0); e == nil || e.IfIndex != 2 || e.IfName != "ether2" {
		t.Errorf("FDB PC = %+v", e)
	}
	n := findNeighbor(topo, "mndp", "sw-etage")
	if n == nil {
		t.Fatalf("voisin MikroTik absent: %+v", topo.Neighbors)
	}
	eq(t, "mndp.Source", n.Source, "snmp")
	eq(t, "mndp.MAC", n.MAC, macSwitch2)
	eq(t, "mndp.Platform", n.Platform, "MikroTik")
	eq(t, "mndp.Version", n.Version, "7.14.2 (stable)")
	eq(t, "mndp.LocalIfIndex", n.LocalIfIndex, 2)
	eq(t, "mndp.LocalPort", n.LocalPort, "ether2")
	if !reflect.DeepEqual(n.MgmtIPs, []string{"192.168.88.2"}) {
		t.Errorf("mndp.MgmtIPs = %v", n.MgmtIPs)
	}
}

// Topology sans interfaces préalablement lues : les noms sont relus.
func TestTopologyAfterIdentityOnly(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": routerMIB()})
	cfg := testConfig(a)
	info := mustProbe(t, a, cfg, DepthIdentity)
	if len(info.Interfaces) != 0 || info.Host != nil {
		t.Fatalf("DepthIdentity a collecté trop: %d interfaces", len(info.Interfaces))
	}
	eq(t, "Model", info.Model, "RB4011iGS+")
	topo := mustTopology(t, cfg, info)
	if len(topo.ARP) != 3 || topo.ARP[1].IfName != "bridge" {
		t.Errorf("ARP = %+v", topo.ARP)
	}
	if info.Topology != nil {
		t.Error("Topology ne doit pas modifier info")
	}
}

// --- Commutateur de type Cisco ----------------------------------------------

func startSwitch(t *testing.T) *fakeAgent {
	def, v1, v10 := switchMIB()
	return startAgent(t, map[string]mib{"public": def, "public@1": v1, "public@10": v10})
}

func TestProbeSwitchIdentity(t *testing.T) {
	a := startSwitch(t)
	before := a.requests.Load()
	info := mustProbe(t, a, testConfig(a), DepthIdentity)

	eq(t, "EnterpriseName", info.EnterpriseName, "Cisco")
	eq(t, "SysName", info.SysName, "sw-coeur.example.net")
	if strings.ContainsAny(info.SysDescr, "\r\n") || !strings.Contains(info.SysDescr, "(fc3) Technical Support") {
		t.Errorf("SysDescr mal nettoyé: %q", info.SysDescr)
	}
	eq(t, "Model", info.Model, "WS-C2960X-24PS-L")
	eq(t, "Serial", info.Serial, "FOC1234X0AB")
	eq(t, "Firmware", info.Firmware, "15.2(7)E3")
	eq(t, "HardwareRev", info.HardwareRev, "V05")
	eq(t, "BridgePorts", info.BridgePorts, 28)
	eq(t, "IPForwarding", info.IPForwarding, false)
	eq(t, "UptimeSeconds", info.UptimeSeconds, int64(864000))
	if n := a.requests.Load() - before; n > 12 {
		t.Errorf("identité : %d datagrammes reçus par l'agent, attendu ≤ 12", n)
	}
}

func TestTopologySwitch(t *testing.T) {
	a := startSwitch(t)
	cfg := testConfig(a)
	info := mustProbe(t, a, cfg, DepthFull)
	if len(info.Interfaces) != 5 {
		t.Fatalf("interfaces: %d", len(info.Interfaces))
	}
	eq(t, "Vlan1.IPs", strings.Join(findInterface(info, 1).IPs, ","), "192.168.1.10/24")
	eq(t, "Gi1/0/2.SpeedMbps", findInterface(info, 10102).SpeedMbps, int64(100))

	topo := mustTopology(t, cfg, info)
	if len(topo.Errors) > 0 {
		t.Logf("Topology.Errors = %v", topo.Errors)
	}

	// FDB : VLAN 1 (contexte par défaut requalifié) + VLAN 10 ; le VLAN 20
	// ne répond pas et ne doit pas faire échouer la lecture.
	type fdb struct {
		mac    string
		vlan   int
		ifName string
	}
	var got []fdb
	for _, e := range topo.FDB {
		got = append(got, fdb{e.MAC, e.VLAN, e.IfName})
	}
	want := []fdb{
		{macPC, 1, "Gi1/0/1"},
		{macPhone, 10, "Gi1/0/2"},
		{macCamera, 10, "Gi1/0/3"},
		{macUplink, 1, "Gi1/0/25"},
		{macUplink, 10, "Gi1/0/25"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("FDB = %+v\nattendu %+v", got, want)
	}
	if e := findFDB(topo, macCamera, 10); e == nil || e.IfIndex != 10103 {
		t.Errorf("FDB caméra = %+v", e)
	}

	// LLDP.
	phone := findNeighbor(topo, "lldp", "SEP001122334455")
	if phone == nil {
		t.Fatalf("voisin LLDP téléphone absent: %+v", topo.Neighbors)
	}
	eq(t, "phone.ChassisID", phone.ChassisID, "192.168.10.50")
	eq(t, "phone.PortID", phone.PortID, macPhone)
	eq(t, "phone.MAC", phone.MAC, macPhone)
	eq(t, "phone.PortDescr", phone.PortDescr, "SW PORT")
	eq(t, "phone.LocalPort", phone.LocalPort, "Gi1/0/2")
	eq(t, "phone.LocalIfIndex", phone.LocalIfIndex, 10102)
	eq(t, "phone.Platform", phone.Platform, "CP-7841")
	eq(t, "phone.Version", phone.Version, "sip78xx.12-8-1")
	if !reflect.DeepEqual(phone.Capabilities, []string{"phone"}) {
		t.Errorf("phone.Capabilities = %v", phone.Capabilities)
	}
	if !reflect.DeepEqual(phone.MgmtIPs, []string{"192.168.10.50"}) {
		t.Errorf("phone.MgmtIPs = %v", phone.MgmtIPs)
	}
	ap := findNeighbor(topo, "lldp", "ap-etage1")
	if ap == nil {
		t.Fatalf("voisin LLDP AP absent")
	}
	eq(t, "ap.ChassisID", ap.ChassisID, macAP)
	eq(t, "ap.MAC", ap.MAC, macAP)
	eq(t, "ap.PortID", ap.PortID, "ether1")
	eq(t, "ap.LocalPort", ap.LocalPort, "Gi1/0/25")
	eq(t, "ap.LocalIfIndex", ap.LocalIfIndex, 10125)
	eq(t, "ap.VLAN", ap.VLAN, 1)
	if !reflect.DeepEqual(ap.Capabilities, []string{"bridge", "wlan-ap", "router"}) {
		t.Errorf("ap.Capabilities = %v", ap.Capabilities)
	}
	if !reflect.DeepEqual(ap.MgmtIPs, []string{"192.168.1.250"}) {
		t.Errorf("ap.MgmtIPs = %v", ap.MgmtIPs)
	}

	// CDP.
	cdp := findNeighbor(topo, "cdp", "sw-distrib.example.net")
	if cdp == nil {
		t.Fatalf("voisin CDP absent")
	}
	eq(t, "cdp.Source", cdp.Source, "snmp")
	eq(t, "cdp.PortID", cdp.PortID, "GigabitEthernet1/0/48")
	eq(t, "cdp.Platform", cdp.Platform, "cisco WS-C3750X-48P")
	eq(t, "cdp.Version", cdp.Version, "Cisco IOS Software, C3750E Software, Version 15.0(2)SE11")
	eq(t, "cdp.LocalIfIndex", cdp.LocalIfIndex, 10125)
	eq(t, "cdp.LocalPort", cdp.LocalPort, "Gi1/0/25")
	eq(t, "cdp.VLAN", cdp.VLAN, 1)
	if !reflect.DeepEqual(cdp.MgmtIPs, []string{"192.168.1.2"}) {
		t.Errorf("cdp.MgmtIPs = %v", cdp.MgmtIPs)
	}
	if !reflect.DeepEqual(cdp.Capabilities, []string{"router", "bridge", "igmp"}) {
		t.Errorf("cdp.Capabilities = %v", cdp.Capabilities)
	}
	eq(t, "nombre de voisins", len(topo.Neighbors), 3)
}

// --- Imprimante --------------------------------------------------------------

func TestProbePrinter(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": printerMIB()})
	info := mustProbe(t, a, testConfig(a), DepthFull)

	eq(t, "EnterpriseName", info.EnterpriseName, "HP")
	eq(t, "Model", info.Model, "HP Color LaserJet Pro M454dn")
	eq(t, "Serial", info.Serial, "PHB1234567")
	eq(t, "Firmware", info.Firmware, "002_2310A")
	pr := info.Printer
	if pr == nil {
		t.Fatal("Printer manquant")
	}
	eq(t, "Printer.Model", pr.Model, "HP Color LaserJet Pro M454dn")
	eq(t, "Printer.Status", pr.Status, "idle")
	eq(t, "Printer.PageCount", pr.PageCount, int64(48211))
	wantAlerts := []string{"low toner", "Niveau de toner jaune bas {10034}", "Mode veille actif"}
	if !reflect.DeepEqual(pr.Alerts, wantAlerts) {
		t.Errorf("Printer.Alerts = %q", pr.Alerts)
	}
	want := []model.PrinterSupply{
		{Name: "Black Cartridge HP W2030A", Type: "toner", Color: "black", Level: 960, Max: 2400, Percent: 40},
		{Name: "Cyan Cartridge HP W2031A", Type: "toner", Color: "cyan", Level: 75, Max: 100, Percent: 75},
		{Name: "Magenta Cartridge HP W2033A", Type: "toner", Color: "magenta", Level: -3, Max: 100, Percent: -1},
		{Name: "Cartouche W2032A", Type: "toner", Color: "yellow", Level: 5, Max: 100, Percent: 5},
		{Name: "Collecteur de toner usagé", Type: "waste", Color: "", Level: -2, Max: -2, Percent: -1},
	}
	if !reflect.DeepEqual(pr.Supplies, want) {
		t.Errorf("Printer.Supplies =\n%+v\nattendu\n%+v", pr.Supplies, want)
	}
	if info.Host == nil || info.Host.MemoryMB != 256 {
		t.Errorf("Host = %+v", info.Host)
	}
	if len(info.Interfaces) != 1 || info.Interfaces[0].MAC != macPrinter {
		t.Errorf("Interfaces = %+v", info.Interfaces)
	}
}

// --- Commutateur Q-BRIDGE en SNMPv1 ------------------------------------------

func TestProbeAndTopologyV1QBridge(t *testing.T) {
	a := startAgent(t, map[string]mib{"private": qbridgeMIB()})
	a.configure(func(a *fakeAgent) { a.v2c = false })
	cfg := testConfig(a, "public", "private")
	info := mustProbe(t, a, cfg, DepthFull)

	eq(t, "Version", info.Version, "1")
	eq(t, "Community", info.Community, "private")
	eq(t, "Model", info.Model, "J9772A 2530-48G-PoEP")
	eq(t, "Serial", info.Serial, "CN12ABC34D")
	eq(t, "Firmware", info.Firmware, "YA.16.10.0015")
	eq(t, "BridgePorts", info.BridgePorts, 52)
	if len(info.Interfaces) != 3 {
		t.Fatalf("interfaces: %d", len(info.Interfaces))
	}
	eq(t, "port 2 VLAN", findInterface(info, 2).VLAN, 20)
	eq(t, "port 1 VLAN", findInterface(info, 1).VLAN, 1)
	eq(t, "port 1 InOctets", findInterface(info, 1).InOctets, uint64(1234567)) // pas de compteurs 64 bits en v1
	if a.bulks.Load() != 0 {
		t.Errorf("GETBULK émis en SNMPv1: %d", a.bulks.Load())
	}

	topo := mustTopology(t, cfg, info)
	if len(topo.Errors) > 0 {
		t.Errorf("Topology.Errors = %v", topo.Errors)
	}
	if e := findFDB(topo, macPC, 1); e == nil || e.IfIndex != 1 {
		t.Errorf("FDB PC VLAN 1 = %+v (%+v)", e, topo.FDB)
	}
	if e := findFDB(topo, macNAS, 20); e == nil || e.IfIndex != 2 {
		t.Errorf("FDB NAS VLAN 20 = %+v", e)
	}
	if e := findFDB(topo, macPC, 20); e == nil || e.IfIndex != 3 {
		t.Errorf("FDB PC VLAN 20 = %+v", e)
	}
	if e := findFDB(topo, macCamera, 0); e == nil || e.IfIndex != 3 {
		t.Errorf("FDB caméra (BRIDGE-MIB seul) = %+v", e)
	}
	eq(t, "taille FDB", len(topo.FDB), 4)
	wantARP := []model.ARPEntry{{IP: "10.0.0.7", MAC: macPrinter, IfIndex: 5}}
	if !reflect.DeepEqual(topo.ARP, wantARP) {
		t.Errorf("ARP = %+v", topo.ARP)
	}
	n := findNeighbor(topo, "lldp", "nas-compta")
	if n == nil {
		t.Fatalf("voisin LLDP absent: %+v", topo.Neighbors)
	}
	eq(t, "lldp.ChassisID", n.ChassisID, "nas-compta")
	eq(t, "lldp.PortID", n.PortID, "eth0")
	eq(t, "lldp.MAC", n.MAC, "")
	eq(t, "lldp.LocalIfIndex", n.LocalIfIndex, 1)
	eq(t, "lldp.LocalPort", n.LocalPort, "1")
	if !reflect.DeepEqual(n.Capabilities, []string{"station"}) {
		t.Errorf("lldp.Capabilities = %v", n.Capabilities)
	}
}

// --- Onduleur ----------------------------------------------------------------

func TestProbeUPS(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": upsMIB()})
	info := mustProbe(t, a, testConfig(a), DepthFull)
	eq(t, "EnterpriseName", info.EnterpriseName, "APC")
	eq(t, "Model", info.Model, "Smart-UPS 1500 RM")
	eq(t, "Serial", info.Serial, "AS1234567890")
	eq(t, "Firmware", info.Firmware, "UPS 09.3 / ID=18")
	u := info.UPS
	if u == nil {
		t.Fatal("UPS manquant")
	}
	want := model.UPSInfo{Model: "Smart-UPS 1500", BatteryStatus: "normal", ChargePercent: 97, RuntimeMinutes: 43, LoadPercent: 22}
	if *u != want {
		t.Errorf("UPS = %+v, attendu %+v", *u, want)
	}

	// Version PowerNet seule (pas de UPS-MIB standard), sur batterie.
	m := upsMIB()
	for oid := range m {
		if strings.HasPrefix(oid, "1.3.6.1.2.1.33.") {
			delete(m, oid)
		}
	}
	m.num(oidApcOutputStatus, 3)
	m.num(oidApcBatteryStatus, 3)
	b := startAgent(t, map[string]mib{"public": m})
	info = mustProbe(t, b, testConfig(b), DepthFull)
	want = model.UPSInfo{Model: "Smart-UPS 1500 RM", BatteryStatus: "low", ChargePercent: 97, RuntimeMinutes: 43, LoadPercent: 22, OnBattery: true}
	if info.UPS == nil || *info.UPS != want {
		t.Errorf("UPS (PowerNet) = %+v, attendu %+v", info.UPS, want)
	}
}

// --- Détection ---------------------------------------------------------------

func TestProbeNoAgent(t *testing.T) {
	// Port fermé : l'ICMP « port inaccessible » doit éviter d'attendre. Sous
	// Windows, Go désactive ce signalement sur ses sockets UDP
	// (SIO_UDP_CONNRESET) : la sonde attend son délai, sans se tromper.
	cfg := Config{Port: closedPort(t), Communities: []string{"public", "private"}, Timeout: 2 * time.Second}
	limit := time.Second
	if runtime.GOOS == "windows" {
		limit = cfg.Timeout + time.Second
	}
	start := time.Now()
	info, err := Probe(context.Background(), "127.0.0.1", cfg, DepthFull)
	if info != nil || err != nil {
		t.Fatalf("port fermé: info=%v err=%v", info, err)
	}
	if d := time.Since(start); d > limit {
		t.Errorf("port fermé: %v, attendu au plus %v", d, limit)
	}

	// Hôte muet : environ un délai, pas davantage, quel que soit le nombre
	// d'identifiants.
	cfg = Config{
		Port:        blackhole(t),
		Communities: []string{"public", "private", "secret"},
		V3:          []model.SNMPv3Cred{{User: "admin", AuthProto: "SHA", AuthPass: "motdepasse1", PrivProto: "AES", PrivPass: "motdepasse2"}},
		Timeout:     testTimeout,
		Retries:     3,
	}
	start = time.Now()
	info, err = Probe(context.Background(), "127.0.0.1", cfg, DepthFull)
	d := time.Since(start)
	if info != nil || err != nil {
		t.Fatalf("hôte muet: info=%v err=%v", info, err)
	}
	if d < testTimeout*8/10 || d > testTimeout*2 {
		t.Errorf("hôte muet: %v, attendu environ %v", d, testTimeout)
	}
}

func TestProbeCommunitySelection(t *testing.T) {
	// L'agent connaît "secret" et "public" : la première de la liste gagne,
	// en v2c de préférence.
	a := startAgent(t, map[string]mib{"public": routerMIB(), "secret": routerMIB()})
	info := mustProbe(t, a, testConfig(a, "inconnue", "secret", "public"), DepthIdentity)
	eq(t, "Community", info.Community, "secret")
	eq(t, "Version", info.Version, "2c")

	// Détection rapide : une communauté muette en tête ne coûte qu'un court
	// délai de grâce, pas le délai complet.
	cfg := testConfig(a, "inconnue", "public")
	cfg.Timeout = 3 * time.Second
	start := time.Now()
	info = mustProbe(t, a, cfg, DepthIdentity)
	eq(t, "Community", info.Community, "public")
	if d := time.Since(start); d > time.Second {
		t.Errorf("détection: %v, attendu bien moins que le délai", d)
	}

	// Aucune communauté valide.
	got, err := Probe(context.Background(), "127.0.0.1", testConfig(a, "nope"), DepthIdentity)
	if got != nil || err != nil {
		t.Errorf("communauté inconnue: info=%v err=%v", got, err)
	}

	// Valeurs par défaut : "public" si rien n'est configuré.
	info = mustProbe(t, a, Config{Port: a.port, Timeout: testTimeout}, DepthIdentity)
	eq(t, "Community (défaut)", info.Community, "public")
}

// --- Robustesse ----------------------------------------------------------------

// compareProbes vérifie que deux collectes donnent le même résultat.
func compareProbes(t *testing.T, what string, got, want *model.SNMPInfo) {
	t.Helper()
	g, w := *got, *want
	g.CollectedAt, w.CollectedAt = time.Time{}, time.Time{}
	if !reflect.DeepEqual(g, w) {
		t.Errorf("%s: résultat différent de la référence\n%+v\n%+v", what, g, w)
	}
}

func TestFallbacks(t *testing.T) {
	ref := startSwitch(t)
	cfg := testConfig(ref)
	want := mustProbe(t, ref, cfg, DepthFull)
	wantTopo := mustTopology(t, cfg, want)

	cases := []struct {
		name string
		set  func(a *fakeAgent)
	}{
		{"sans GETBULK", func(a *fakeAgent) { a.dropBulk = true }},
		{"sans requêtes multi-OID", func(a *fakeAgent) { a.dropMulti = true }},
		{"réponses tronquées à 5 varbinds", func(a *fakeAgent) { a.maxVars = 5 }},
		{"réponses tronquées à 1 varbind", func(a *fakeAgent) { a.maxVars = 1 }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := startSwitch(t)
			a.configure(tc.set)
			cfg := testConfig(a)
			cfg.Timeout = 150 * time.Millisecond
			cfg.Retries = -1
			got := mustProbe(t, a, cfg, DepthFull)
			got.Port = want.Port
			compareProbes(t, tc.name, got, want)
			got.Port = a.port
			topo := mustTopology(t, cfg, got)
			if !reflect.DeepEqual(topo.FDB, wantTopo.FDB) || !reflect.DeepEqual(topo.Neighbors, wantTopo.Neighbors) {
				t.Errorf("topologie différente de la référence\n%+v\n%+v", topo, wantTopo)
			}
		})
	}
}

// En SNMPv1, les objets absents ne doivent pas coûter un aller-retour chacun,
// et un agent qui refuse les requêtes multi-OID reste lisible.
func TestV1Efficiency(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": qbridgeMIB()})
	a.configure(func(a *fakeAgent) { a.v2c = false })
	cfg := testConfig(a)
	want := mustProbe(t, a, cfg, DepthFull)
	before := a.requests.Load()
	mustProbe(t, a, cfg, DepthIdentity)
	if n := a.requests.Load() - before; n > 12 {
		t.Errorf("identité en v1 : %d datagrammes, attendu ≤ 12", n)
	}

	b := startAgent(t, map[string]mib{"public": qbridgeMIB()})
	b.configure(func(a *fakeAgent) { a.v2c = false; a.dropMulti = true })
	cfgB := testConfig(b)
	cfgB.Timeout = 150 * time.Millisecond
	cfgB.Retries = -1
	got := mustProbe(t, b, cfgB, DepthFull)
	got.Port = want.Port
	compareProbes(t, "v1 sans multi-OID", got, want)
}

func TestRowLimit(t *testing.T) {
	// Une table plus longue que le plafond est tronquée, pas parcourue en entier.
	m := mib{}
	addSystem(m, "big", "1.3.6.1.4.1.8072.3.2.10", "big", 10)
	for i := 0; i < 300; i++ {
		m.num(oidDot1dTpFdbPort+"."+macIndex("02:00:00:00:"+hexByte(i/256)+":"+hexByte(i%256)), 1+i%4)
	}
	a := startAgent(t, map[string]mib{"public": m})
	s, err := openSession(context.Background(), "127.0.0.1", a.port, credential{version: gosnmp.Version2c, community: "public"}, testTimeout, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	rows := 0
	truncated, err := s.walk(oidDot1dTpFdbPort, 100, func(string, gosnmp.SnmpPDU) { rows++ })
	if err != nil || !truncated || rows != 100 {
		t.Errorf("walk plafonné: rows=%d truncated=%v err=%v", rows, truncated, err)
	}
	tbl, err := s.readTable([]string{oidDot1dTpFdbPort, oidDot1dTpFdbPort}, 50)
	if err != nil || len(tbl.order) != 50 || !tbl.truncated {
		t.Errorf("readTable plafonné: rows=%d truncated=%v err=%v", len(tbl.order), tbl.truncated, err)
	}
}

func hexByte(n int) string {
	const digits = "0123456789abcdef"
	return string([]byte{digits[n>>4&0xf], digits[n&0xf]})
}

func TestContextCancel(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": routerMIB()})
	a.configure(func(a *fakeAgent) { a.delay = 80 * time.Millisecond })
	cfg := testConfig(a)
	cfg.Timeout = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(250*time.Millisecond, cancel)
	start := time.Now()
	info, err := Probe(ctx, "127.0.0.1", cfg, DepthFull)
	d := time.Since(start)
	if err == nil {
		t.Errorf("Probe annulé: erreur attendue (info=%v)", info != nil)
	}
	if d > time.Second {
		t.Errorf("Probe annulé: retour en %v, attendu < 1 s", d)
	}

	// Contexte déjà annulé.
	ctx2, cancel2 := context.WithCancel(context.Background())
	cancel2()
	info, err = Probe(ctx2, "127.0.0.1", cfg, DepthFull)
	if info != nil || err == nil {
		t.Errorf("contexte annulé: info=%v err=%v", info, err)
	}

	// Échéance pendant Topology.
	a.configure(func(a *fakeAgent) { a.delay = 0 })
	info = mustProbe(t, a, testConfig(a), DepthIdentity)
	a.configure(func(a *fakeAgent) { a.silent = true })
	ctx3, cancel3 := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel3()
	start = time.Now()
	_, err = Topology(ctx3, "127.0.0.1", cfg, info)
	if err == nil || time.Since(start) > time.Second {
		t.Errorf("Topology à échéance: err=%v durée=%v", err, time.Since(start))
	}
}

func TestAgentDiesMidway(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": routerMIB()})
	cfg := testConfig(a)
	cfg.Timeout = 150 * time.Millisecond
	cfg.Retries = -1
	info := mustProbe(t, a, cfg, DepthIdentity)

	// L'agent se tait : Topology doit abandonner vite et le signaler.
	a.configure(func(a *fakeAgent) { a.silent = true })
	start := time.Now()
	topo, err := Topology(context.Background(), "127.0.0.1", cfg, info)
	d := time.Since(start)
	if err == nil {
		t.Errorf("agent muet: erreur attendue, topo=%+v", topo)
	}
	if topo == nil || len(topo.Errors) == 0 {
		t.Errorf("agent muet: Errors devrait être renseigné: %+v", topo)
	}
	if d > 2*time.Second {
		t.Errorf("agent muet: abandon en %v, attendu ≤ quelques délais", d)
	}

	// Même chose pendant Probe : la détection réussit puis plus rien.
	b := startAgent(t, map[string]mib{"public": routerMIB()})
	b.configure(func(a *fakeAgent) { a.silentAfter = 8 })
	cfgB := testConfig(b)
	cfgB.Timeout = 150 * time.Millisecond
	cfgB.Retries = -1
	start = time.Now()
	info, err = Probe(context.Background(), "127.0.0.1", cfgB, DepthFull)
	if err != nil || info == nil {
		t.Fatalf("agent muet en cours de Probe: info=%v err=%v", info, err)
	}
	if len(info.Errors) == 0 {
		t.Errorf("agent muet en cours de Probe: Errors vide (%+v)", info)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("agent muet en cours de Probe: %v", d)
	}
}

func TestGarbageResponses(t *testing.T) {
	a := startAgent(t, map[string]mib{"public": routerMIB()})
	a.configure(func(a *fakeAgent) { a.garbage = true })
	info, err := Probe(context.Background(), "127.0.0.1", testConfig(a), DepthFull)
	if info != nil || err != nil {
		t.Errorf("réponses invalides: info=%v err=%v", info, err)
	}

	// Valeurs de types inattendus : pas de panique, champs simplement vides.
	m := routerMIB()
	m.num(oidSysDescr, 42)
	m.str(oidSysUpTime, "pas un nombre")
	m.str(oidSysObjectID, "n'importe quoi")
	m.str(oidIPForwarding, "1")
	m.bytes(oidIfEntry+".6.1", []byte{1, 2, 3})
	m.str(oidIfEntry+".3.2", "ethernet")
	m.num(oidIPNetToMediaPhys+".3.192.168.88.10", 7)
	m.str(oidDot1dTpFdbPort+"."+macIndex(macPC), "x")
	m.num(oidMtxrNeighbor+".3.1", 12)
	b := startAgent(t, map[string]mib{"public": m})
	cfg := testConfig(b)
	info, err = Probe(context.Background(), "127.0.0.1", cfg, DepthFull)
	if err != nil || info == nil {
		t.Fatalf("types inattendus: info=%v err=%v", info, err)
	}
	eq(t, "SysDescr (entier)", info.SysDescr, "42")
	eq(t, "EnterpriseID", info.EnterpriseID, 0)
	eq(t, "IPForwarding (texte \"1\")", info.IPForwarding, true)
	eq(t, "MAC invalide", findInterface(info, 1).MAC, "")
	topo, err := Topology(context.Background(), "127.0.0.1", cfg, info)
	if err != nil || topo == nil {
		t.Fatalf("types inattendus (topologie): %v", err)
	}
	for _, e := range topo.ARP {
		if e.IP == "192.168.88.10" {
			t.Errorf("entrée ARP invalide conservée: %+v", e)
		}
	}
}

func TestTopologyErrors(t *testing.T) {
	if _, err := Topology(context.Background(), "127.0.0.1", Config{}, nil); err == nil {
		t.Error("Topology(nil): erreur attendue")
	}
	info := &model.SNMPInfo{Version: "3", V3User: "absent"}
	if _, err := Topology(context.Background(), "127.0.0.1", Config{}, info); err == nil {
		t.Error("identifiant v3 absent de la configuration: erreur attendue")
	}
	info = &model.SNMPInfo{Version: "9"}
	if _, err := Topology(context.Background(), "127.0.0.1", Config{}, info); err == nil {
		t.Error("version inconnue: erreur attendue")
	}
}

// --- Fonctions utilitaires -----------------------------------------------------

func TestHelpers(t *testing.T) {
	eq(t, "cleanText NUL", cleanText([]byte("abc\x00\x00")), "abc")
	eq(t, "cleanText contrôle", cleanText([]byte("  a\r\n\tb  \x01c\x7fd ")), "a b cd")
	eq(t, "cleanText Latin-1", cleanText([]byte("usag\xe9")), "usagé")
	eq(t, "cleanText UTF-8", cleanText([]byte("Étage 2")), "Étage 2")
	eq(t, "cleanText long", len(cleanText([]byte(strings.Repeat("é", 5000)))) <= maxTextLen, true)

	eq(t, "formatMAC", formatMAC([]byte{0, 0x1d, 0xaa, 1, 2, 0xff}), "00:1D:AA:01:02:FF")
	eq(t, "formatMAC nul", formatMAC(make([]byte, 6)), "")
	eq(t, "formatMAC court", formatMAC([]byte{1, 2}), "")
	eq(t, "parseMACText :", parseMACText("aa:bb:cc:dd:ee:ff"), "AA:BB:CC:DD:EE:FF")
	eq(t, "parseMACText .", parseMACText("aabb.ccdd.eeff"), "AA:BB:CC:DD:EE:FF")
	eq(t, "parseMACText -", parseMACText("AA-BB-CC-DD-EE-FF"), "AA:BB:CC:DD:EE:FF")
	eq(t, "parseMACText invalide", parseMACText("GigabitEther1"), "")
	eq(t, "macFromIndex", macFromIndex([]int{0, 17, 34, 51, 68, 255}), "00:11:22:33:44:FF")
	eq(t, "macFromIndex hors borne", macFromIndex([]int{0, 17, 34, 51, 68, 256}), "")

	eq(t, "compareOID <", compareOID("1.3.6.1.2", "1.3.6.1.10") < 0, true)
	eq(t, "compareOID préfixe", compareOID("1.3.6", "1.3.6.1") < 0, true)
	eq(t, "compareOID =", compareOID("1.3.6.1", "1.3.6.1"), 0)
	eq(t, "hasOIDPrefix", hasOIDPrefix("1.3.6.10.1", "1.3.6.1"), false)
	eq(t, "hasOIDPrefix vrai", hasOIDPrefix("1.3.6.1.5", "1.3.6.1"), true)
	eq(t, "hasOIDPrefix égal", hasOIDPrefix("1.3.6.1", "1.3.6.1"), false)

	eq(t, "enterpriseFromOID", enterpriseFromOID(".1.3.6.1.4.1.14988.1"), 14988)
	eq(t, "enterpriseFromOID seul", enterpriseFromOID("1.3.6.1.4.1.9"), 9)
	eq(t, "enterpriseFromOID autre", enterpriseFromOID("1.3.6.1.2.1.1"), 0)
	eq(t, "EnterpriseName", EnterpriseName(2636), "Juniper")
	eq(t, "EnterpriseName inconnu", EnterpriseName(999999), "")
	if len(enterpriseNames) < 100 {
		t.Errorf("table des entreprises: %d entrées", len(enterpriseNames))
	}

	eq(t, "meaningful", meaningful(" N/A "), "")
	eq(t, "meaningful ok", meaningful(" FOC123 "), "FOC123")

	eq(t, "lldpMgmtAddr longueur", lldpMgmtAddr(1, []int{4, 10, 0, 0, 1}), "10.0.0.1")
	eq(t, "lldpMgmtAddr sans longueur", lldpMgmtAddr(1, []int{10, 0, 0, 1}), "10.0.0.1")
	eq(t, "lldpMgmtAddr invalide", lldpMgmtAddr(1, []int{10, 0, 0}), "")
	eq(t, "lldpMgmtAddr autre famille", lldpMgmtAddr(6, []int{1, 2, 3, 4, 5, 6}), "")
	if got := lldpCaps([]byte{0x28, 0x00}); !reflect.DeepEqual(got, []string{"bridge", "router"}) {
		t.Errorf("lldpCaps = %v", got)
	}
	if got := cdpCaps([]byte{0, 0, 0, 0x91}); !reflect.DeepEqual(got, []string{"router", "station", "phone"}) {
		t.Errorf("cdpCaps = %v", got)
	}
	id, m := lldpID(4, []byte{0xdc, 0x2c, 0x6e, 0x0a, 0x0b, 0x0c}, lldpSubtypeMAC, lldpSubtypeNetAddr)
	eq(t, "lldpID mac", id+"|"+m, macAP+"|"+macAP)
	id, m = lldpID(7, []byte("Gi0/1"), lldpSubtypeMAC, lldpSubtypeNetAddr)
	eq(t, "lldpID texte", id+"|"+m, "Gi0/1|")
	id, _ = lldpID(1, []byte{0x01, 0x02, 0xff}, lldpSubtypeMAC, lldpSubtypeNetAddr)
	eq(t, "lldpID binaire", id, "0102FF")

	cfg := Config{Port: 70000, Timeout: time.Millisecond, Retries: 99, Communities: []string{"a", "", "a", "b"}}.normalized()
	eq(t, "normalized Port", cfg.Port, DefaultPort)
	eq(t, "normalized Timeout", cfg.Timeout, 200*time.Millisecond)
	eq(t, "normalized Retries", cfg.Retries, 5)
	eq(t, "normalized Communities", strings.Join(cfg.Communities, ","), "a,b")
	eq(t, "normalized défaut", Config{}.normalized().Retries, DefaultRetries)
	eq(t, "normalized sans réémission", Config{Retries: -1}.normalized().Retries, 0)

	for _, c := range []model.SNMPv3Cred{
		{User: ""},
		{User: "u", AuthProto: "SHA3"},
		{User: "u", AuthProto: "SHA"},
		{User: "u", PrivProto: "AES", PrivPass: "x"},
		{User: "u", AuthProto: "SHA", AuthPass: "x", PrivProto: "AES"},
		{User: "u", AuthProto: "SHA", AuthPass: "x", PrivProto: "RC4", PrivPass: "y"},
	} {
		c := c
		if err := applyV3(&gosnmp.GoSNMP{}, &c); err == nil {
			t.Errorf("applyV3(%+v): erreur attendue", c)
		}
	}
	for _, auth := range []string{"", "md5", "SHA", "sha-224", "SHA256", "sha384", "SHA-512"} {
		for _, priv := range []string{"", "DES", "aes", "AES192", "AES256", "aes-192-c", "AES256C"} {
			if auth == "" && priv != "" {
				continue
			}
			c := model.SNMPv3Cred{User: "u", AuthProto: auth, AuthPass: "authpass1", PrivProto: priv, PrivPass: "privpass1"}
			if err := applyV3(&gosnmp.GoSNMP{}, &c); err != nil {
				t.Errorf("applyV3(%s/%s): %v", auth, priv, err)
			}
		}
	}
}
