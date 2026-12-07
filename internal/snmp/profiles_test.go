package snmp

import "strconv"

// Adresses MAC utilisées par les profils de test.
const (
	macPC      = "3C:52:82:11:22:33"
	macNAS     = "00:11:32:AA:BB:CC"
	macISP     = "00:1D:AA:10:20:30"
	macSwitch2 = "48:8F:5A:01:02:03"
	macPhone   = "00:11:22:33:44:55"
	macAP      = "DC:2C:6E:0A:0B:0C"
	macUplink  = "F8:B7:E2:99:88:77"
	macPrinter = "B0:5C:DA:40:50:60"
	macCamera  = "A4:14:37:0D:0E:0F"
)

// addSystem renseigne le groupe system.
func addSystem(m mib, descr, objectID, name string, uptimeSeconds uint32) {
	m.str(oidSysDescr, descr)
	m.oid(oidSysObjectID, objectID)
	m.ticks(oidSysUpTime, uptimeSeconds*100)
	m.str(oidSysContact, "admin@example.net")
	m.str(oidSysName, name)
	m.str(oidSysLocation, "Baie 1")
	m.num(oidSysServices, 78)
}

// testInterface décrit une ligne de ifTable/ifXTable.
type testInterface struct {
	index     int
	name      string
	descr     string
	alias     string
	ifType    int
	mac       string
	up        bool
	speedMbps uint
}

func addInterfaces(m mib, list []testInterface) {
	for _, it := range list {
		idx := "." + strconv.Itoa(it.index)
		m.num(oidIfEntry+".1"+idx, it.index)
		m.str(oidIfEntry+".2"+idx, it.descr)
		m.num(oidIfEntry+".3"+idx, it.ifType)
		m.num(oidIfEntry+".4"+idx, 1500)
		speed := uint64(it.speedMbps) * 1_000_000
		if speed > 4294967295 {
			speed = 4294967295
		}
		m.gauge(oidIfEntry+".5"+idx, uint(speed))
		if it.mac != "" {
			m.bytes(oidIfEntry+".6"+idx, mac(it.mac))
		} else {
			m.bytes(oidIfEntry+".6"+idx, nil)
		}
		m.num(oidIfEntry+".7"+idx, 1)
		oper := 2
		if it.up {
			oper = 1
		}
		m.num(oidIfEntry+".8"+idx, oper)
		m.ticks(oidIfEntry+".9"+idx, 360000)
		m.counter(oidIfEntry+".10"+idx, 1234567)
		m.counter(oidIfEntry+".14"+idx, 3)
		m.counter(oidIfEntry+".16"+idx, 7654321)
		m.counter(oidIfEntry+".20"+idx, 0)
		m.str(oidIfXEntry+".1"+idx, it.name)
		m.counter64(oidIfXEntry+".6"+idx, 5_000_000_000+uint64(it.index))
		m.counter64(oidIfXEntry+".10"+idx, 9_000_000_000+uint64(it.index))
		m.gauge(oidIfXEntry+".15"+idx, it.speedMbps)
		m.str(oidIfXEntry+".18"+idx, it.alias)
	}
}

// routerMIB : routeur de type MikroTik (RouterOS), avec pont, ARP, voisins.
func routerMIB() mib {
	m := mib{}
	addSystem(m, "RouterOS RB4011iGS+", "1.3.6.1.4.1.14988.1", "gw-bureau", 1234567)
	m.num(oidIPForwarding, 1)
	m.ticks(oidHrSystemUptime, 200000000) // 2 000 000 s : plus que sysUpTime

	m.str("1.3.6.1.4.1.14988.1.1.7.3.0", "ABCD1234EFGH")
	m.str("1.3.6.1.4.1.14988.1.1.4.4.0", "7.15.3")
	m.str("1.3.6.1.4.1.14988.1.1.7.8.0", "RB4011iGS+")

	addInterfaces(m, []testInterface{
		{1, "ether1", "ether1", "WAN fibre", 6, "48:8F:5A:00:00:01", true, 1000},
		{2, "ether2", "ether2", "", 6, "48:8F:5A:00:00:02", true, 1000},
		{3, "bridge", "bridge", "LAN", 209, "48:8F:5A:00:00:02", true, 10000},
		{4, "wlan1", "wlan1", "", 71, "48:8F:5A:00:00:04", false, 0},
	})

	// ipAddrTable
	m.num(oidIPAdEntIfIndex+".192.168.88.1", 3)
	m.ip(oidIPAdEntNetMask+".192.168.88.1", "255.255.255.0")
	m.num(oidIPAdEntIfIndex+".203.0.113.10", 1)
	m.ip(oidIPAdEntNetMask+".203.0.113.10", "255.255.255.252")
	// ipAddressTable : 2001:db8::1/64 sur le pont, fe80::1 ignorée
	v6 := "2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1"
	m.num(oidIPAddressIfIndex+"."+v6, 3)
	m.oid(oidIPAddressPrefix+"."+v6, "1.3.6.1.2.1.4.32.1.5.3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.0.64")
	ll := "2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.1"
	m.num(oidIPAddressIfIndex+"."+ll, 3)

	// ARP
	m.bytes(oidIPNetToMediaPhys+".3.192.168.88.10", mac(macPC))
	m.bytes(oidIPNetToMediaPhys+".3.192.168.88.20", mac(macNAS))
	m.bytes(oidIPNetToMediaPhys+".1.203.0.113.9", mac(macISP))
	m.bytes(oidIPNetToMediaPhys+".3.192.168.88.99", nil) // entrée incomplète
	// Voisins IPv6
	m.bytes(oidIPNetToPhysicalPhys+".3.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.32", mac(macNAS))
	m.bytes(oidIPNetToPhysicalPhys+".3.2.16.254.128.0.0.0.0.0.0.0.0.0.0.0.0.0.9", mac(macPC))
	m.bytes(oidIPNetToPhysicalPhys+".3.1.4.192.168.88.10", mac(macPC))

	// Pont : BRIDGE-MIB sans VLAN
	m.num(oidBasePortIfIndex+".1", 2)
	m.num(oidBasePortIfIndex+".2", 4)
	m.num(oidDot1dTpFdbPort+"."+macIndex(macPC), 1)
	m.num(oidDot1dTpFdbPort+"."+macIndex(macNAS), 1)
	m.num(oidDot1dTpFdbPort+"."+macIndex(macPhone), 2)
	m.num(oidDot1dTpFdbPort+"."+macIndex("48:8F:5A:00:00:02"), 0) // entrée « self »

	// Voisins MikroTik
	n := oidMtxrNeighbor
	m.ip(n+".2.1", "192.168.88.2")
	m.bytes(n+".3.1", mac(macSwitch2))
	m.str(n+".4.1", "7.14.2 (stable)")
	m.str(n+".5.1", "MikroTik")
	m.str(n+".6.1", "sw-etage")
	m.str(n+".7.1", "ABCD-1234")
	m.num(n+".8.1", 2)

	// HOST-RESOURCES
	m.num(oidHrMemorySize, 1048576)
	m.gauge(oidHrSystemProcesses, 0)
	st := oidHrStorageEntry
	m.oid(st+".2.65536", "1.3.6.1.2.1.25.2.1.2")
	m.str(st+".3.65536", "main memory")
	m.num(st+".4.65536", 1024)
	m.num(st+".5.65536", 1048576)
	m.num(st+".6.65536", 262144)
	m.oid(st+".2.131072", "1.3.6.1.2.1.25.2.1.4")
	m.str(st+".3.131072", "system disk")
	m.num(st+".4.131072", 4096)
	m.num(st+".5.131072", 131072)
	m.num(st+".6.131072", 32768)
	for i, load := range []int{5, 12, 7, 30} {
		m.num(oidHrProcessorLoad+"."+strconv.Itoa(i+1), load)
	}
	return m
}

const ciscoDescr = "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)\r\n" +
	"Technical Support: http://www.cisco.com/techsupport\r\nCopyright (c) 1986-2020 by Cisco Systems, Inc."

// switchMIB : commutateur de type Cisco Catalyst (IOS). Retourne la base du
// contexte par défaut et celles des VLAN 1 et 10 (indexation par communauté).
func switchMIB() (def, vlan1, vlan10 mib) {
	m := mib{}
	addSystem(m, ciscoDescr, "1.3.6.1.4.1.9.1.1208", "sw-coeur.example.net", 864000)
	m.num(oidIPForwarding, 2)
	m.num(oidBridgeNumPorts, 28)

	// ENTITY-MIB : pile en 1, châssis en 1001, puis des ports.
	e := oidEntPhysicalEntry
	ent := func(index string, class int, descr, name, hw, fw, sw, serial, model string) {
		m.str(e+".2."+index, descr)
		m.num(e+".5."+index, class)
		m.str(e+".7."+index, name)
		m.str(e+".8."+index, hw)
		m.str(e+".9."+index, fw)
		m.str(e+".10."+index, sw)
		m.str(e+".11."+index, serial)
		m.str(e+".13."+index, model)
	}
	ent("1", 11, "c29xx Stack", "c29xx Stack", "", "", "", "", "")
	ent("1001", 3, "WS-C2960X-24PS-L", "Switch 1", "V05", "15.2(7r)E2", "15.2(7)E3", "FOC1234X0AB", "WS-C2960X-24PS-L")
	ent("1002", 9, "WS-C2960X-24PS-L - Fixed Module 0", "Switch 1 - Fixed Module 0", "", "", "", "N/A", "")
	for p := 1; p <= 28; p++ {
		ent(strconv.Itoa(1010+p), 10, "Gigabit Ethernet Port", "Gi1/0/"+strconv.Itoa(p), "", "", "", "", "")
	}

	addInterfaces(m, []testInterface{
		{1, "Vl1", "Vlan1", "", 53, "F8:B7:E2:00:00:40", true, 1000},
		{10101, "Gi1/0/1", "GigabitEthernet1/0/1", "PC accueil", 6, "F8:B7:E2:00:00:01", true, 1000},
		{10102, "Gi1/0/2", "GigabitEthernet1/0/2", "Telephone", 6, "F8:B7:E2:00:00:02", true, 100},
		{10103, "Gi1/0/3", "GigabitEthernet1/0/3", "", 6, "F8:B7:E2:00:00:03", false, 0},
		{10125, "Gi1/0/25", "GigabitEthernet1/0/25", "Uplink distribution", 6, "F8:B7:E2:00:00:19", true, 1000},
	})
	m.num(oidIPAdEntIfIndex+".192.168.1.10", 1)
	m.ip(oidIPAdEntNetMask+".192.168.1.10", "255.255.255.0")

	// VLAN (CISCO-VTP-MIB) : 1, 10, 20 actifs ; 30 suspendu ; 1002 réservé.
	m.num(oidVtpVlanState+".1.1", 1)
	m.num(oidVtpVlanState+".1.10", 1)
	m.num(oidVtpVlanState+".1.20", 1)
	m.num(oidVtpVlanState+".1.30", 2)
	m.num(oidVtpVlanState+".1.1002", 1)

	// BRIDGE-MIB du contexte par défaut (= VLAN 1).
	bridge := func(b mib) {
		b.num(oidBasePortIfIndex+".1", 10101)
		b.num(oidBasePortIfIndex+".2", 10102)
		b.num(oidBasePortIfIndex+".3", 10103)
		b.num(oidBasePortIfIndex+".25", 10125)
	}
	bridge(m)
	m.num(oidDot1dTpFdbPort+"."+macIndex(macPC), 1)
	m.num(oidDot1dTpFdbPort+"."+macIndex(macUplink), 25)

	// LLDP : ports locaux.
	loc := oidLldpLocPortEntry
	for port, name := range map[int]string{1: "Gi1/0/1", 2: "Gi1/0/2", 3: "Gi1/0/3", 25: "Gi1/0/25"} {
		p := "." + strconv.Itoa(port)
		m.num(loc+".2"+p, 5)
		m.str(loc+".3"+p, name)
		m.str(loc+".4"+p, "GigabitEthernet1/0/"+strconv.Itoa(port))
	}
	// LLDP : téléphone sur le port 2 (châssis = adresse réseau, port = MAC).
	rem := oidLldpRemEntry
	m.num(rem+".4.0.2.1", 5)
	m.bytes(rem+".5.0.2.1", []byte{1, 192, 168, 10, 50})
	m.num(rem+".6.0.2.1", 3)
	m.bytes(rem+".7.0.2.1", mac(macPhone))
	m.str(rem+".8.0.2.1", "SW PORT")
	m.str(rem+".9.0.2.1", "SEP001122334455")
	m.str(rem+".10.0.2.1", "Cisco IP Phone 7841, V4, sip78xx.12-8-1-0001-455")
	m.bytes(rem+".11.0.2.1", []byte{0x24, 0x00})
	m.bytes(rem+".12.0.2.1", []byte{0x04, 0x00})
	// LLDP : point d'accès sur le port 25 (châssis = MAC, port = nom).
	m.num(rem+".4.0.25.3", 4)
	m.bytes(rem+".5.0.25.3", mac(macAP))
	m.num(rem+".6.0.25.3", 5)
	m.str(rem+".7.0.25.3", "ether1")
	m.str(rem+".8.0.25.3", "")
	m.str(rem+".9.0.25.3", "ap-etage1")
	m.str(rem+".10.0.25.3", "MikroTik RouterOS 7.15 (stable) cAP ax")
	m.bytes(rem+".11.0.25.3", []byte{0x38, 0x00})
	m.bytes(rem+".12.0.25.3", []byte{0x38, 0x00})
	// Adresses de gestion : avec longueur (conforme) et sans (non conforme).
	m.num(oidLldpRemManAddr+".3.0.25.3.1.4.192.168.1.250", 2)
	m.num(oidLldpRemManAddr+".4.0.25.3.1.4.192.168.1.250", 1)
	m.num(oidLldpRemManAddr+".4.0.2.1.1.192.168.10.50", 10102) // colonne 3 absente
	// LLDP-MED et 802.1.
	m.str(oidLldpMedRemModel+".0.2.1", "CP-7841")
	m.str(oidLldpMedRemSwRev+".0.2.1", "sip78xx.12-8-1")
	m.num(oidLldpRemPortVlan+".0.25.3", 1)

	// CDP : commutateur de distribution sur le port 25.
	c := oidCdpCacheEntry
	m.num(c+".3.10125.1", 1)
	m.bytes(c+".4.10125.1", []byte{192, 168, 1, 2})
	m.str(c+".5.10125.1", "Cisco IOS Software, C3750E Software, Version 15.0(2)SE11\nTechnical Support")
	m.str(c+".6.10125.1", "sw-distrib.example.net")
	m.str(c+".7.10125.1", "GigabitEthernet1/0/48")
	m.str(c+".8.10125.1", "cisco WS-C3750X-48P")
	m.bytes(c+".9.10125.1", []byte{0, 0, 0, 0x29})
	m.num(c+".11.10125.1", 1)

	// Contextes par VLAN : groupe system minimal + BRIDGE-MIB du VLAN.
	v1 := mib{}
	v1.ticks(oidSysUpTime, 86400000)
	bridge(v1)
	v1.num(oidDot1dTpFdbPort+"."+macIndex(macPC), 1)
	v1.num(oidDot1dTpFdbPort+"."+macIndex(macUplink), 25)

	v10 := mib{}
	v10.ticks(oidSysUpTime, 86400000)
	bridge(v10)
	v10.num(oidDot1dTpFdbPort+"."+macIndex(macPhone), 2)
	v10.num(oidDot1dTpFdbPort+"."+macIndex(macCamera), 3)
	v10.num(oidDot1dTpFdbPort+"."+macIndex(macUplink), 25)
	return m, v1, v10
}

// printerMIB : imprimante laser couleur de type HP LaserJet.
func printerMIB() mib {
	m := mib{}
	addSystem(m, "HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153,EEPROM JSI23900014,CIDATE 11/14/2019",
		"1.3.6.1.4.1.11.2.3.9.1", "NPI1A2B3C", 4000)
	addInterfaces(m, []testInterface{{1, "eth0", "HP Ethernet", "", 6, macPrinter, true, 1000}})

	m.oid(oidHrDeviceType1, oidHrDevicePrinterID)
	m.str(oidHrDeviceDescr1, "HP Color LaserJet Pro M454dn")
	m.str(oidPrtSerialNumber1, "PHB1234567")
	m.num(oidHrPrinterStatus1, 3)
	m.num(oidHrDeviceStatus1, 3)
	m.bytes(oidHrPrinterErrorState1, []byte{0x20}) // toner faible
	m.counter(oidPrtMarkerLifeCount11, 48211)
	m.str("1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.6.0", "002_2310A")

	type supply struct {
		colorant, class, kind int
		descr                 string
		max, level            int
	}
	s := oidPrtSuppliesEntry
	for i, sup := range []supply{
		{1, 3, 21, "Black Cartridge HP W2030A", 2400, 960},
		{2, 3, 3, "Cyan Cartridge HP W2031A", 100, 75},
		{3, 3, 3, "Magenta Cartridge HP W2033A", 100, -3},
		{4, 3, 3, "Cartouche W2032A", 100, 5},
		{0, 4, 4, "Collecteur de toner usag\xe9", -2, -2}, // Latin-1
	} {
		idx := ".1." + strconv.Itoa(i+1)
		m.num(s+".3"+idx, sup.colorant)
		m.num(s+".4"+idx, sup.class)
		m.num(s+".5"+idx, sup.kind)
		m.str(s+".6"+idx, sup.descr)
		m.num(s+".8"+idx, sup.max)
		m.num(s+".9"+idx, sup.level)
	}
	for i, color := range []string{"black", "cyan", "magenta", "yellow"} {
		m.str(oidPrtColorantValue+".1."+strconv.Itoa(i+1), color)
	}
	m.str(oidPrtAlertDescription+".1.1", "Niveau de toner jaune bas {10034}")
	m.str(oidPrtAlertDescription+".1.2", "Mode veille actif\x00\x00")

	m.num(oidHrMemorySize, 262144)
	return m
}

// qbridgeMIB : commutateur de type HP ProCurve, Q-BRIDGE-MIB, SNMPv1 seul.
func qbridgeMIB() mib {
	m := mib{}
	addSystem(m, "HP J9772A 2530-48G-PoEP Switch, revision YA.16.10.0015, ROM YA.15.20 (/ws/swbuildm/rel_yakima)",
		"1.3.6.1.4.1.11.2.3.7.11.129", "sw-etage2", 500000)
	m.num(oidIPForwarding, 2)
	m.num(oidBridgeNumPorts, 52)
	m.str("1.3.6.1.4.1.11.2.36.1.1.2.9.0", "CN12ABC34D")
	m.str("1.3.6.1.4.1.11.2.14.11.5.1.1.3.0", "YA.16.10.0015")

	addInterfaces(m, []testInterface{
		{1, "1", "1", "", 6, "94:57:A5:00:00:01", true, 1000},
		{2, "2", "2", "", 6, "94:57:A5:00:00:02", true, 1000},
		{3, "3", "3", "", 6, "94:57:A5:00:00:03", true, 1000},
	})
	for p := 1; p <= 3; p++ {
		m.num(oidBasePortIfIndex+"."+strconv.Itoa(p), p)
	}
	m.gauge(oidDot1qPvid+".1", 1)
	m.gauge(oidDot1qPvid+".2", 20)

	// Q-BRIDGE : FDB 1 = VLAN 1, FDB 2 = VLAN 20.
	m.num(oidDot1qTpFdbPort+".1."+macIndex(macPC), 1)
	m.num(oidDot1qTpFdbPort+".2."+macIndex(macNAS), 2)
	m.num(oidDot1qTpFdbPort+".2."+macIndex(macPC), 3)
	m.gauge(oidDot1qVlanFdbID+".0.1", 1)
	m.gauge(oidDot1qVlanFdbID+".0.20", 2)
	// BRIDGE-MIB : un doublon et une MAC absente de Q-BRIDGE.
	m.num(oidDot1dTpFdbPort+"."+macIndex(macPC), 1)
	m.num(oidDot1dTpFdbPort+"."+macIndex(macCamera), 3)

	// ARP : uniquement la table moderne.
	m.bytes(oidIPNetToPhysicalPhys+".5.1.4.10.0.0.7", mac(macPrinter))

	// LLDP : identifiants de sous-type « local ».
	m.num(oidLldpLocPortEntry+".2.1", 7)
	m.str(oidLldpLocPortEntry+".3.1", "1")
	m.str(oidLldpLocPortEntry+".4.1", "1")
	rem := oidLldpRemEntry
	m.num(rem+".4.0.1.1", 7)
	m.str(rem+".5.0.1.1", "nas-compta")
	m.num(rem+".6.0.1.1", 7)
	m.str(rem+".7.0.1.1", "eth0")
	m.str(rem+".8.0.1.1", "LAN 1")
	m.str(rem+".9.0.1.1", "nas-compta")
	m.str(rem+".10.0.1.1", "Linux 4.4.180+ #42962 SMP x86_64")
	m.bytes(rem+".11.0.1.1", []byte{0x01, 0x00})
	m.bytes(rem+".12.0.1.1", []byte{0x01, 0x00})
	return m
}

// upsMIB : onduleur de type APC Smart-UPS.
func upsMIB() mib {
	m := mib{}
	addSystem(m, "APC Web/SNMP Management Card (MB:v4.1.0 PF:v6.9.6 PN:apc_hw05_aos_696.bin AF1:v6.9.6)",
		"1.3.6.1.4.1.318.1.3.27", "ups-baie1", 9000000)
	m.str(oidUpsIdentModel, "Smart-UPS 1500")
	m.num(oidUpsBatteryStatus, 2)
	m.num(oidUpsSecondsOnBattery, 0)
	m.num(oidUpsMinutesRemaining, 43)
	m.num(oidUpsChargeRemaining, 97)
	m.num(oidUpsOutputSource, 3)
	m.num(oidUpsOutputPercentLoad+".1", 22)
	m.str(oidApcModel, "Smart-UPS 1500 RM")
	m.str("1.3.6.1.4.1.318.1.1.1.1.2.3.0", "AS1234567890")
	m.str("1.3.6.1.4.1.318.1.1.1.1.2.1.0", "UPS 09.3 / ID=18")
	m.num(oidApcBatteryStatus, 2)
	m.gauge(oidApcBatteryCapacity, 97)
	m.ticks(oidApcRunTimeRemaining, 258000)
	m.num(oidApcOutputStatus, 2)
	m.gauge(oidApcOutputLoad, 22)
	return m
}
