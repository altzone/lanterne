package snmp

import (
	"context"
	"errors"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

// Tables lues pour la topologie.
const (
	oidIPNetToMediaPhys    = "1.3.6.1.2.1.4.22.1.2" // ipNetToMediaPhysAddress
	oidIPNetToPhysicalPhys = "1.3.6.1.2.1.4.35.1.4" // ipNetToPhysicalPhysAddress

	oidLldpLocPortEntry = "1.0.8802.1.1.2.1.3.7.1"             // lldpLocPortTable
	oidLldpRemEntry     = "1.0.8802.1.1.2.1.4.1.1"             // lldpRemTable
	oidLldpRemManAddr   = "1.0.8802.1.1.2.1.4.2.1"             // lldpRemManAddrTable
	oidLldpMedRemModel  = "1.0.8802.1.1.2.1.5.4795.1.3.3.1.6"  // lldpXMedRemModelName
	oidLldpMedRemSwRev  = "1.0.8802.1.1.2.1.5.4795.1.3.3.1.3"  // lldpXMedRemSoftwareRev
	oidLldpRemPortVlan  = "1.0.8802.1.1.2.1.5.32962.1.3.1.1.1" // lldpXdot1RemPortVlanId

	oidCdpCacheEntry = "1.3.6.1.4.1.9.9.23.1.2.1.1"      // CISCO-CDP-MIB cdpCacheTable
	oidMtxrNeighbor  = "1.3.6.1.4.1.14988.1.1.11.1.1"    // MIKROTIK-MIB mtxrNeighborTable
	oidFdpCacheEntry = "1.3.6.1.4.1.1991.1.1.3.20.1.2.1" // FOUNDRY-SN-SWITCH-GROUP-MIB snFdpCacheTable
	oidEdpEntry      = "1.3.6.1.4.1.1916.1.13.2.1"       // EXTREME-EDP-MIB extremeEdpTable
)

// Numéros d'entreprise qui déclenchent une lecture propre au constructeur.
const (
	enterpriseCisco    = 9
	enterpriseMikroTik = 14988
	enterpriseFoundry  = 1991
	enterpriseExtreme  = 1916
)

// Plafonds de lecture : un agent ne peut pas faire grossir le résultat sans fin.
const (
	maxARPEntries = 20000
	maxFDBEntries = 20000
	maxNeighbors  = 2048
	maxCiscoVLANs = 128
	// maxCiscoVLANFailures : nombre de VLAN muets tolérés avant d'abandonner
	// la lecture VLAN par VLAN.
	maxCiscoVLANFailures = 8
)

// Valeurs codées des MIB.
const (
	maxVLANs           = 4094
	ciscoVlanStateOper = 1    // vtpVlanState operational
	firstReservedVLAN  = 1002 // 1002-1005 : VLAN FDDI/Token Ring réservés chez Cisco
	lastReservedVLAN   = 1005

	lldpSubtypeMAC      = 4 // lldpChassisIdSubtype macAddress
	lldpSubtypeNetAddr  = 5 // lldpChassisIdSubtype networkAddress
	lldpPortSubtypeMAC  = 3 // lldpPortIdSubtype macAddress
	lldpPortSubtypeAddr = 4 // lldpPortIdSubtype networkAddress

	ianaFamilyIPv4 = 1
	ianaFamilyIPv6 = 2

	cdpAddrIPv4 = 1  // CiscoNetworkProtocol ip
	cdpAddrIPv6 = 20 // CiscoNetworkProtocol ipv6
)

// lldpCapabilities nomme les bits de LldpSystemCapabilitiesMap (bit 0 = poids fort).
var lldpCapabilities = []string{"other", "repeater", "bridge", "wlan-ap", "router", "phone", "docsis", "station"}

// cdpCapabilities nomme les bits du champ capacités CDP (bit 0 = poids faible).
var cdpCapabilities = []string{"router", "bridge", "source-route-bridge", "bridge", "station", "igmp", "repeater", "phone", "remote"}

// topoCollector lit les tables de topologie sur une session.
type topoCollector struct {
	s    *session
	ctx  context.Context
	ip   string
	cfg  Config
	info *model.SNMPInfo
	topo *model.SNMPTopology

	ifNames  map[int]string
	ifByName map[string]int
}

// note consigne l'échec d'une table.
func (tc *topoCollector) note(table string, err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	tc.topo.Errors = append(tc.topo.Errors, table+": "+err.Error())
}

// empty indique qu'aucune table n'a rien donné.
func (tc *topoCollector) empty() bool {
	t := tc.topo
	return len(t.ARP) == 0 && len(t.FDB) == 0 && len(t.Neighbors) == 0 && len(t.NDP) == 0
}

// run enchaîne la lecture des tables tant que l'agent répond.
func (tc *topoCollector) run() {
	steps := []struct {
		name string
		run  func() error
	}{
		{"interfaces", tc.loadInterfaces},
		{"arp", tc.arp},
		{"fdb", tc.fdb},
		{"lldp", tc.lldp},
		{"cdp", tc.cdp},
	}
	switch tc.info.EnterpriseID {
	case enterpriseMikroTik:
		steps = append(steps, struct {
			name string
			run  func() error
		}{"mndp", tc.mikrotikNeighbors})
	case enterpriseFoundry:
		steps = append(steps, struct {
			name string
			run  func() error
		}{"fdp", tc.fdp})
	case enterpriseExtreme:
		steps = append(steps, struct {
			name string
			run  func() error
		}{"edp", tc.edp})
	}
	for _, st := range steps {
		if !tc.s.usable() {
			break
		}
		tc.note(st.name, st.run())
	}
}

// loadInterfaces prépare la correspondance ifIndex ↔ nom, à partir des
// interfaces déjà lues par Probe si elles existent.
func (tc *topoCollector) loadInterfaces() error {
	tc.ifNames = make(map[int]string)
	var err error
	if len(tc.info.Interfaces) > 0 {
		for _, itf := range tc.info.Interfaces {
			name := itf.Name
			if name == "" {
				name = itf.Descr
			}
			tc.ifNames[itf.Index] = name
		}
	} else {
		tc.ifNames, err = tc.s.interfaceNames()
	}
	tc.ifByName = make(map[string]int, len(tc.ifNames))
	for idx, name := range tc.ifNames {
		if name != "" {
			tc.ifByName[strings.ToLower(name)] = idx
		}
	}
	for _, itf := range tc.info.Interfaces {
		if itf.Descr != "" {
			if _, ok := tc.ifByName[strings.ToLower(itf.Descr)]; !ok {
				tc.ifByName[strings.ToLower(itf.Descr)] = itf.Index
			}
		}
	}
	return err
}

func (tc *topoCollector) ifName(index int) string { return tc.ifNames[index] }

// ---------------------------------------------------------------------------
// ARP et voisins IPv6
// ---------------------------------------------------------------------------

// arp lit ipNetToMediaTable, puis ipNetToPhysicalTable pour les voisins IPv6
// (et pour l'IPv4 si la première table est vide).
func (tc *topoCollector) arp() error {
	seen := make(map[string]bool)
	add := func(list *[]model.ARPEntry, ip, mac string, ifIndex int) {
		if ip == "" || mac == "" || seen[ip+"|"+mac] {
			return
		}
		seen[ip+"|"+mac] = true
		*list = append(*list, model.ARPEntry{IP: ip, MAC: mac, IfIndex: ifIndex, IfName: tc.ifName(ifIndex)})
	}

	// Index : ifIndex puis les 4 octets de l'adresse IPv4.
	_, err := tc.s.walk(oidIPNetToMediaPhys, maxARPEntries, func(index string, p gosnmp.SnmpPDU) {
		parts := splitIndex(index)
		if len(parts) != 5 {
			return
		}
		add(&tc.topo.ARP, ipFromIndex(parts[1:]), macFromBytes(pduBytes(p)), parts[0])
	})
	if err != nil || !tc.s.usable() {
		return err
	}

	// Index : ifIndex, type d'adresse (1 IPv4, 2 IPv6), longueur, octets.
	hadV4 := len(tc.topo.ARP) > 0
	_, err = tc.s.walk(oidIPNetToPhysicalPhys, maxARPEntries, func(index string, p gosnmp.SnmpPDU) {
		parts := splitIndex(index)
		if len(parts) < 7 {
			return
		}
		mac := macFromBytes(pduBytes(p))
		switch {
		case parts[1] == ianaFamilyIPv4 && parts[2] == 4 && len(parts) == 7:
			if !hadV4 {
				add(&tc.topo.ARP, ipFromIndex(parts[3:]), mac, parts[0])
			}
		case parts[1] == ianaFamilyIPv6 && parts[2] == 16 && len(parts) == 19:
			ip := net.ParseIP(ipFromIndex(parts[3:]))
			if ip == nil || ip.IsLinkLocalUnicast() || ip.IsMulticast() {
				return
			}
			add(&tc.topo.NDP, ip.String(), mac, parts[0])
		}
	})
	return err
}

// ---------------------------------------------------------------------------
// Table de commutation
// ---------------------------------------------------------------------------

// fdb lit la table de commutation : Q-BRIDGE-MIB (avec VLAN), BRIDGE-MIB, et
// pour Cisco IOS BRIDGE-MIB VLAN par VLAN (indexation par communauté).
func (tc *topoCollector) fdb() error {
	portIf, err := tc.s.bridgePorts()
	if err != nil {
		return err
	}
	type key struct {
		mac  string
		vlan int
	}
	seen := make(map[key]bool)
	macSeen := make(map[string]bool)
	add := func(mac string, vlan, bridgePort int, ports map[int]int) {
		if mac == "" || bridgePort <= 0 || len(tc.topo.FDB) >= maxFDBEntries {
			return
		}
		k := key{mac, vlan}
		if seen[k] {
			return
		}
		seen[k] = true
		macSeen[mac] = true
		ifIndex := ports[bridgePort]
		if ifIndex == 0 && len(ports) == 0 {
			// Sans table de correspondance, le port de pont est en pratique
			// l'ifIndex sur le matériel simple.
			ifIndex = bridgePort
		}
		tc.topo.FDB = append(tc.topo.FDB, model.FDBEntry{MAC: mac, VLAN: vlan, IfIndex: ifIndex, IfName: tc.ifName(ifIndex)})
	}

	// Q-BRIDGE : index = identifiant de FDB puis les 6 octets de la MAC.
	fdbVLAN := map[int]int{}
	qEntries := 0
	_, err = tc.s.walk(oidDot1qTpFdbPort, maxFDBEntries, func(index string, p gosnmp.SnmpPDU) {
		parts := splitIndex(index)
		port, ok := pduInt(p)
		if len(parts) != 7 || !ok {
			return
		}
		qEntries++
		// VLAN provisoire = identifiant de FDB ; corrigé plus bas si la table
		// dot1qVlanFdbId indique une autre correspondance.
		add(macFromIndex(parts[1:]), parts[0], int(port), portIf)
	})
	if err != nil {
		return err
	}
	if qEntries > 0 && tc.s.usable() {
		// dot1qVlanFdbId : index = marque temporelle puis VLAN ; valeur = FDB.
		_, _ = tc.s.walk(oidDot1qVlanFdbID, maxVLANs, func(index string, p gosnmp.SnmpPDU) {
			parts := splitIndex(index)
			fid, ok := pduInt(p)
			if len(parts) == 2 && ok {
				if _, dup := fdbVLAN[int(fid)]; !dup {
					fdbVLAN[int(fid)] = parts[1]
				}
			}
		})
		for i := range tc.topo.FDB {
			if v, ok := fdbVLAN[tc.topo.FDB[i].VLAN]; ok {
				tc.topo.FDB[i].VLAN = v
			}
		}
	}
	if !tc.s.usable() {
		return nil
	}

	// BRIDGE-MIB : index = les 6 octets de la MAC. Ne complète que les MAC
	// absentes de Q-BRIDGE (pas d'information de VLAN ici).
	_, err = tc.s.walk(oidDot1dTpFdbPort, maxFDBEntries, func(index string, p gosnmp.SnmpPDU) {
		parts := splitIndex(index)
		port, ok := pduInt(p)
		if len(parts) != 6 || !ok {
			return
		}
		mac := macFromIndex(parts)
		if macSeen[mac] {
			return
		}
		add(mac, 0, int(port), portIf)
	})
	if err != nil {
		return err
	}

	if qEntries == 0 && tc.info.EnterpriseID == enterpriseCisco && tc.s.usable() {
		// Les entrées lues sans VLAN (contexte par défaut) sont requalifiées
		// par le premier VLAN qui les annonce.
		untagged := make(map[string]int, len(tc.topo.FDB))
		for i, e := range tc.topo.FDB {
			if e.VLAN == 0 {
				untagged[e.MAC] = i
			}
		}
		if err := tc.ciscoPerVLAN(func(mac string, vlan, port int, ports map[int]int) {
			if i, ok := untagged[mac]; ok {
				delete(untagged, mac)
				tc.topo.FDB[i].VLAN = vlan
				seen[key{mac, vlan}] = true
				return
			}
			add(mac, vlan, port, ports)
		}); err != nil {
			return err
		}
	}

	sort.SliceStable(tc.topo.FDB, func(i, j int) bool {
		a, b := tc.topo.FDB[i], tc.topo.FDB[j]
		if a.IfIndex != b.IfIndex {
			return a.IfIndex < b.IfIndex
		}
		if a.VLAN != b.VLAN {
			return a.VLAN < b.VLAN
		}
		return a.MAC < b.MAC
	})
	return nil
}

// ciscoPerVLAN relit BRIDGE-MIB pour chaque VLAN actif d'un commutateur
// Cisco IOS, qui n'expose qu'un VLAN à la fois : la communauté est suffixée
// par "@vlan" (v1/v2c) ou le contexte vaut "vlan-N" (v3).
func (tc *topoCollector) ciscoPerVLAN(add func(mac string, vlan, port int, ports map[int]int)) error {
	var vlans []int
	// Index : domaine de gestion puis numéro de VLAN ; valeur 1 = opérationnel.
	_, err := tc.s.walk(oidVtpVlanState, maxVLANs, func(index string, p gosnmp.SnmpPDU) {
		parts := splitIndex(index)
		state, ok := pduInt(p)
		if len(parts) != 2 || !ok || state != ciscoVlanStateOper {
			return
		}
		v := parts[1]
		if v >= firstReservedVLAN && v <= lastReservedVLAN {
			return
		}
		vlans = append(vlans, v)
	})
	if err != nil || len(vlans) == 0 {
		return err
	}
	sort.Ints(vlans)
	if len(vlans) > maxCiscoVLANs {
		vlans = vlans[:maxCiscoVLANs]
		tc.topo.Errors = append(tc.topo.Errors, "fdb: plus de "+strconv.Itoa(maxCiscoVLANs)+" VLAN, liste tronquée")
	}
	failures, successes := 0, 0
	for _, vlan := range vlans {
		if tc.ctx.Err() != nil {
			return tc.ctx.Err()
		}
		cred := tc.s.cred
		if cred.version == gosnmp.Version3 {
			v3 := *cred.v3
			v3.Context = "vlan-" + strconv.Itoa(vlan)
			cred.v3 = &v3
		} else {
			cred.community += "@" + strconv.Itoa(vlan)
		}
		vs, err := openSession(tc.ctx, tc.ip, tc.cfg.Port, cred, tc.cfg.Timeout, 0)
		if err != nil {
			return err
		}
		vs.noBulk = tc.s.noBulk
		// Sonde préalable : un VLAN sans instance active ne répond pas du tout.
		_, alive, err := vs.getOne(oidSysUpTime)
		if err == nil && alive {
			var ports map[int]int
			ports, err = vs.bridgePorts()
			if err == nil {
				_, err = vs.walk(oidDot1dTpFdbPort, maxFDBEntries, func(index string, p gosnmp.SnmpPDU) {
					parts := splitIndex(index)
					port, ok := pduInt(p)
					if len(parts) == 6 && ok {
						add(macFromIndex(parts), vlan, int(port), ports)
					}
				})
			}
		}
		vs.close()
		if tc.ctx.Err() != nil {
			return tc.ctx.Err()
		}
		if err != nil || !alive {
			// L'indexation par communauté n'existe pas partout, et un VLAN
			// inactif reste muet : on borne le temps perdu.
			failures++
			if (successes == 0 && failures >= 2) || failures >= maxCiscoVLANFailures {
				return nil
			}
			continue
		}
		successes++
	}
	return nil
}

// ---------------------------------------------------------------------------
// LLDP
// ---------------------------------------------------------------------------

// lldpID met en forme un identifiant de châssis ou de port LLDP selon son
// sous-type. macSubtype et addrSubtype sont les sous-types « adresse MAC » et
// « adresse réseau » de l'identifiant concerné.
func lldpID(subtype int, raw []byte, macSubtype, addrSubtype int) (id, mac string) {
	switch {
	case subtype == macSubtype && len(raw) == 6:
		mac = formatMAC(raw)
		return mac, mac
	case subtype == addrSubtype && len(raw) == 5 && raw[0] == ianaFamilyIPv4:
		return net.IP(raw[1:]).String(), ""
	case subtype == addrSubtype && len(raw) == 17 && raw[0] == ianaFamilyIPv6:
		return net.IP(raw[1:]).String(), ""
	}
	if len(raw) == 6 && !isPrintable(raw) {
		// Sous-type incohérent mais contenu manifestement binaire sur 6 octets.
		mac = formatMAC(raw)
		return mac, mac
	}
	if m := parseMACText(string(raw)); m != "" && subtype == macSubtype {
		return m, m
	}
	return textOrHex(raw), ""
}

// lldpCaps décode une carte de capacités LLDP.
func lldpCaps(raw []byte) []string {
	var out []string
	for bit, name := range lldpCapabilities {
		if bit/8 < len(raw) && raw[bit/8]&(0x80>>(bit%8)) != 0 {
			out = append(out, name)
		}
	}
	return out
}

// lldpRemKey extrait (port local, indice du voisin) d'un index de table
// lldpRem* (marque temporelle, port local, indice).
func lldpRemKey(parts []int) (string, bool) {
	if len(parts) < 3 {
		return "", false
	}
	return strconv.Itoa(parts[1]) + "." + strconv.Itoa(parts[2]), true
}

// lldp lit lldpRemTable, les adresses de gestion et les ports locaux.
func (tc *topoCollector) lldp() error {
	// Colonnes : chassisIdSubtype, chassisId, portIdSubtype, portId, portDesc,
	// sysName, sysDesc, sysCapSupported, sysCapEnabled.
	cols := make([]string, 9)
	for i := range cols {
		cols[i] = oidLldpRemEntry + "." + strconv.Itoa(4+i)
	}
	t, err := tc.s.readTable(cols, maxNeighbors)
	if len(t.order) == 0 {
		return err
	}

	// Ports locaux : lldpLocPortNum → identifiant et description.
	type locPort struct{ id, desc string }
	local := map[int]locPort{}
	if tc.s.usable() {
		lt, lerr := tc.s.readTable([]string{oidLldpLocPortEntry + ".2", oidLldpLocPortEntry + ".3", oidLldpLocPortEntry + ".4"}, maxInterfaces)
		if err == nil {
			err = lerr
		}
		for _, idx := range lt.order {
			n, convErr := strconv.Atoi(idx)
			if convErr != nil {
				continue
			}
			sub, _ := lt.int(idx, 0)
			id, _ := lldpID(int(sub), lt.bytes(idx, 1), lldpPortSubtypeMAC, lldpPortSubtypeAddr)
			local[n] = locPort{id: id, desc: lt.text(idx, 2)}
		}
	}

	// Adresses de gestion : portées par l'index (sous-type, [longueur], octets).
	// Toute la table est parcourue car les agents ne peuplent pas tous les
	// mêmes colonnes ; le premier composant du suffixe est le numéro de colonne.
	mgmt := map[string][]string{}
	if tc.s.usable() {
		_, werr := tc.s.walk(oidLldpRemManAddr, maxNeighbors*6, func(index string, _ gosnmp.SnmpPDU) {
			parts := splitIndex(index)
			if len(parts) < 9 {
				return
			}
			parts = parts[1:]
			key, ok := lldpRemKey(parts)
			if !ok {
				return
			}
			if ip := lldpMgmtAddr(parts[3], parts[4:]); ip != "" {
				mgmt[key] = appendUnique(mgmt[key], ip)
			}
		})
		if err == nil {
			err = werr
		}
	}

	// Extensions : modèle et version (LLDP-MED), VLAN du port (802.1).
	ext := func(oid string) map[string]gosnmp.SnmpPDU {
		out := map[string]gosnmp.SnmpPDU{}
		if !tc.s.usable() {
			return out
		}
		_, _ = tc.s.walk(oid, maxNeighbors, func(index string, p gosnmp.SnmpPDU) {
			if key, ok := lldpRemKey(splitIndex(index)); ok {
				out[key] = p
			}
		})
		return out
	}
	medModel := ext(oidLldpMedRemModel)
	medSoftware := map[string]gosnmp.SnmpPDU{}
	if len(medModel) > 0 {
		medSoftware = ext(oidLldpMedRemSwRev)
	}
	portVLAN := ext(oidLldpRemPortVlan)

	for _, idx := range t.order {
		parts := splitIndex(idx)
		key, ok := lldpRemKey(parts)
		if !ok {
			continue
		}
		n := model.Neighbor{Protocol: "lldp", Source: "snmp"}
		chassisSub, _ := t.int(idx, 0)
		portSub, _ := t.int(idx, 2)
		var chassisMAC, portMAC string
		n.ChassisID, chassisMAC = lldpID(int(chassisSub), t.bytes(idx, 1), lldpSubtypeMAC, lldpSubtypeNetAddr)
		n.PortID, portMAC = lldpID(int(portSub), t.bytes(idx, 3), lldpPortSubtypeMAC, lldpPortSubtypeAddr)
		n.MAC = chassisMAC
		if n.MAC == "" {
			n.MAC = portMAC
		}
		n.PortDescr = t.text(idx, 4)
		n.SysName = t.text(idx, 5)
		n.SysDescr = t.text(idx, 6)
		n.Capabilities = lldpCaps(t.bytes(idx, 8))
		if len(n.Capabilities) == 0 {
			n.Capabilities = lldpCaps(t.bytes(idx, 7))
		}
		n.MgmtIPs = mgmt[key]
		if p, ok := medModel[key]; ok {
			n.Platform = meaningful(pduText(p))
		}
		if p, ok := medSoftware[key]; ok {
			n.Version = meaningful(pduText(p))
		}
		if p, ok := portVLAN[key]; ok {
			if v, ok := pduInt(p); ok && v > 0 && v <= maxVLANs {
				n.VLAN = int(v)
			}
		}
		tc.resolveLocalPort(&n, parts[1], local[parts[1]].id, local[parts[1]].desc)
		tc.topo.Neighbors = append(tc.topo.Neighbors, n)
	}
	return err
}

// lldpMgmtAddr décode une adresse de gestion portée par un index. rest
// commence après le sous-type ; la longueur initiale peut manquer chez les
// agents non conformes.
func lldpMgmtAddr(subtype int, rest []int) string {
	want := 0
	switch subtype {
	case ianaFamilyIPv4:
		want = 4
	case ianaFamilyIPv6:
		want = 16
	default:
		return ""
	}
	switch {
	case len(rest) == want+1 && rest[0] == want:
		rest = rest[1:]
	case len(rest) == want:
	default:
		return ""
	}
	ip := net.ParseIP(ipFromIndex(rest))
	if ip == nil || ip.IsUnspecified() {
		return ""
	}
	return ip.String()
}

// resolveLocalPort renseigne LocalPort et LocalIfIndex d'un voisin à partir
// du numéro de port local du protocole et des noms connus.
func (tc *topoCollector) resolveLocalPort(n *model.Neighbor, portNum int, id, desc string) {
	for _, candidate := range []string{id, desc} {
		if candidate == "" {
			continue
		}
		if idx, ok := tc.ifByName[strings.ToLower(candidate)]; ok {
			n.LocalIfIndex = idx
			n.LocalPort = tc.ifName(idx)
			if n.LocalPort == "" {
				n.LocalPort = candidate
			}
			return
		}
	}
	// À défaut de correspondance par nom, le numéro de port LLDP est très
	// souvent l'ifIndex.
	if name := tc.ifName(portNum); name != "" {
		n.LocalIfIndex = portNum
		n.LocalPort = name
		return
	}
	switch {
	case id != "" && isPortName(id):
		n.LocalPort = id
	case desc != "":
		n.LocalPort = desc
	case id != "":
		n.LocalPort = id
	default:
		n.LocalPort = strconv.Itoa(portNum)
	}
}

// isPortName écarte les identifiants de port qui sont des MAC ou des nombres.
func isPortName(s string) bool {
	if parseMACText(s) != "" {
		return false
	}
	_, err := strconv.Atoi(s)
	return err != nil
}

// ---------------------------------------------------------------------------
// CDP, FDP, EDP, MikroTik
// ---------------------------------------------------------------------------

// firstLine garde la première ligne utile d'une chaîne de version CDP.
func firstLine(raw []byte) string {
	s := string(raw)
	if i := strings.IndexAny(s, "\r\n"); i >= 0 {
		s = s[:i]
	}
	return cleanText([]byte(s))
}

// cdpCaps décode le champ capacités de CDP (entier sur 4 octets).
func cdpCaps(raw []byte) []string {
	var v uint32
	for _, b := range raw {
		v = v<<8 | uint32(b)
	}
	var out []string
	for bit, name := range cdpCapabilities {
		if v&(1<<uint(bit)) != 0 {
			out = appendUnique(out, name)
		}
	}
	return out
}

// cdpLike lit une table de cache au format CDP (CDP et FDP partagent la même
// structure : index ifIndex.deviceIndex, colonnes adresse, version,
// identifiant, port, plate-forme, capacités).
func (tc *topoCollector) cdpLike(protocol, entry string, cols [7]int) (map[string]int, error) {
	oids := make([]string, len(cols))
	for i, c := range cols {
		oids[i] = entry + "." + strconv.Itoa(c)
	}
	const (
		cAddrType = iota
		cAddr
		cVersion
		cDeviceID
		cDevicePort
		cPlatform
		cCaps
	)
	t, err := tc.s.readTable(oids, maxNeighbors)
	positions := make(map[string]int, len(t.order))
	for _, idx := range t.order {
		parts := splitIndex(idx)
		if len(parts) < 2 {
			continue
		}
		n := model.Neighbor{Protocol: protocol, Source: "snmp", LocalIfIndex: parts[0], LocalPort: tc.ifName(parts[0])}
		n.SysName = t.text(idx, cDeviceID)
		n.ChassisID = n.SysName
		n.PortID = t.text(idx, cDevicePort)
		n.Platform = t.text(idx, cPlatform)
		n.Version = firstLine(t.bytes(idx, cVersion))
		n.Capabilities = cdpCaps(t.bytes(idx, cCaps))
		// Le type d'adresse lève l'ambiguïté quand il est fourni ; sinon la
		// longueur de l'adresse tranche.
		addrType, typed := t.int(idx, cAddrType)
		addr := t.bytes(idx, cAddr)
		isV4 := len(addr) == net.IPv4len && (!typed || addrType == cdpAddrIPv4)
		isV6 := len(addr) == net.IPv6len && (!typed || addrType == cdpAddrIPv6)
		if isV4 || isV6 {
			if ip := net.IP(addr); !ip.IsUnspecified() {
				n.MgmtIPs = []string{ip.String()}
			}
		}
		if n.SysName == "" && n.PortID == "" && n.Platform == "" {
			continue
		}
		positions[idx] = len(tc.topo.Neighbors)
		tc.topo.Neighbors = append(tc.topo.Neighbors, n)
	}
	return positions, err
}

// cdp lit cdpCacheTable (CISCO-CDP-MIB, aussi implémentée par d'autres
// constructeurs) et le VLAN natif annoncé.
func (tc *topoCollector) cdp() error {
	// addressType(3), address(4), version(5), deviceId(6), devicePort(7),
	// platform(8), capabilities(9).
	positions, err := tc.cdpLike("cdp", oidCdpCacheEntry, [7]int{3, 4, 5, 6, 7, 8, 9})
	if len(positions) == 0 || !tc.s.usable() {
		return err
	}
	// cdpCacheNativeVLAN(11), même index.
	_, _ = tc.s.walk(oidCdpCacheEntry+".11", maxNeighbors, func(index string, p gosnmp.SnmpPDU) {
		pos, known := positions[index]
		if v, ok := pduInt(p); known && ok && v > 0 && v <= maxVLANs {
			tc.topo.Neighbors[pos].VLAN = int(v)
		}
	})
	return err
}

// fdp lit snFdpCacheTable (Foundry / Brocade / Ruckus ICX).
func (tc *topoCollector) fdp() error {
	// addressType(4), address(5), version(6), deviceId(3), devicePort(7),
	// platform(8), capabilities(9).
	_, err := tc.cdpLike("fdp", oidFdpCacheEntry, [7]int{4, 5, 6, 3, 7, 8, 9})
	return err
}

// edp lit extremeEdpTable (Extreme Networks).
func (tc *topoCollector) edp() error {
	// neighborName(3), neighborSoftwareVersion(4), neighborSlot(5), neighborPort(6) ;
	// index : ifIndex du port local puis identifiant du voisin.
	t, err := tc.s.readTable([]string{oidEdpEntry + ".3", oidEdpEntry + ".4", oidEdpEntry + ".5", oidEdpEntry + ".6"}, maxNeighbors)
	for _, idx := range t.order {
		parts := splitIndex(idx)
		if len(parts) < 1 {
			continue
		}
		n := model.Neighbor{Protocol: "edp", Source: "snmp", LocalIfIndex: parts[0], LocalPort: tc.ifName(parts[0])}
		n.SysName = t.text(idx, 0)
		n.Version = t.text(idx, 1)
		slot, _ := t.int(idx, 2)
		port, _ := t.int(idx, 3)
		if port > 0 {
			n.PortID = strconv.FormatInt(slot, 10) + ":" + strconv.FormatInt(port, 10)
		}
		if len(parts) == 9 {
			// Identifiant du voisin : 2 octets nuls puis sa MAC.
			n.MAC = macFromIndex(parts[3:])
			n.ChassisID = n.MAC
		}
		if n.SysName == "" && n.MAC == "" {
			continue
		}
		tc.topo.Neighbors = append(tc.topo.Neighbors, n)
	}
	return err
}

// mikrotikNeighbors lit mtxrNeighborTable : voisins vus par RouterOS, tous
// protocoles confondus (MNDP, CDP, LLDP).
func (tc *topoCollector) mikrotikNeighbors() error {
	// ipAddress(2), macAddress(3), version(4), platform(5), identity(6),
	// softwareID(7), interfaceID(8).
	cols := make([]string, 7)
	for i := range cols {
		cols[i] = oidMtxrNeighbor + "." + strconv.Itoa(2+i)
	}
	t, err := tc.s.readTable(cols, maxNeighbors)
	for _, idx := range t.order {
		n := model.Neighbor{Protocol: "mndp", Source: "snmp"}
		if p, ok := t.cell(idx, 0); ok {
			if ip := net.ParseIP(pduIP(p)); ip != nil && !ip.IsUnspecified() {
				n.MgmtIPs = []string{ip.String()}
			}
		}
		n.MAC = macFromBytes(t.bytes(idx, 1))
		n.ChassisID = n.MAC
		n.Version = t.text(idx, 2)
		n.Platform = t.text(idx, 3)
		n.SysName = t.text(idx, 4)
		if v, ok := t.int(idx, 6); ok && v > 0 {
			n.LocalIfIndex = int(v)
			n.LocalPort = tc.ifName(int(v))
		}
		if n.MAC == "" && n.SysName == "" && len(n.MgmtIPs) == 0 {
			continue
		}
		tc.topo.Neighbors = append(tc.topo.Neighbors, n)
	}
	return err
}
