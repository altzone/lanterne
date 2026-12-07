package snmp

import (
	"net"
	"sort"
	"strconv"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

const (
	oidIfEntry  = "1.3.6.1.2.1.2.2.1"    // IF-MIB ifTable
	oidIfXEntry = "1.3.6.1.2.1.31.1.1.1" // IF-MIB ifXTable

	oidIfDescr = oidIfEntry + ".2"
	oidIfName  = oidIfXEntry + ".1"

	oidIPAdEntIfIndex = "1.3.6.1.2.1.4.20.1.2" // ipAddrTable
	oidIPAdEntNetMask = "1.3.6.1.2.1.4.20.1.3"

	oidIPAddressIfIndex = "1.3.6.1.2.1.4.34.1.3" // ipAddressTable (IPv6)
	oidIPAddressPrefix  = "1.3.6.1.2.1.4.34.1.5"

	oidBasePortIfIndex = "1.3.6.1.2.1.17.1.4.1.2"       // dot1dBasePortIfIndex
	oidDot1qPvid       = "1.3.6.1.2.1.17.7.1.4.5.1.1"   // dot1qPvid
	oidDot1qVlanFdbID  = "1.3.6.1.2.1.17.7.1.4.2.1.3"   // dot1qVlanFdbId
	oidDot1dTpFdbPort  = "1.3.6.1.2.1.17.4.3.1.2"       // dot1dTpFdbPort
	oidDot1qTpFdbPort  = "1.3.6.1.2.1.17.7.1.2.2.1.2"   // dot1qTpFdbPort
	oidVtpVlanState    = "1.3.6.1.4.1.9.9.46.1.3.1.1.2" // CISCO-VTP-MIB vtpVlanState
)

// Plafonds de lignes par table.
const (
	maxInterfaces  = 4096
	maxIPAddresses = 4096
	maxBridgePorts = 4096
)

// ifTypeNames nomme les types d'interface IANA les plus courants.
var ifTypeNames = map[int]string{
	1: "other", 6: "ethernet", 9: "tokenRing", 18: "ds1", 19: "e1", 22: "serial",
	23: "ppp", 24: "loopback", 28: "slip", 32: "frameRelay", 37: "atm", 39: "sonet",
	53: "virtual", 56: "fibreChannel", 62: "fastEthernet", 71: "wifi", 77: "lapd",
	81: "ds0", 94: "adsl", 97: "vdsl", 108: "pppMultilink", 117: "gigabitEthernet",
	127: "docsis", 131: "tunnel", 135: "l2vlan", 136: "l3vlan", 142: "ipForward",
	150: "mplsTunnel", 157: "wirelessP2P", 161: "lag", 166: "mpls", 188: "radioMac",
	209: "bridge", 237: "wimax", 243: "wwan", 244: "wwan", 251: "vdsl2", 258: "vmwareNic",
}

// ifTypeName retourne le nom d'un type d'interface IANA ("" si inconnu).
func ifTypeName(t int) string { return ifTypeNames[t] }

// interfaces lit ifTable, ifXTable, les adresses IP et les VLAN par port.
func (c *collector) interfaces() error {
	// ifTable : descr, type, mtu, speed, physAddress, admin, oper, lastChange,
	// inOctets, inErrors, outOctets, outErrors.
	ifCols := []int{2, 3, 4, 5, 6, 7, 8, 9, 10, 14, 16, 20}
	cols := make([]string, len(ifCols))
	for i, n := range ifCols {
		cols[i] = oidIfEntry + "." + strconv.Itoa(n)
	}
	t, err := c.s.readTable(cols, maxInterfaces)
	if err != nil && len(t.order) == 0 {
		return err
	}
	const (
		cDescr = iota
		cType
		cMTU
		cSpeed
		cPhys
		cAdmin
		cOper
		cLastChange
		cInOctets
		cInErrors
		cOutOctets
		cOutErrors
	)
	byIndex := make(map[int]*model.SNMPInterface, len(t.order))
	for _, idx := range t.order {
		n, err := strconv.Atoi(idx)
		if err != nil {
			continue
		}
		itf := &model.SNMPInterface{Index: n}
		itf.Descr = t.text(idx, cDescr)
		if v, ok := t.int(idx, cType); ok {
			itf.Type = int(v)
			itf.TypeName = ifTypeName(itf.Type)
		}
		if v, ok := t.int(idx, cMTU); ok && v > 0 && v < 1<<24 {
			itf.MTU = int(v)
		}
		if v, ok := t.int(idx, cSpeed); ok && v > 0 {
			itf.SpeedMbps = v / 1_000_000
		}
		itf.MAC = formatMAC(t.bytes(idx, cPhys))
		if v, ok := t.int(idx, cAdmin); ok {
			itf.AdminUp = v == 1
		}
		if v, ok := t.int(idx, cOper); ok {
			itf.OperUp = v == 1
		}
		if v, ok := t.int(idx, cLastChange); ok && v > 0 {
			itf.LastChange = v / 100
		}
		itf.InOctets = t.uint(idx, cInOctets)
		itf.OutOctets = t.uint(idx, cOutOctets)
		itf.InErrors = t.uint(idx, cInErrors)
		itf.OutErrors = t.uint(idx, cOutErrors)
		byIndex[n] = itf
	}
	if len(byIndex) == 0 {
		return err
	}

	// ifXTable : name, hcInOctets, hcOutOctets, highSpeed, alias.
	if c.s.usable() {
		xCols := []string{oidIfXEntry + ".1", oidIfXEntry + ".6", oidIfXEntry + ".10", oidIfXEntry + ".15", oidIfXEntry + ".18"}
		xt, xerr := c.s.readTable(xCols, maxInterfaces)
		for _, idx := range xt.order {
			n, convErr := strconv.Atoi(idx)
			itf := byIndex[n]
			if convErr != nil || itf == nil {
				continue
			}
			itf.Name = xt.text(idx, 0)
			if v := xt.uint(idx, 1); v > 0 {
				itf.InOctets = v
			}
			if v := xt.uint(idx, 2); v > 0 {
				itf.OutOctets = v
			}
			if v, ok := xt.int(idx, 3); ok && v > 0 {
				itf.SpeedMbps = v
			}
			itf.Alias = xt.text(idx, 4)
		}
		if err == nil {
			err = xerr
		}
	}

	if c.s.usable() {
		if aerr := c.ipAddresses(byIndex); err == nil {
			err = aerr
		}
	}
	if c.s.usable() && c.info.BridgePorts > 0 {
		if verr := c.portVLANs(byIndex); err == nil {
			err = verr
		}
	}

	list := make([]model.SNMPInterface, 0, len(byIndex))
	for _, itf := range byIndex {
		list = append(list, *itf)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Index < list[j].Index })
	c.info.Interfaces = list
	return err
}

// ipAddresses rattache les adresses IPv4 (ipAddrTable) et IPv6
// (ipAddressTable) à leurs interfaces.
func (c *collector) ipAddresses(byIndex map[int]*model.SNMPInterface) error {
	t, err := c.s.readTable([]string{oidIPAdEntIfIndex, oidIPAdEntNetMask}, maxIPAddresses)
	for _, idx := range t.order {
		ip := net.ParseIP(idx).To4()
		ifIndex, ok := t.int(idx, 0)
		if ip == nil || !ok {
			continue
		}
		itf := byIndex[int(ifIndex)]
		if itf == nil {
			continue
		}
		addr := ip.String()
		if p, ok := t.cell(idx, 1); ok {
			if mask := net.ParseIP(pduIP(p)).To4(); mask != nil {
				if ones, bits := net.IPMask(mask).Size(); bits == 32 {
					addr += "/" + strconv.Itoa(ones)
				}
			}
		}
		itf.IPs = appendUnique(itf.IPs, addr)
	}
	if err != nil || !c.s.usable() {
		return err
	}

	// IPv6 : index = type d'adresse, longueur, octets de l'adresse.
	t6, err := c.s.readTable([]string{oidIPAddressIfIndex, oidIPAddressPrefix}, maxIPAddresses)
	for _, idx := range t6.order {
		parts := splitIndex(idx)
		if len(parts) < 18 || parts[0] != 2 || parts[1] != 16 {
			continue // seules les adresses IPv6 globales sans zone nous intéressent
		}
		ip := net.ParseIP(ipFromIndex(parts[2:18]))
		if ip == nil || ip.IsLinkLocalUnicast() || ip.IsLoopback() {
			continue
		}
		ifIndex, ok := t6.int(idx, 0)
		if !ok {
			continue
		}
		itf := byIndex[int(ifIndex)]
		if itf == nil {
			continue
		}
		addr := ip.String()
		if p, ok := t6.cell(idx, 1); ok {
			// ipAddressPrefix pointe sur une ligne de ipAddressPrefixTable
			// dont le dernier composant est la longueur du préfixe.
			if n, ok := lastSubID(pduOID(p)); ok && n > 0 && n <= 128 {
				addr += "/" + strconv.Itoa(n)
			}
		}
		itf.IPs = appendUnique(itf.IPs, addr)
	}
	return err
}

// portVLANs renseigne le VLAN natif (PVID) des ports de commutation.
func (c *collector) portVLANs(byIndex map[int]*model.SNMPInterface) error {
	portIf, err := c.s.bridgePorts()
	if err != nil || len(portIf) == 0 {
		return err
	}
	_, err = c.s.walk(oidDot1qPvid, maxBridgePorts, func(index string, p gosnmp.SnmpPDU) {
		port, convErr := strconv.Atoi(index)
		vlan, ok := pduInt(p)
		if convErr != nil || !ok || vlan <= 0 || vlan > 4094 {
			return
		}
		if itf := byIndex[portIf[port]]; itf != nil {
			itf.VLAN = int(vlan)
		}
	})
	return err
}

// bridgePorts lit la correspondance port de pont → ifIndex
// (dot1dBasePortIfIndex).
func (s *session) bridgePorts() (map[int]int, error) {
	out := make(map[int]int)
	_, err := s.walk(oidBasePortIfIndex, maxBridgePorts, func(index string, p gosnmp.SnmpPDU) {
		port, convErr := strconv.Atoi(index)
		ifIndex, ok := pduInt(p)
		if convErr == nil && ok && ifIndex > 0 {
			out[port] = int(ifIndex)
		}
	})
	return out, err
}

// interfaceNames retourne le nom de chaque interface (ifName, sinon ifDescr).
func (s *session) interfaceNames() (map[int]string, error) {
	names := make(map[int]string)
	collect := func(index string, p gosnmp.SnmpPDU) {
		n, err := strconv.Atoi(index)
		if err != nil {
			return
		}
		if v := pduText(p); v != "" && names[n] == "" {
			names[n] = v
		}
	}
	if _, err := s.walk(oidIfName, maxInterfaces, collect); err != nil {
		return names, err
	}
	if len(names) > 0 {
		return names, nil
	}
	_, err := s.walk(oidIfDescr, maxInterfaces, collect)
	return names, err
}

// appendUnique ajoute v à list s'il n'y figure pas déjà.
func appendUnique(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, e := range list {
		if e == v {
			return list
		}
	}
	return append(list, v)
}
