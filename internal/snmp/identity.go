package snmp

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"
)

// Groupe system (RFC 1213 / RFC 3418) et scalaires de classification.
const (
	oidSysDescr       = "1.3.6.1.2.1.1.1.0"
	oidSysObjectID    = "1.3.6.1.2.1.1.2.0"
	oidSysUpTime      = "1.3.6.1.2.1.1.3.0"
	oidSysContact     = "1.3.6.1.2.1.1.4.0"
	oidSysName        = "1.3.6.1.2.1.1.5.0"
	oidSysLocation    = "1.3.6.1.2.1.1.6.0"
	oidSysServices    = "1.3.6.1.2.1.1.7.0"
	oidIPForwarding   = "1.3.6.1.2.1.4.1.0"
	oidBridgeNumPorts = "1.3.6.1.2.1.17.1.2.0"
	oidHrSystemUptime = "1.3.6.1.2.1.25.1.1.0"

	// Imprimantes (HOST-RESOURCES-MIB / Printer-MIB), indice de périphérique 1.
	oidHrDeviceType1     = "1.3.6.1.2.1.25.3.2.1.2.1"
	oidHrDeviceDescr1    = "1.3.6.1.2.1.25.3.2.1.3.1"
	oidPrtSerialNumber1  = "1.3.6.1.2.1.43.5.1.1.17.1"
	oidHrDevicePrinterID = "1.3.6.1.2.1.25.3.1.5"

	// ENTITY-MIB : entPhysicalTable.
	oidEntPhysicalEntry = "1.3.6.1.2.1.47.1.1.1.1"
)

// Colonnes de entPhysicalTable.
const (
	entDescr       = 2
	entClass       = 5
	entName        = 7
	entHardwareRev = 8
	entFirmwareRev = 9
	entSoftwareRev = 10
	entSerialNum   = 11
	entModelName   = 13
)

// Classes d'entité physique (entPhysicalClass).
const (
	entClassChassis = 3
	entClassModule  = 9
	entClassStack   = 11
)

// maxEntityScan borne le parcours de entPhysicalClass à la recherche du châssis.
const maxEntityScan = 400

const enterprisePrefix = "1.3.6.1.4.1."

// enterpriseFromOID extrait le numéro d'entreprise IANA d'un sysObjectID.
func enterpriseFromOID(oid string) int {
	oid = trimOID(oid)
	if !strings.HasPrefix(oid, enterprisePrefix) {
		return 0
	}
	rest := oid[len(enterprisePrefix):]
	if i := strings.IndexByte(rest, '.'); i >= 0 {
		rest = rest[:i]
	}
	n, err := strconv.Atoi(rest)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

// identity lit le groupe system puis cherche modèle, numéro de série et
// version logicielle (ENTITY-MIB, MIB constructeur, sysDescr).
func (c *collector) identity() error {
	info := c.info
	vals, err := c.s.get(oidSysDescr, oidSysObjectID, oidSysUpTime, oidSysContact, oidSysName,
		oidSysLocation, oidSysServices, oidIPForwarding, oidBridgeNumPorts, oidHrSystemUptime)
	text := func(oid string) string {
		if p, ok := vals[oid]; ok {
			return pduText(p)
		}
		return ""
	}
	num := func(oid string) int64 {
		if p, ok := vals[oid]; ok {
			if n, ok := pduInt(p); ok {
				return n
			}
		}
		return 0
	}
	info.SysDescr = text(oidSysDescr)
	info.SysName = text(oidSysName)
	info.SysContact = text(oidSysContact)
	info.SysLocation = text(oidSysLocation)
	if p, ok := vals[oidSysObjectID]; ok {
		info.SysObjectID = pduOID(p)
	}
	info.SysServices = int(num(oidSysServices))
	info.UptimeSeconds = num(oidSysUpTime) / 100
	if hr := num(oidHrSystemUptime) / 100; hr > info.UptimeSeconds {
		// sysUpTime ne compte que depuis le démarrage de l'agent ;
		// hrSystemUptime donne l'uptime réel de la machine.
		info.UptimeSeconds = hr
	}
	info.IPForwarding = num(oidIPForwarding) == 1
	if n := num(oidBridgeNumPorts); n > 0 && n < 100000 {
		info.BridgePorts = int(n)
	}
	info.EnterpriseID = enterpriseFromOID(info.SysObjectID)
	info.EnterpriseName = EnterpriseName(info.EnterpriseID)
	if err != nil {
		return err
	}

	if err := c.entity(); err != nil && !c.s.usable() {
		return err
	}
	if err := c.vendorIdentity(); err != nil && !c.s.usable() {
		return err
	}
	if err := c.printerIdentity(); err != nil && !c.s.usable() {
		return err
	}
	c.identityFromDescr()
	return nil
}

// identityComplete indique que modèle et numéro de série sont connus.
func (c *collector) identityComplete() bool {
	return c.info.Model != "" && c.info.Serial != ""
}

// entityOIDs retourne les OID des colonnes utiles pour une entité.
func entityOIDs(index string) []string {
	cols := []int{entDescr, entClass, entName, entHardwareRev, entFirmwareRev, entSoftwareRev, entSerialNum, entModelName}
	out := make([]string, len(cols))
	for i, col := range cols {
		out[i] = oidEntPhysicalEntry + "." + strconv.Itoa(col) + "." + index
	}
	return out
}

// applyEntity complète l'identité avec les champs d'une entité physique.
// Retourne la classe de l'entité (0 si absente).
func (c *collector) applyEntity(vals map[string]gosnmp.SnmpPDU, index string) int {
	col := func(n int) string {
		if p, ok := vals[oidEntPhysicalEntry+"."+strconv.Itoa(n)+"."+index]; ok {
			return meaningful(pduText(p))
		}
		return ""
	}
	class := 0
	if p, ok := vals[oidEntPhysicalEntry+"."+strconv.Itoa(entClass)+"."+index]; ok {
		if n, ok := pduInt(p); ok {
			class = int(n)
		}
	}
	info := c.info
	if info.Model == "" {
		info.Model = col(entModelName)
	}
	if info.Serial == "" {
		info.Serial = col(entSerialNum)
	}
	if info.Firmware == "" {
		if v := col(entSoftwareRev); v != "" {
			info.Firmware = v
		} else {
			info.Firmware = col(entFirmwareRev)
		}
	}
	if info.HardwareRev == "" {
		info.HardwareRev = col(entHardwareRev)
	}
	return class
}

// entity cherche le châssis dans ENTITY-MIB. L'index 1 est essayé d'abord
// (cas le plus courant) ; sinon la colonne entPhysicalClass est parcourue
// pour trouver un châssis, une pile ou à défaut un module.
func (c *collector) entity() error {
	vals, err := c.s.get(entityOIDs("1")...)
	if err != nil {
		return err
	}
	class := c.applyEntity(vals, "1")
	if c.identityComplete() || class == entClassChassis {
		return nil
	}
	classCol := oidEntPhysicalEntry + "." + strconv.Itoa(entClass)
	if len(vals) == 0 {
		// Pas d'entité 1 : la table existe-t-elle seulement ?
		p, err := c.s.next([]string{classCol}, 1)
		if err != nil {
			return err
		}
		if p.Error != gosnmp.NoError || len(p.Variables) == 0 || !hasOIDPrefix(trimOID(p.Variables[0].Name), classCol) {
			return nil
		}
	}

	var chassis, stacks, modules []string
	_, err = c.s.walk(classCol, maxEntityScan, func(index string, p gosnmp.SnmpPDU) {
		if index == "1" {
			return
		}
		n, _ := pduInt(p)
		switch int(n) {
		case entClassChassis:
			chassis = append(chassis, index)
		case entClassStack:
			stacks = append(stacks, index)
		case entClassModule:
			modules = append(modules, index)
		}
	})
	if err != nil {
		return err
	}
	candidates := append(append(chassis, stacks...), modules...)
	if len(candidates) > 4 {
		candidates = candidates[:4]
	}
	for _, index := range candidates {
		vals, err := c.s.get(entityOIDs(index)...)
		if err != nil {
			return err
		}
		c.applyEntity(vals, index)
		if c.identityComplete() {
			break
		}
	}
	return nil
}

// vendorOIDs décrit où un constructeur publie modèle, série et version
// quand ENTITY-MIB ne suffit pas. Les OID sont essayés dans l'ordre.
type vendorOIDs struct {
	enterprises []int
	model       []string
	serial      []string
	firmware    []string
}

// entNetSNMP : les boîtiers Linux (NAS, points d'accès) s'annoncent souvent
// avec le sysObjectID générique de Net-SNMP ; on y essaie donc les MIB des
// constructeurs concernés.
const entNetSNMP = 8072

var vendorTable = []vendorOIDs{
	{ // MikroTik (MIKROTIK-MIB)
		enterprises: []int{14988},
		model:       []string{"1.3.6.1.4.1.14988.1.1.7.8.0"},
		serial:      []string{"1.3.6.1.4.1.14988.1.1.7.3.0"},
		firmware:    []string{"1.3.6.1.4.1.14988.1.1.4.4.0"},
	},
	{ // Cisco (CISCO-STACK-MIB, OLD-CISCO-CHASSIS-MIB)
		enterprises: []int{9},
		model:       []string{"1.3.6.1.4.1.9.5.1.2.16.0"},
		serial:      []string{"1.3.6.1.4.1.9.5.1.2.19.0", "1.3.6.1.4.1.9.3.6.3.0"},
	},
	{ // HP / Aruba : commutateurs ProCurve et imprimantes JetDirect
		enterprises: []int{11},
		model:       []string{"1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.2.0"},
		serial:      []string{"1.3.6.1.4.1.11.2.36.1.1.2.9.0", "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.3.0"},
		firmware:    []string{"1.3.6.1.4.1.11.2.14.11.5.1.1.3.0", "1.3.6.1.4.1.11.2.3.9.4.2.1.1.3.6.0"},
	},
	{ // Ubiquiti UniFi (UBNT-UniFi-MIB)
		enterprises: []int{41112, 10002, entNetSNMP},
		model:       []string{"1.3.6.1.4.1.41112.1.6.3.3.0"},
		firmware:    []string{"1.3.6.1.4.1.41112.1.6.3.6.0"},
	},
	{ // Ubiquiti EdgeSwitch et autres dérivés Broadcom FASTPATH
		enterprises: []int{4413, 41112},
		model:       []string{"1.3.6.1.4.1.4413.1.1.1.1.1.3.0"},
		serial:      []string{"1.3.6.1.4.1.4413.1.1.1.1.1.4.0"},
		firmware:    []string{"1.3.6.1.4.1.4413.1.1.1.1.1.13.0"},
	},
	{ // Synology (SYNOLOGY-SYSTEM-MIB)
		enterprises: []int{6574, entNetSNMP},
		model:       []string{"1.3.6.1.4.1.6574.1.5.1.0"},
		serial:      []string{"1.3.6.1.4.1.6574.1.5.2.0"},
		firmware:    []string{"1.3.6.1.4.1.6574.1.5.3.0"},
	},
	{ // QNAP (NAS-MIB)
		enterprises: []int{24681, entNetSNMP},
		model:       []string{"1.3.6.1.4.1.24681.1.2.12.0"},
	},
	{ // Fortinet (FORTINET-CORE-MIB, FORTINET-FORTIGATE-MIB)
		enterprises: []int{12356},
		serial:      []string{"1.3.6.1.4.1.12356.100.1.1.1.0"},
		firmware:    []string{"1.3.6.1.4.1.12356.101.4.1.1.0"},
	},
	{ // APC (PowerNet-MIB) : onduleurs puis PDU
		enterprises: []int{318},
		model:       []string{"1.3.6.1.4.1.318.1.1.1.1.1.1.0", "1.3.6.1.4.1.318.1.1.12.1.5.0"},
		serial:      []string{"1.3.6.1.4.1.318.1.1.1.1.2.3.0", "1.3.6.1.4.1.318.1.1.12.1.6.0"},
		firmware:    []string{"1.3.6.1.4.1.318.1.1.1.1.2.1.0", "1.3.6.1.4.1.318.1.1.12.1.3.0"},
	},
	{ // Eaton (XUPS-MIB)
		enterprises: []int{534},
		model:       []string{"1.3.6.1.4.1.534.1.1.2.0"},
		firmware:    []string{"1.3.6.1.4.1.534.1.1.3.0"},
	},
	{ // Juniper (JUNIPER-MIB)
		enterprises: []int{2636},
		model:       []string{"1.3.6.1.4.1.2636.3.1.2.0"},
		serial:      []string{"1.3.6.1.4.1.2636.3.1.3.0"},
	},
	{ // Dell iDRAC (IDRAC-MIB-SMIv2)
		enterprises: []int{674},
		model:       []string{"1.3.6.1.4.1.674.10892.5.1.3.12.0"},
		serial:      []string{"1.3.6.1.4.1.674.10892.5.1.3.2.0"},
		firmware:    []string{"1.3.6.1.4.1.674.10892.5.1.1.8.0"},
	},
	{ // HPE ProLiant / iLO (CPQSINFO-MIB)
		enterprises: []int{232},
		model:       []string{"1.3.6.1.4.1.232.2.2.4.2.0"},
		serial:      []string{"1.3.6.1.4.1.232.2.2.2.1.0"},
	},
	{ // Palo Alto Networks (PAN-COMMON-MIB)
		enterprises: []int{25461},
		serial:      []string{"1.3.6.1.4.1.25461.2.1.2.1.3.0"},
		firmware:    []string{"1.3.6.1.4.1.25461.2.1.2.1.1.0"},
	},
	{ // VMware ESXi (VMWARE-SYSTEM-MIB)
		enterprises: []int{6876},
		model:       []string{"1.3.6.1.4.1.6876.1.1.0"},
		firmware:    []string{"1.3.6.1.4.1.6876.1.2.0"},
	},
	{ // NetApp (NETAPP-MIB)
		enterprises: []int{789},
		model:       []string{"1.3.6.1.4.1.789.1.1.5.0"},
		serial:      []string{"1.3.6.1.4.1.789.1.1.9.0"},
		firmware:    []string{"1.3.6.1.4.1.789.1.1.2.0"},
	},
	// Imprimantes : numéro de série constructeur en repli de Printer-MIB.
	{enterprises: []int{2435}, serial: []string{"1.3.6.1.4.1.2435.2.3.9.4.2.1.5.5.1.0"}}, // Brother
	{enterprises: []int{367}, serial: []string{"1.3.6.1.4.1.367.3.2.1.2.1.4.0"}},         // Ricoh
	{enterprises: []int{1602}, serial: []string{"1.3.6.1.4.1.1602.1.2.1.4.0"}},           // Canon
	{enterprises: []int{1248}, serial: []string{"1.3.6.1.4.1.1248.1.2.2.1.1.1.5.1"}},     // Epson
	{enterprises: []int{253}, serial: []string{"1.3.6.1.4.1.253.8.53.3.2.1.3.1"}},        // Xerox
	{enterprises: []int{236}, serial: []string{"1.3.6.1.4.1.236.11.5.1.1.1.4.0"}},        // Samsung
}

// vendorIdentity complète l'identité avec les MIB du constructeur.
func (c *collector) vendorIdentity() error {
	info := c.info
	if info.EnterpriseID == 0 || (c.identityComplete() && info.Firmware != "") {
		return nil
	}
	var entries []vendorOIDs
	var oids []string
	for _, v := range vendorTable {
		match := false
		for _, e := range v.enterprises {
			if e == info.EnterpriseID {
				match = true
				break
			}
		}
		if !match {
			continue
		}
		entries = append(entries, v)
		oids = append(oids, v.model...)
		oids = append(oids, v.serial...)
		oids = append(oids, v.firmware...)
	}
	if len(oids) == 0 {
		return nil
	}
	vals, err := c.s.get(oids...)
	first := func(candidates []string) string {
		for _, o := range candidates {
			if p, ok := vals[o]; ok {
				if v := meaningful(pduText(p)); v != "" {
					return v
				}
			}
		}
		return ""
	}
	for _, v := range entries {
		if info.Model == "" {
			info.Model = first(v.model)
		}
		if info.Serial == "" {
			info.Serial = first(v.serial)
		}
		if info.Firmware == "" {
			info.Firmware = first(v.firmware)
		}
	}
	return err
}

// printerIdentity utilise HOST-RESOURCES-MIB et Printer-MIB pour le modèle et
// le numéro de série des imprimantes.
func (c *collector) printerIdentity() error {
	if c.identityComplete() {
		return nil
	}
	vals, err := c.s.get(oidHrDeviceType1, oidHrDeviceDescr1, oidPrtSerialNumber1)
	isPrinter := false
	if p, ok := vals[oidHrDeviceType1]; ok && pduOID(p) == oidHrDevicePrinterID {
		isPrinter = true
	}
	serial := ""
	if p, ok := vals[oidPrtSerialNumber1]; ok {
		serial = meaningful(pduText(p))
		isPrinter = true
	}
	if !isPrinter {
		return err
	}
	if c.info.Serial == "" {
		c.info.Serial = serial
	}
	if c.info.Model == "" {
		if p, ok := vals[oidHrDeviceDescr1]; ok {
			c.info.Model = meaningful(pduText(p))
		}
	}
	return err
}

// Motifs d'extraction depuis sysDescr, en dernier recours.
var (
	reRouterOS      = regexp.MustCompile(`^RouterOS\s+(\S.*)$`)
	reCiscoVersion  = regexp.MustCompile(`(?i)\bVersion\s+([0-9][^\s,]*)`)
	reJunosVersion  = regexp.MustCompile(`\bJUNOS\s+([0-9][^\s,\]]*)`)
	reJuniperModel  = regexp.MustCompile(`Juniper Networks, Inc\.\s+(\S+)`)
	reHPRevision    = regexp.MustCompile(`\brevision\s+([A-Z]{1,3}\.[0-9][0-9A-Za-z.]*)`)
	reHPSwitchModel = regexp.MustCompile(`^(?:HPE?|ProCurve|Aruba)\s+(J[0-9A-Z]+\s+[^,]+?)(?:\s+Switch)?,`)
	reJetDirectPID  = regexp.MustCompile(`\bPID:([^,]+)`)
	reJetDirectSN   = regexp.MustCompile(`\bSN:([^,]+)`)
)

// identityFromDescr tire ce qui manque encore de sysDescr.
func (c *collector) identityFromDescr() {
	info := c.info
	d := info.SysDescr
	if d == "" {
		return
	}
	sub := func(re *regexp.Regexp) string {
		if m := re.FindStringSubmatch(d); m != nil {
			return meaningful(strings.TrimSpace(m[1]))
		}
		return ""
	}
	switch info.EnterpriseID {
	case 14988:
		if info.Model == "" {
			info.Model = sub(reRouterOS)
		}
	case 9:
		if info.Firmware == "" {
			info.Firmware = sub(reCiscoVersion)
		}
	case 2636:
		if info.Firmware == "" {
			info.Firmware = sub(reJunosVersion)
		}
		if info.Model == "" {
			info.Model = sub(reJuniperModel)
		}
	case 11:
		if info.Firmware == "" {
			info.Firmware = sub(reHPRevision)
		}
		if info.Model == "" {
			info.Model = sub(reHPSwitchModel)
		}
		if info.Model == "" {
			info.Model = sub(reJetDirectPID)
		}
		if info.Serial == "" {
			info.Serial = sub(reJetDirectSN)
		}
	}
}
