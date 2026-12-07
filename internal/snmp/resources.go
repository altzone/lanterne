package snmp

import (
	"sort"
	"strconv"
	"strings"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/model"
)

// ---------------------------------------------------------------------------
// Imprimantes : Printer-MIB (RFC 3805) et HOST-RESOURCES-MIB
// ---------------------------------------------------------------------------

const (
	oidHrPrinterStatus1     = "1.3.6.1.2.1.25.3.5.1.1.1"
	oidHrPrinterErrorState1 = "1.3.6.1.2.1.25.3.5.1.2.1"
	oidHrDeviceStatus1      = "1.3.6.1.2.1.25.3.2.1.5.1"
	oidPrtMarkerLifeCount11 = "1.3.6.1.2.1.43.10.2.1.4.1.1"
	oidPrtMarkerLifeCount   = "1.3.6.1.2.1.43.10.2.1.4"
	oidPrtSuppliesEntry     = "1.3.6.1.2.1.43.11.1.1"
	oidPrtColorantValue     = "1.3.6.1.2.1.43.12.1.1.4"
	oidPrtAlertDescription  = "1.3.6.1.2.1.43.18.1.1.8"
)

const (
	maxSupplies = 64
	maxAlerts   = 32
)

// printerErrorBits nomme les bits de hrPrinterDetectedErrorState.
var printerErrorBits = []string{
	"low paper", "no paper", "low toner", "no toner", "door open", "jammed", "offline",
	"service requested", "input tray missing", "output tray missing", "marker supply missing",
	"output near full", "output full", "input tray empty", "overdue preventive maintenance",
}

// supplyTypes traduit prtMarkerSuppliesType.
var supplyTypes = map[int]string{
	3: "toner", 21: "toner", 5: "ink", 6: "ink", 7: "ribbon", 13: "ribbon",
	4: "waste", 8: "waste", 14: "waste", 24: "waste", 26: "waste",
	9: "drum", 10: "developer", 15: "fuser", 20: "transfer",
	18: "cleaner", 19: "cleaner", 32: "staples",
}

// colorWords repère la couleur d'un consommable dans son libellé.
var colorWords = []struct{ word, color string }{
	{"black", "black"}, {"noir", "black"}, {"schwarz", "black"}, {"negro", "black"}, {"nero", "black"},
	{"cyan", "cyan"}, {"magenta", "magenta"},
	{"yellow", "yellow"}, {"jaune", "yellow"}, {"gelb", "yellow"}, {"amarillo", "yellow"}, {"giallo", "yellow"},
}

func colorFromText(s string) string {
	low := strings.ToLower(s)
	for _, cw := range colorWords {
		if strings.Contains(low, cw.word) {
			return cw.color
		}
	}
	return ""
}

// printer lit l'état, le compteur de pages, les consommables et les alertes.
func (c *collector) printer() error {
	vals, err := c.s.get(oidHrPrinterStatus1, oidHrDeviceStatus1, oidHrPrinterErrorState1,
		oidPrtMarkerLifeCount11, oidHrDeviceDescr1)
	if err != nil {
		return err
	}
	_, hasStatus := vals[oidHrPrinterStatus1]
	_, hasCount := vals[oidPrtMarkerLifeCount11]

	// Colonnes : colorantIndex, class, type, description, maxCapacity, level.
	sCols := []string{
		oidPrtSuppliesEntry + ".3", oidPrtSuppliesEntry + ".4", oidPrtSuppliesEntry + ".5",
		oidPrtSuppliesEntry + ".6", oidPrtSuppliesEntry + ".8", oidPrtSuppliesEntry + ".9",
	}
	st, err := c.s.readTable(sCols, maxSupplies)
	if !hasStatus && !hasCount && len(st.order) == 0 {
		return err // pas une imprimante
	}

	pr := &model.PrinterInfo{}
	if p, ok := vals[oidHrDeviceDescr1]; ok {
		pr.Model = meaningful(pduText(p))
	}
	pr.Status = printerStatus(vals)
	if p, ok := vals[oidPrtMarkerLifeCount11]; ok {
		if n, ok := pduInt(p); ok && n > 0 {
			pr.PageCount = n
		}
	}
	if p, ok := vals[oidHrPrinterErrorState1]; ok {
		b := pduBytes(p)
		for bit, name := range printerErrorBits {
			if bit/8 < len(b) && b[bit/8]&(0x80>>(bit%8)) != 0 {
				pr.Alerts = appendUnique(pr.Alerts, name)
			}
		}
	}

	if len(st.order) > 0 {
		colorants := map[string]string{}
		if c.s.usable() {
			_, _ = c.s.walk(oidPrtColorantValue, maxSupplies, func(index string, p gosnmp.SnmpPDU) {
				// index = hrDeviceIndex.colorantIndex
				colorants[index] = strings.ToLower(pduText(p))
			})
		}
		for _, idx := range st.order {
			sup := model.PrinterSupply{Name: st.text(idx, 3), Level: -2, Max: -2, Percent: -1}
			class, _ := st.int(idx, 1)
			if t, ok := st.int(idx, 2); ok {
				sup.Type = supplyTypes[int(t)]
			}
			if sup.Type == "" {
				if class == 4 {
					sup.Type = "waste"
				} else {
					sup.Type = "other"
				}
			}
			if v, ok := st.int(idx, 4); ok {
				sup.Max = v
			}
			if v, ok := st.int(idx, 5); ok {
				sup.Level = v
			}
			if sup.Max > 0 && sup.Level >= 0 {
				pct := sup.Level * 100 / sup.Max
				if pct > 100 {
					pct = 100
				}
				sup.Percent = int(pct)
			}
			if ci, ok := st.int(idx, 0); ok && ci > 0 {
				dev := idx
				if i := strings.IndexByte(idx, '.'); i >= 0 {
					dev = idx[:i]
				}
				sup.Color = normalizeColor(colorants[dev+"."+strconv.FormatInt(ci, 10)])
			}
			if sup.Color == "" {
				sup.Color = colorFromText(sup.Name)
			}
			if sup.Name == "" {
				sup.Name = strings.TrimSpace(sup.Color + " " + sup.Type)
			}
			pr.Supplies = append(pr.Supplies, sup)
		}
	}

	if pr.PageCount == 0 && c.s.usable() {
		// Compteur publié sous un autre indice de périphérique ou de marqueur.
		_, _ = c.s.walk(oidPrtMarkerLifeCount, 4, func(_ string, p gosnmp.SnmpPDU) {
			if n, ok := pduInt(p); ok && n > pr.PageCount {
				pr.PageCount = n
			}
		})
	}
	if c.s.usable() {
		_, werr := c.s.walk(oidPrtAlertDescription, maxAlerts, func(_ string, p gosnmp.SnmpPDU) {
			pr.Alerts = appendUnique(pr.Alerts, pduText(p))
		})
		if err == nil {
			err = werr
		}
	}
	c.info.Printer = pr
	if c.info.Model == "" {
		c.info.Model = pr.Model
	}
	return err
}

// printerStatus combine hrPrinterStatus et hrDeviceStatus.
func printerStatus(vals map[string]gosnmp.SnmpPDU) string {
	num := func(oid string) int64 {
		if p, ok := vals[oid]; ok {
			if n, ok := pduInt(p); ok {
				return n
			}
		}
		return 0
	}
	switch num(oidHrPrinterStatus1) {
	case 3:
		return "idle"
	case 4:
		return "printing"
	case 5:
		return "warmup"
	case 1:
		switch num(oidHrDeviceStatus1) {
		case 5:
			return "down"
		case 3:
			return "warning"
		}
		return "other"
	case 2:
		return "unknown"
	}
	return ""
}

// normalizeColor ramène un nom de colorant à black/cyan/magenta/yellow quand
// c'est possible, sinon le laisse tel quel.
func normalizeColor(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" || s == "other" || s == "unknown" || s == "none" {
		return ""
	}
	if c := colorFromText(s); c != "" {
		return c
	}
	return s
}

// ---------------------------------------------------------------------------
// Onduleurs : UPS-MIB (RFC 1628) et APC PowerNet-MIB
// ---------------------------------------------------------------------------

const (
	oidUpsIdentModel         = "1.3.6.1.2.1.33.1.1.2.0"
	oidUpsBatteryStatus      = "1.3.6.1.2.1.33.1.2.1.0"
	oidUpsSecondsOnBattery   = "1.3.6.1.2.1.33.1.2.2.0"
	oidUpsMinutesRemaining   = "1.3.6.1.2.1.33.1.2.3.0"
	oidUpsChargeRemaining    = "1.3.6.1.2.1.33.1.2.4.0"
	oidUpsOutputSource       = "1.3.6.1.2.1.33.1.4.1.0"
	oidUpsOutputPercentLoad  = "1.3.6.1.2.1.33.1.4.4.1.5"
	oidApcModel              = "1.3.6.1.4.1.318.1.1.1.1.1.1.0"
	oidApcBatteryStatus      = "1.3.6.1.4.1.318.1.1.1.2.1.1.0"
	oidApcBatteryCapacity    = "1.3.6.1.4.1.318.1.1.1.2.2.1.0"
	oidApcRunTimeRemaining   = "1.3.6.1.4.1.318.1.1.1.2.2.3.0"
	oidApcOutputStatus       = "1.3.6.1.4.1.318.1.1.1.4.1.1.0"
	oidApcOutputLoad         = "1.3.6.1.4.1.318.1.1.1.4.2.3.0"
	enterpriseAPC            = 318
	upsOutputSourceBattery   = 5
	apcOutputStatusOnBattery = 3
)

var upsBatteryStatuses = map[int64]string{1: "unknown", 2: "normal", 3: "low", 4: "depleted"}

// ups lit l'état de la batterie et la charge d'un onduleur.
func (c *collector) ups() error {
	// Un seul objet pour savoir si la MIB est présente : en SNMPv1 chaque OID
	// absent coûte un aller-retour.
	std, hasStd, err := c.s.getOne(oidUpsBatteryStatus)
	if err != nil {
		return err
	}
	var apc gosnmp.SnmpPDU
	hasAPC := false
	if c.info.EnterpriseID == enterpriseAPC {
		apc, hasAPC, err = c.s.getOne(oidApcBatteryStatus)
		if err != nil {
			return err
		}
	}
	if !hasStd && !hasAPC {
		return nil
	}
	u := &model.UPSInfo{}
	intOf := func(vals map[string]gosnmp.SnmpPDU, oid string) (int64, bool) {
		if p, ok := vals[oid]; ok {
			return pduInt(p)
		}
		return 0, false
	}
	clampPct := func(n int64) int {
		if n < 0 {
			return 0
		}
		if n > 100 {
			return 100
		}
		return int(n)
	}

	if hasStd {
		if n, ok := pduInt(std); ok {
			u.BatteryStatus = upsBatteryStatuses[n]
		}
		vals, gerr := c.s.get(oidUpsIdentModel, oidUpsSecondsOnBattery, oidUpsMinutesRemaining,
			oidUpsChargeRemaining, oidUpsOutputSource)
		err = gerr
		if p, ok := vals[oidUpsIdentModel]; ok {
			u.Model = meaningful(pduText(p))
		}
		if n, ok := intOf(vals, oidUpsMinutesRemaining); ok && n > 0 {
			u.RuntimeMinutes = int(n)
		}
		if n, ok := intOf(vals, oidUpsChargeRemaining); ok {
			u.ChargePercent = clampPct(n)
		}
		if n, ok := intOf(vals, oidUpsOutputSource); ok && n == upsOutputSourceBattery {
			u.OnBattery = true
		}
		if n, ok := intOf(vals, oidUpsSecondsOnBattery); ok && n > 0 {
			u.OnBattery = true
		}
		if c.s.usable() {
			var load int64
			_, _ = c.s.walk(oidUpsOutputPercentLoad, 8, func(_ string, p gosnmp.SnmpPDU) {
				if n, ok := pduInt(p); ok && n > load {
					load = n
				}
			})
			u.LoadPercent = clampPct(load)
		}
	}
	if hasAPC && c.s.usable() {
		vals, gerr := c.s.get(oidApcModel, oidApcBatteryCapacity, oidApcRunTimeRemaining,
			oidApcOutputStatus, oidApcOutputLoad)
		if err == nil {
			err = gerr
		}
		if u.BatteryStatus == "" || u.BatteryStatus == "unknown" {
			if n, ok := pduInt(apc); ok {
				// 1 inconnu, 2 normal, 3 faible, 4 en défaut
				u.BatteryStatus = map[int64]string{1: "unknown", 2: "normal", 3: "low", 4: "depleted"}[n]
			}
		}
		if p, ok := vals[oidApcModel]; ok && u.Model == "" {
			u.Model = meaningful(pduText(p))
		}
		if n, ok := intOf(vals, oidApcBatteryCapacity); ok && u.ChargePercent == 0 {
			u.ChargePercent = clampPct(n)
		}
		if n, ok := intOf(vals, oidApcRunTimeRemaining); ok && u.RuntimeMinutes == 0 && n > 0 {
			u.RuntimeMinutes = int(n / 6000) // TimeTicks → minutes
		}
		if n, ok := intOf(vals, oidApcOutputStatus); ok && n == apcOutputStatusOnBattery {
			u.OnBattery = true
		}
		if n, ok := intOf(vals, oidApcOutputLoad); ok && u.LoadPercent == 0 {
			u.LoadPercent = clampPct(n)
		}
	}
	c.info.UPS = u
	if c.info.Model == "" {
		c.info.Model = u.Model
	}
	return err
}

// ---------------------------------------------------------------------------
// Ressources système : HOST-RESOURCES-MIB (RFC 2790)
// ---------------------------------------------------------------------------

const (
	oidHrSystemNumUsers  = "1.3.6.1.2.1.25.1.5.0"
	oidHrSystemProcesses = "1.3.6.1.2.1.25.1.6.0"
	oidHrMemorySize      = "1.3.6.1.2.1.25.2.2.0"
	oidHrStorageEntry    = "1.3.6.1.2.1.25.2.3.1"
	oidHrProcessorLoad   = "1.3.6.1.2.1.25.3.3.1.2"
	oidHrStorageTypes    = "1.3.6.1.2.1.25.2.1."
)

const (
	maxStorage    = 128
	maxProcessors = 256
)

// storageKinds traduit le dernier composant de hrStorageType.
var storageKinds = map[string]string{
	"2": "ram", "3": "swap", "4": "disk", "5": "disk", "8": "ram", "9": "disk", "10": "disk",
}

// host lit la mémoire, les volumes et la charge des processeurs.
func (c *collector) host() error {
	vals, err := c.s.get(oidHrMemorySize, oidHrSystemNumUsers, oidHrSystemProcesses)
	if err != nil {
		return err
	}
	h := &model.HostResources{}
	num := func(oid string) int64 {
		if p, ok := vals[oid]; ok {
			if n, ok := pduInt(p); ok && n > 0 {
				return n
			}
		}
		return 0
	}
	h.MemoryMB = num(oidHrMemorySize) / 1024 // hrMemorySize est en Kio
	h.Users = int(num(oidHrSystemNumUsers))
	h.Processes = int(num(oidHrSystemProcesses))

	// Colonnes : type, descr, allocationUnits, size, used.
	sCols := []string{
		oidHrStorageEntry + ".2", oidHrStorageEntry + ".3", oidHrStorageEntry + ".4",
		oidHrStorageEntry + ".5", oidHrStorageEntry + ".6",
	}
	st, err := c.s.readTable(sCols, maxStorage)
	for _, idx := range st.order {
		unit, _ := st.int(idx, 2)
		size, _ := st.int(idx, 3)
		used, _ := st.int(idx, 4)
		if unit <= 0 || size <= 0 {
			continue
		}
		if used < 0 {
			used = 0
		}
		entry := model.HostStorage{
			Descr:     st.text(idx, 1),
			Kind:      "other",
			SizeBytes: uint64(size) * uint64(unit),
			UsedBytes: uint64(used) * uint64(unit),
		}
		if p, ok := st.cell(idx, 0); ok {
			if t := pduOID(p); strings.HasPrefix(t, oidHrStorageTypes) {
				if k := storageKinds[t[len(oidHrStorageTypes):]]; k != "" {
					entry.Kind = k
				}
			}
		}
		h.Storage = append(h.Storage, entry)
	}
	if h.MemoryMB == 0 {
		for _, e := range h.Storage {
			if e.Kind == "ram" && int64(e.SizeBytes>>20) > h.MemoryMB {
				h.MemoryMB = int64(e.SizeBytes >> 20) //nolint:gosec
			}
		}
	}

	if c.s.usable() {
		type cpu struct {
			index int
			load  int
		}
		var cpus []cpu
		_, werr := c.s.walk(oidHrProcessorLoad, maxProcessors, func(index string, p gosnmp.SnmpPDU) {
			n, ok := pduInt(p)
			if !ok || n < 0 || n > 100 {
				return
			}
			i, _ := lastSubID(index)
			cpus = append(cpus, cpu{i, int(n)})
		})
		if err == nil {
			err = werr
		}
		sort.Slice(cpus, func(i, j int) bool { return cpus[i].index < cpus[j].index })
		for _, cp := range cpus {
			h.CPULoad = append(h.CPULoad, cp.load)
		}
	}

	if h.MemoryMB == 0 && h.Users == 0 && h.Processes == 0 && len(h.Storage) == 0 && len(h.CPULoad) == 0 {
		return err
	}
	c.info.Host = h
	return err
}
