package model

import "time"

// SNMPv3Cred est un jeu d'identifiants SNMPv3 saisi par l'utilisateur.
type SNMPv3Cred struct {
	Label     string `json:"label,omitempty"`
	User      string `json:"user"`
	AuthProto string `json:"authProto,omitempty"` // "", "MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"
	AuthPass  string `json:"authPass,omitempty"`
	PrivProto string `json:"privProto,omitempty"` // "", "DES", "AES", "AES192", "AES256", "AES192C", "AES256C"
	PrivPass  string `json:"privPass,omitempty"`
	Context   string `json:"context,omitempty"`
}

// SNMPInfo regroupe ce qu'un agent SNMP a répondu.
type SNMPInfo struct {
	Version   string `json:"version"`             // "1", "2c" ou "3"
	Community string `json:"community,omitempty"` // communauté qui a répondu (v1/v2c)
	V3User    string `json:"v3User,omitempty"`    // utilisateur qui a répondu (v3)
	Port      int    `json:"port,omitempty"`

	SysName        string `json:"sysName,omitempty"`
	SysDescr       string `json:"sysDescr,omitempty"`
	SysObjectID    string `json:"sysObjectId,omitempty"`
	SysContact     string `json:"sysContact,omitempty"`
	SysLocation    string `json:"sysLocation,omitempty"`
	UptimeSeconds  int64  `json:"uptimeSeconds,omitempty"`
	SysServices    int    `json:"sysServices,omitempty"`    // bits de couches OSI (RFC 1213)
	EnterpriseID   int    `json:"enterpriseId,omitempty"`   // numéro d'entreprise IANA tiré de sysObjectID
	EnterpriseName string `json:"enterpriseName,omitempty"` // "Cisco", "MikroTik", "HP"...

	// ENTITY-MIB / MIB constructeur
	Model       string `json:"model,omitempty"`
	Serial      string `json:"serial,omitempty"`
	Firmware    string `json:"firmware,omitempty"`
	HardwareRev string `json:"hardwareRev,omitempty"`

	IPForwarding bool `json:"ipForwarding,omitempty"` // ipForwarding = 1 : route des paquets
	BridgePorts  int  `json:"bridgePorts,omitempty"`  // dot1dBaseNumPorts : nombre de ports de commutation

	Interfaces []SNMPInterface `json:"interfaces,omitempty"`
	Printer    *PrinterInfo    `json:"printer,omitempty"`
	UPS        *UPSInfo        `json:"ups,omitempty"`
	Host       *HostResources  `json:"host,omitempty"`
	Topology   *SNMPTopology   `json:"topology,omitempty"`

	CollectedAt time.Time `json:"collectedAt"`
	// Errors : sections dont la collecte a échoué (non bloquant), ex.
	// "interfaces: request timeout".
	Errors []string `json:"errors,omitempty"`
}

// SNMPInterface est une ligne de ifTable/ifXTable.
type SNMPInterface struct {
	Index      int      `json:"index"`
	Name       string   `json:"name,omitempty"`  // ifName
	Descr      string   `json:"descr,omitempty"` // ifDescr
	Alias      string   `json:"alias,omitempty"` // ifAlias (description saisie par l'admin)
	Type       int      `json:"type,omitempty"`  // ifType IANA
	TypeName   string   `json:"typeName,omitempty"`
	MTU        int      `json:"mtu,omitempty"`
	SpeedMbps  int64    `json:"speedMbps,omitempty"`
	MAC        string   `json:"mac,omitempty"`
	AdminUp    bool     `json:"adminUp"`
	OperUp     bool     `json:"operUp"`
	InOctets   uint64   `json:"inOctets,omitempty"`
	OutOctets  uint64   `json:"outOctets,omitempty"`
	InErrors   uint64   `json:"inErrors,omitempty"`
	OutErrors  uint64   `json:"outErrors,omitempty"`
	LastChange int64    `json:"lastChange,omitempty"` // secondes d'uptime au dernier changement d'état
	IPs        []string `json:"ips,omitempty"`        // adresses portées (ipAddrTable), au format CIDR si masque connu
	VLAN       int      `json:"vlan,omitempty"`       // PVID si connu
}

// PrinterInfo provient de Printer-MIB (RFC 3805).
type PrinterInfo struct {
	Model     string          `json:"model,omitempty"`
	Status    string          `json:"status,omitempty"` // "idle","printing","warmup","other"...
	PageCount int64           `json:"pageCount,omitempty"`
	Supplies  []PrinterSupply `json:"supplies,omitempty"`
	Alerts    []string        `json:"alerts,omitempty"`
}

// PrinterSupply est un consommable (toner, encre, tambour...).
type PrinterSupply struct {
	Name    string `json:"name"`
	Type    string `json:"type,omitempty"`  // "toner","ink","drum","waste","fuser"...
	Color   string `json:"color,omitempty"` // "black","cyan","magenta","yellow" si déductible
	Level   int64  `json:"level"`           // -3 = présent sans mesure, -2 = inconnu
	Max     int64  `json:"max"`
	Percent int    `json:"percent"` // -1 si non calculable
}

// UPSInfo provient de UPS-MIB (RFC 1628) ou des MIB constructeur courantes.
type UPSInfo struct {
	Model          string `json:"model,omitempty"`
	BatteryStatus  string `json:"batteryStatus,omitempty"` // "normal","low","depleted","unknown"
	ChargePercent  int    `json:"chargePercent,omitempty"`
	RuntimeMinutes int    `json:"runtimeMinutes,omitempty"`
	LoadPercent    int    `json:"loadPercent,omitempty"`
	OnBattery      bool   `json:"onBattery,omitempty"`
}

// HostResources provient de HOST-RESOURCES-MIB.
type HostResources struct {
	Users     int           `json:"users,omitempty"`
	Processes int           `json:"processes,omitempty"`
	MemoryMB  int64         `json:"memoryMb,omitempty"`
	CPULoad   []int         `json:"cpuLoad,omitempty"` // % par processeur
	Storage   []HostStorage `json:"storage,omitempty"`
}

// HostStorage est un volume ou une zone mémoire (hrStorageTable).
type HostStorage struct {
	Descr     string `json:"descr"`
	Kind      string `json:"kind,omitempty"` // "disk","ram","swap","other"
	SizeBytes uint64 `json:"sizeBytes"`
	UsedBytes uint64 `json:"usedBytes"`
}

// SNMPTopology regroupe les tables utiles à la cartographie.
type SNMPTopology struct {
	ARP         []ARPEntry `json:"arp,omitempty"`       // table ARP (ipNetToMedia / ipNetToPhysical)
	FDB         []FDBEntry `json:"fdb,omitempty"`       // table de commutation (BRIDGE-MIB / Q-BRIDGE-MIB)
	Neighbors   []Neighbor `json:"neighbors,omitempty"` // LLDP, CDP, MNDP...
	NDP         []ARPEntry `json:"ndp,omitempty"`       // voisins IPv6 (ipNetToPhysical), hors lien-local
	CollectedAt time.Time  `json:"collectedAt"`
	Errors      []string   `json:"errors,omitempty"` // tables illisibles (non bloquant)
}

// ARPEntry associe une IP à une MAC telle que vue par un routeur/switch.
type ARPEntry struct {
	IP      string `json:"ip"`
	MAC     string `json:"mac"`
	IfIndex int    `json:"ifIndex,omitempty"`
	IfName  string `json:"ifName,omitempty"`
}

// FDBEntry associe une MAC à un port de commutateur.
type FDBEntry struct {
	MAC     string `json:"mac"`
	VLAN    int    `json:"vlan,omitempty"`
	IfIndex int    `json:"ifIndex,omitempty"`
	IfName  string `json:"ifName,omitempty"`
}

// Neighbor est un voisin de niveau 2 annoncé par un protocole de découverte
// (LLDP, CDP, MNDP, EDP, FDP), lu en SNMP sur un équipement ou capté
// directement sur le lien.
type Neighbor struct {
	Protocol     string   `json:"protocol"`               // "lldp","cdp","mndp","edp","fdp"
	Source       string   `json:"source"`                 // "snmp" (table distante), "capture" (trame reçue), "udp"
	LocalPort    string   `json:"localPort,omitempty"`    // port local sur lequel le voisin est vu
	LocalIfIndex int      `json:"localIfIndex,omitempty"` // ifIndex correspondant si connu
	ChassisID    string   `json:"chassisId,omitempty"`    // souvent une MAC
	PortID       string   `json:"portId,omitempty"`       // port côté voisin
	PortDescr    string   `json:"portDescr,omitempty"`
	SysName      string   `json:"sysName,omitempty"`
	SysDescr     string   `json:"sysDescr,omitempty"`
	Platform     string   `json:"platform,omitempty"` // modèle / plateforme (CDP, MNDP)
	Version      string   `json:"version,omitempty"`  // version logicielle
	MgmtIPs      []string `json:"mgmtIps,omitempty"`
	MAC          string   `json:"mac,omitempty"`          // MAC du voisin si connue (AA:BB:CC:DD:EE:FF)
	Capabilities []string `json:"capabilities,omitempty"` // "router","bridge","wlan-ap","phone","station"...
	VLAN         int      `json:"vlan,omitempty"`         // VLAN natif / PVID annoncé
}
