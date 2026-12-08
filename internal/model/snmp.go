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
	Routing    *SNMPRouting    `json:"routing,omitempty"`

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

// SNMPRouting rassemble ce qu'un routeur dit de son routage : protocoles
// actifs, voisins, groupes de redondance et table de routage. Les états sont
// donnés dans les termes des protocoles (Full, Established, Master…), que
// l'interface affiche tels quels.
type SNMPRouting struct {
	OSPF *OSPFInfo `json:"ospf,omitempty"`
	BGP  *BGPInfo  `json:"bgp,omitempty"`
	// Redundancy : groupes VRRP et HSRP auxquels le routeur participe.
	Redundancy []FHRPGroup `json:"redundancy,omitempty"`
	Routes     []SNMPRoute `json:"routes,omitempty"`
	// RoutesTruncated : la table de routage est plus longue que ce qui a été lu.
	RoutesTruncated bool `json:"routesTruncated,omitempty"`
}

// OSPFInfo décrit le processus OSPF (OSPF-MIB, RFC 4750).
type OSPFInfo struct {
	RouterID   string          `json:"routerId,omitempty"`
	Enabled    bool            `json:"enabled"`
	AreaBorder bool            `json:"areaBorder,omitempty"` // ABR
	ASBorder   bool            `json:"asBorder,omitempty"`   // ASBR
	Areas      []OSPFArea      `json:"areas,omitempty"`
	Interfaces []OSPFInterface `json:"interfaces,omitempty"`
	Neighbors  []OSPFNeighbor  `json:"neighbors,omitempty"`
}

// OSPFArea est une aire OSPF.
type OSPFArea struct {
	ID       string `json:"id"`
	Kind     string `json:"kind,omitempty"` // normal, stub, nssa
	SPFRuns  uint64 `json:"spfRuns,omitempty"`
	LSACount uint64 `json:"lsaCount,omitempty"`
}

// OSPFInterface est une interface où OSPF tourne.
type OSPFInterface struct {
	IP            string `json:"ip,omitempty"`
	IfIndex       int    `json:"ifIndex,omitempty"` // interface sans adresse
	Area          string `json:"area,omitempty"`
	Kind          string `json:"kind,omitempty"`  // broadcast, nbma, point-to-point, point-to-multipoint
	State         string `json:"state,omitempty"` // Down, Loopback, Waiting, Point-to-Point, DR, BDR, DROther
	Cost          int    `json:"cost,omitempty"`
	Priority      int    `json:"priority,omitempty"`
	HelloSeconds  int    `json:"helloSeconds,omitempty"`
	DeadSeconds   int    `json:"deadSeconds,omitempty"`
	DesignatedIP  string `json:"designatedIp,omitempty"`
	BackupIP      string `json:"backupIp,omitempty"`
	AdminDisabled bool   `json:"adminDisabled,omitempty"`
}

// OSPFNeighbor est un voisin OSPF.
type OSPFNeighbor struct {
	IP       string `json:"ip"`
	RouterID string `json:"routerId,omitempty"`
	State    string `json:"state,omitempty"` // Down, Attempt, Init, 2-Way, ExStart, Exchange, Loading, Full
	Priority int    `json:"priority,omitempty"`
	Events   uint64 `json:"events,omitempty"`
}

// BGPInfo décrit le processus BGP (BGP4-MIB, RFC 4273).
type BGPInfo struct {
	LocalAS  uint64    `json:"localAs,omitempty"`
	RouterID string    `json:"routerId,omitempty"`
	Peers    []BGPPeer `json:"peers,omitempty"`
}

// BGPPeer est un pair BGP.
type BGPPeer struct {
	IP                 string `json:"ip"`
	RemoteAS           uint64 `json:"remoteAs,omitempty"`
	RouterID           string `json:"routerId,omitempty"`
	State              string `json:"state,omitempty"` // Idle, Connect, Active, OpenSent, OpenConfirm, Established
	AdminDown          bool   `json:"adminDown,omitempty"`
	EstablishedSeconds int64  `json:"establishedSeconds,omitempty"`
	InUpdates          uint64 `json:"inUpdates,omitempty"`
	OutUpdates         uint64 `json:"outUpdates,omitempty"`
	LocalIP            string `json:"localIp,omitempty"`
}

// FHRPGroup est un groupe de redondance de passerelle vu du routeur.
type FHRPGroup struct {
	Protocol   string   `json:"protocol"` // VRRP, VRRPv3, HSRP
	Group      int      `json:"group"`
	IfIndex    int      `json:"ifIndex,omitempty"`
	IfName     string   `json:"ifName,omitempty"`
	State      string   `json:"state,omitempty"` // Master/Backup/Initialize ; Active/Standby/Speak/Listen/Learn/Initial
	Priority   int      `json:"priority,omitempty"`
	Preempt    bool     `json:"preempt,omitempty"`
	VirtualIPs []string `json:"virtualIps,omitempty"`
	VirtualMAC string   `json:"virtualMac,omitempty"`
	// MasterIP : routeur qui tient l'adresse (maître VRRP, actif HSRP).
	MasterIP string `json:"masterIp,omitempty"`
	// StandbyIP : routeur de secours désigné (HSRP).
	StandbyIP     string `json:"standbyIp,omitempty"`
	UptimeSeconds int64  `json:"uptimeSeconds,omitempty"`
}

// SNMPRoute est une ligne de la table de routage IPv4.
type SNMPRoute struct {
	Dest    string `json:"dest"` // préfixe, « 0.0.0.0/0 » pour la route par défaut
	NextHop string `json:"nextHop,omitempty"`
	IfIndex int    `json:"ifIndex,omitempty"`
	IfName  string `json:"ifName,omitempty"`
	// Proto : origine de la route — local, static, rip, ospf, bgp, isis,
	// eigrp, igrp, icmp, egp, other.
	Proto string `json:"proto,omitempty"`
	// Kind : local (réseau directement connecté), remote, reject, blackhole.
	Kind       string `json:"kind,omitempty"`
	Metric     int    `json:"metric,omitempty"`
	AgeSeconds int64  `json:"ageSeconds,omitempty"`
}
