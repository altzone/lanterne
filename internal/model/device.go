// Package model contient toutes les structures de données partagées entre le
// moteur de scan, les sondes de protocoles et l'interface. Les balises JSON
// font partie du contrat avec le frontend : ne jamais renommer un champ
// existant, seulement en ajouter.
package model

import "time"

// Codes de type d'équipement (Device.Type).
const (
	TypeUnknown     = "unknown"
	TypeRouter      = "router"     // routeur, box, passerelle
	TypeFirewall    = "firewall"   // pare-feu / UTM
	TypeSwitch      = "switch"     // commutateur
	TypeAccessPoint = "ap"         // point d'accès Wi-Fi
	TypeComputer    = "computer"   // poste de travail, portable
	TypeServer      = "server"     // serveur
	TypeHypervisor  = "hypervisor" // ESXi, Proxmox, Hyper-V...
	TypeVM          = "vm"         // machine virtuelle / conteneur
	TypePhone       = "phone"      // smartphone
	TypeTablet      = "tablet"     // tablette
	TypePrinter     = "printer"    // imprimante, multifonction
	TypeNAS         = "nas"        // stockage réseau
	TypeCamera      = "camera"     // caméra IP, NVR
	TypeTV          = "tv"         // TV, box multimédia, Chromecast
	TypeSpeaker     = "speaker"    // enceinte connectée, ampli réseau
	TypeConsole     = "console"    // console de jeu
	TypeIoT         = "iot"        // objet connecté, domotique
	TypeVoIP        = "voip"       // téléphone IP, IPBX
	TypeUPS         = "ups"        // onduleur, PDU
	TypeIndustrial  = "industrial" // automate, équipement industriel
)

// Raisons pour lesquelles l'adresse MAC d'un appareil présent manque
// (Device.MACWhy).
const (
	// MACWhyOffLink : l'appareil n'est pas sur un réseau de ce poste. Entre
	// eux il y a un routeur ou un tunnel, que les adresses MAC ne franchissent
	// pas : aucune sonde ne peut la donner.
	MACWhyOffLink = "offlink"
	// MACWhySilent : l'appareil est sur le réseau du poste et s'est annoncé,
	// mais il ne répond pas à l'ARP et Windows ne connaît pas son adresse.
	MACWhySilent = "silent"
)

// Nature d'une adresse MAC (MACInfo.Kind).
const (
	MACUniversal = "universal" // attribuée par le constructeur (OUI IEEE)
	MACRandom    = "random"    // administrée localement : MAC privée/aléatoire (iOS, Android, Windows)
	MACVirtual   = "virtual"   // plage d'hyperviseur, de VM ou de conteneur
	MACSpecial   = "special"   // VRRP, HSRP, multicast...
)

// Statut d'un appareil par rapport à l'historique (Device.Status).
const (
	StatusNew     = "new"     // jamais vu sur ce réseau
	StatusKnown   = "known"   // déjà vu, inchangé
	StatusChanged = "changed" // déjà vu, mais IP/nom/ports différents
	StatusGone    = "gone"    // vu auparavant, absent de ce scan
)

// Device est la fiche consolidée d'un équipement, fusion de toutes les sources.
type Device struct {
	Key  string   `json:"key"`            // clé de ligne unique dans un scan (l'IP, ou "gone:<id>")
	ID   string   `json:"id"`             // clé stable : "mac:AA:BB:.." sinon "ip:1.2.3.4"
	IP   string   `json:"ip"`             // IPv4 principale
	IPv6 []string `json:"ipv6,omitempty"` // adresses IPv6 connues

	MAC string `json:"mac,omitempty"` // format AA:BB:CC:DD:EE:FF
	// MACWhy : pourquoi l'adresse MAC manque (code MACWhy*), vide si elle est connue.
	MACWhy  string   `json:"macWhy,omitempty"`
	MACInfo *MACInfo `json:"macInfo,omitempty"`

	Name   string       `json:"name,omitempty"`   // meilleur nom à afficher (calculé)
	Names  []NameRecord `json:"names,omitempty"`  // tous les noms, par source
	Vendor string       `json:"vendor,omitempty"` // constructeur (OUI ou autre source)

	Type           string   `json:"type"`                  // code Type*
	TypeConfidence int      `json:"typeConfidence"`        // 0-100
	TypeReasons    []string `json:"typeReasons,omitempty"` // indices ayant mené au type

	OS       string `json:"os,omitempty"`       // "Windows", "Linux", "iOS", "RouterOS"...
	OSDetail string `json:"osDetail,omitempty"` // version / build si connue
	Model    string `json:"model,omitempty"`
	Serial   string `json:"serial,omitempty"`
	Firmware string `json:"firmware,omitempty"`

	Online  bool     `json:"online"`
	RTTMs   float64  `json:"rttMs,omitempty"`
	TTL     int      `json:"ttl,omitempty"`
	Sources []string `json:"sources,omitempty"` // "arp","icmp","tcp","mdns","ssdp","snmp"...

	Ports []Port      `json:"ports,omitempty"`
	TLS   []TLSReport `json:"tls,omitempty"`
	Nmap  *NmapResult `json:"nmap,omitempty"`

	SNMP          *SNMPInfo         `json:"snmp,omitempty"`
	MDNS          []MDNSService     `json:"mdns,omitempty"`
	UPnP          []UPnPDevice      `json:"upnp,omitempty"`
	NetBIOS       *NetBIOSInfo      `json:"netbios,omitempty"`
	WSD           *WSDInfo          `json:"wsd,omitempty"`
	Announcements []VendorDiscovery `json:"announcements,omitempty"` // MNDP, Ubiquiti, SADP...

	// Neighbors : voisins annoncés PAR cet équipement (LLDP/CDP/MNDP), lus en
	// SNMP ou captés directement sur le lien.
	Neighbors []Neighbor `json:"neighbors,omitempty"`
	// Attachment : port de switch sur lequel cet équipement est branché.
	Attachment *SwitchPort `json:"attachment,omitempty"`

	// Gateway : état et réglages lus sur une passerelle (UPnP IGD, NAT-PMP).
	Gateway *GatewayInfo `json:"gateway,omitempty"`
	// Shares : partages de fichiers et d'imprimantes (SMB, AFP, Time Machine).
	Shares *ShareScan `json:"shares,omitempty"`

	IsGateway bool `json:"isGateway,omitempty"`
	IsSelf    bool `json:"isSelf,omitempty"` // la machine qui exécute le scan

	FirstSeen time.Time `json:"firstSeen"`
	LastSeen  time.Time `json:"lastSeen"`
	Status    string    `json:"status,omitempty"`  // code Status*
	Changes   []string  `json:"changes,omitempty"` // détail si Status == changed

	Meta *DeviceMeta `json:"meta,omitempty"` // données saisies par l'utilisateur
}

// MACInfo décrit ce qu'on peut déduire de l'adresse MAC seule.
type MACInfo struct {
	Vendor              string `json:"vendor,omitempty"`  // organisation IEEE
	Kind                string `json:"kind"`              // code MAC*
	Virtual             string `json:"virtual,omitempty"` // "VMware", "Hyper-V", "Docker"...
	LocallyAdministered bool   `json:"locallyAdministered,omitempty"`
	Note                string `json:"note,omitempty"` // ex. "Adresse de documentation"
	// Redundancy : protocole de redondance dont c'est l'adresse de routeur
	// virtuel ("VRRP", "HSRP", "HSRP v2", "GLBP"...), et son numéro de groupe.
	Redundancy string `json:"redundancy,omitempty"`
	Group      *int   `json:"group,omitempty"`
}

// NameRecord est un nom d'hôte et la source qui l'a fourni.
type NameRecord struct {
	Source string `json:"source"` // "dns","netbios","mdns","snmp","upnp","wsd","mndp","dhcp","tls","user"
	Name   string `json:"name"`
}

// DeviceMeta regroupe ce que l'utilisateur a saisi pour un appareil.
type DeviceMeta struct {
	CustomName   string   `json:"customName,omitempty"`
	Notes        string   `json:"notes,omitempty"`
	TypeOverride string   `json:"typeOverride,omitempty"`
	Tags         []string `json:"tags,omitempty"`
	Trusted      bool     `json:"trusted,omitempty"` // appareil validé par l'utilisateur
}

// SwitchPort localise un appareil sur un port de commutateur (via les tables
// de commutation lues en SNMP).
type SwitchPort struct {
	SwitchID   string `json:"switchId,omitempty"` // Device.ID du switch
	SwitchIP   string `json:"switchIp"`
	SwitchName string `json:"switchName,omitempty"`
	IfIndex    int    `json:"ifIndex"`
	IfName     string `json:"ifName,omitempty"`
	VLAN       int    `json:"vlan,omitempty"`
	MACCount   int    `json:"macCount,omitempty"` // nombre de MAC vues sur ce port (1 = port d'accès)
}

// AddSource ajoute une source de détection si elle est absente.
func (d *Device) AddSource(src string) {
	for _, s := range d.Sources {
		if s == src {
			return
		}
	}
	d.Sources = append(d.Sources, src)
}

// AddName ajoute un nom pour une source (dédoublonné, insensible à la casse).
func (d *Device) AddName(source, name string) {
	if name == "" {
		return
	}
	for _, n := range d.Names {
		if n.Source == source && equalFold(n.Name, name) {
			return
		}
	}
	d.Names = append(d.Names, NameRecord{Source: source, Name: name})
}

// HasPort indique si le port TCP donné est ouvert.
func (d *Device) HasPort(n int) bool {
	for i := range d.Ports {
		if d.Ports[i].Number == n && d.Ports[i].Proto != "udp" {
			return true
		}
	}
	return false
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
