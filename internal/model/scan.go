package model

import "time"

// Network décrit une interface réseau locale et son sous-réseau IPv4.
type Network struct {
	Name        string `json:"name"`                  // nom convivial ("Wi-Fi", "Ethernet")
	Description string `json:"description,omitempty"` // modèle de la carte
	Index       int    `json:"index"`
	Kind        string `json:"kind"` // "ethernet","wifi","virtual","vpn","other"
	MAC         string `json:"mac,omitempty"`
	IP          string `json:"ip"`
	CIDR        string `json:"cidr"` // "192.168.1.0/24"
	PrefixLen   int    `json:"prefixLen"`
	// Cible proposée pour un scan : le sous-réseau, ou seulement le /24 du
	// poste quand le sous-réseau est trop grand pour être balayé (10.0.0.0/8).
	ScanCIDR   string   `json:"scanCidr"`
	Hosts      int      `json:"hosts"` // nombre d'adresses de ScanCIDR
	Gateway    string   `json:"gateway,omitempty"`
	DNS        []string `json:"dns,omitempty"`
	DHCPServer string   `json:"dhcpServer,omitempty"`
	IsDefault  bool     `json:"isDefault,omitempty"` // porte la route par défaut
}

// Profils de scan.
const (
	ProfileQuick    = "quick"    // présence, noms, ports essentiels
	ProfileStandard = "standard" // + services, certificats, SNMP complet, topologie
	ProfileDeep     = "deep"     // + 1000 ports, audit TLS approfondi, Nmap si présent
)

// ScanRequest est la demande de scan émise par l'interface.
type ScanRequest struct {
	Targets   string `json:"targets"`             // "192.168.1.0/24, 10.0.0.1-10.0.0.50, 172.16.0.5"
	Interface string `json:"interface,omitempty"` // nom de l'interface à utiliser (facultatif)
	Profile   string `json:"profile,omitempty"`   // code Profile* ; vide = standard
}

// Phases d'un scan (ScanState.Phase).
const (
	PhaseIdle      = "idle"
	PhaseDiscovery = "discovery" // recherche des hôtes actifs
	PhaseEnrich    = "enrich"    // analyse des hôtes trouvés
	PhaseTopology  = "topology"  // tables SNMP, rattachement aux ports
	PhaseDone      = "done"
	PhaseCancelled = "cancelled"
	PhaseError     = "error"
)

// ScanState est l'état d'avancement publié à l'interface.
type ScanState struct {
	ID         string    `json:"id,omitempty"`
	Running    bool      `json:"running"`
	Phase      string    `json:"phase"`
	Profile    string    `json:"profile,omitempty"`
	Targets    string    `json:"targets,omitempty"`
	Network    string    `json:"network,omitempty"` // CIDR de rattachement pour l'historique
	Total      int       `json:"total"`             // adresses à sonder
	Probed     int       `json:"probed"`            // adresses sondées
	Found      int       `json:"found"`             // hôtes trouvés
	Analyzed   int       `json:"analyzed"`          // hôtes entièrement analysés
	Progress   float64   `json:"progress"`          // 0 à 1
	StartedAt  time.Time `json:"startedAt"`
	FinishedAt time.Time `json:"finishedAt"`
	DurationMs int64     `json:"durationMs,omitempty"`
	Error      string    `json:"error,omitempty"`
	Monitor    bool      `json:"monitor,omitempty"` // scan lancé par la surveillance
}

// Settings regroupe les réglages persistants.
type Settings struct {
	Language string `json:"language"` // "auto","fr","en"
	Theme    string `json:"theme"`    // "auto","light","dark"

	Profile     string `json:"profile"`     // profil par défaut
	CustomPorts string `json:"customPorts"` // liste de ports ajoutée à tous les profils

	PingTimeoutMs    int `json:"pingTimeoutMs"`
	ConnectTimeoutMs int `json:"connectTimeoutMs"`
	HostConcurrency  int `json:"hostConcurrency"` // hôtes analysés en parallèle

	Discovery DiscoverySettings `json:"discovery"`
	SNMP      SNMPSettings      `json:"snmp"`
	TLS       TLSSettings       `json:"tls"`
	Nmap      NmapSettings      `json:"nmap"`
	Shares    SharesSettings    `json:"shares"`
	Monitor   MonitorSettings   `json:"monitor"`

	HistoryKeep int `json:"historyKeep"` // nombre de scans conservés

	// UI : préférences d'affichage libres gérées par l'interface (colonnes,
	// largeurs, tri...).
	UI map[string]any `json:"ui,omitempty"`
}

// DiscoverySettings règle les protocoles de découverte.
type DiscoverySettings struct {
	Enabled     bool     `json:"enabled"`
	DurationSec int      `json:"durationSec"`          // fenêtre d'écoute pendant un scan
	Disabled    []string `json:"disabled,omitempty"`   // identifiants de protocoles désactivés
	UseCapture  bool     `json:"useCapture"`           // écoute LLDP/CDP si Npcap est présent
	Gateway     bool     `json:"gateway"`              // lecture UPnP IGD / NAT-PMP de la passerelle
	ExtraPorts  []int    `json:"extraPorts,omitempty"` // réservé
}

// SNMPSettings règle l'interrogation SNMP.
type SNMPSettings struct {
	Enabled     bool         `json:"enabled"`
	Communities []string     `json:"communities"`
	V3          []SNMPv3Cred `json:"v3,omitempty"`
	Port        int          `json:"port"`
	TimeoutMs   int          `json:"timeoutMs"`
	Retries     int          `json:"retries"`
	Topology    bool         `json:"topology"` // lecture des tables ARP/FDB/LLDP/CDP
}

// TLSSettings règle l'audit SSL/TLS.
type TLSSettings struct {
	Enabled    bool `json:"enabled"`
	Deep       bool `json:"deep"`       // toujours tester versions et suites une à une
	ExpiryDays int  `json:"expiryDays"` // seuil d'alerte d'expiration
}

// SharesSettings règle l'énumération des partages de fichiers.
type SharesSettings struct {
	Enabled bool `json:"enabled"`
	// UseSession : sous Windows, interroger les hôtes avec la session de
	// l'utilisateur en cours (comme le fait l'Explorateur).
	UseSession bool `json:"useSession"`
	TryGuest   bool `json:"tryGuest"`   // essayer le compte invité puis la session anonyme
	TestAccess bool `json:"testAccess"` // vérifier si le contenu de chaque partage se laisse lister
	// Compte facultatif, essayé sur chaque hôte qui expose SMB. Le mot de
	// passe est chiffré à l'enregistrement là où le système le permet.
	Domain   string `json:"domain,omitempty"`
	User     string `json:"user,omitempty"`
	Password string `json:"password,omitempty"`
}

// NmapSettings règle l'usage facultatif de Nmap.
type NmapSettings struct {
	Enabled bool   `json:"enabled"`
	Path    string `json:"path,omitempty"`
}

// MonitorSettings règle la surveillance continue.
type MonitorSettings struct {
	Enabled       bool   `json:"enabled"`
	Targets       string `json:"targets,omitempty"`
	Interface     string `json:"interface,omitempty"`
	IntervalMin   int    `json:"intervalMin"`
	NotifyNew     bool   `json:"notifyNew"`     // nouvel appareil
	NotifyGone    bool   `json:"notifyGone"`    // appareil disparu
	NotifyChanged bool   `json:"notifyChanged"` // appareil modifié

	// Réseau relevé au lancement, pour reconnaître que ce poste l'a quitté :
	// les cibles étaient sur un réseau du poste, et son routeur répondait en
	// ARP avec cette carte.
	OnLink     bool   `json:"onLink,omitempty"`
	GatewayIP  string `json:"gatewayIp,omitempty"`
	GatewayMAC string `json:"gatewayMac,omitempty"`
}

// DefaultSettings retourne les réglages d'origine.
func DefaultSettings() Settings {
	return Settings{
		Language:         "auto",
		Theme:            "auto",
		Profile:          ProfileStandard,
		PingTimeoutMs:    900,
		ConnectTimeoutMs: 1200,
		HostConcurrency:  24,
		Discovery:        DiscoverySettings{Enabled: true, DurationSec: 6, UseCapture: true, Gateway: true},
		SNMP: SNMPSettings{
			Enabled: true, Communities: []string{"public"}, Port: 161,
			TimeoutMs: 1500, Retries: 1, Topology: true,
		},
		TLS:         TLSSettings{Enabled: true, ExpiryDays: 30},
		Nmap:        NmapSettings{Enabled: true},
		Shares:      SharesSettings{Enabled: true, UseSession: true, TryGuest: true, TestAccess: true},
		Monitor:     MonitorSettings{IntervalMin: 10, NotifyNew: true},
		HistoryKeep: 50,
	}
}

// ScanSummary résume un scan enregistré dans l'historique.
type ScanSummary struct {
	ID         string         `json:"id"`
	StartedAt  time.Time      `json:"startedAt"`
	DurationMs int64          `json:"durationMs"`
	Targets    string         `json:"targets"`
	Network    string         `json:"network,omitempty"`
	Profile    string         `json:"profile,omitempty"`
	Devices    int            `json:"devices"`
	New        int            `json:"new"`
	Changed    int            `json:"changed"`
	Gone       int            `json:"gone"`
	ByType     map[string]int `json:"byType,omitempty"`
	Monitor    bool           `json:"monitor,omitempty"`
}

// Snapshot est un scan complet tel qu'enregistré.
type Snapshot struct {
	Summary ScanSummary `json:"summary"`
	Devices []Device    `json:"devices"`
}

// ScanDiff compare deux scans.
type ScanDiff struct {
	From    ScanSummary    `json:"from"`
	To      ScanSummary    `json:"to"`
	Added   []Device       `json:"added"`
	Removed []Device       `json:"removed"`
	Changed []DeviceChange `json:"changed"`
	Same    int            `json:"same"`
}

// DeviceChange décrit ce qui a changé pour un appareil entre deux scans.
type DeviceChange struct {
	Before  Device   `json:"before"`
	After   Device   `json:"after"`
	Changes []string `json:"changes"` // ex. "ip:192.168.1.12→192.168.1.40", "port+:8080", "port-:22"
}

// MonitorEvent est un événement de la surveillance continue.
type MonitorEvent struct {
	Time   time.Time `json:"time"`
	Kind   string    `json:"kind"` // "new","gone","back","changed"
	Device Device    `json:"device"`
	Detail []string  `json:"detail,omitempty"`
}

// MonitorState est l'état de la surveillance continue.
type MonitorState struct {
	Running   bool           `json:"running"`
	Targets   string         `json:"targets,omitempty"`
	LastRun   time.Time      `json:"lastRun"`
	NextRun   time.Time      `json:"nextRun"`
	Runs      int            `json:"runs"`
	Events    []MonitorEvent `json:"events,omitempty"`
	LastError string         `json:"lastError,omitempty"`
}

// Capabilities décrit ce que le poste permet (outils facultatifs).
type Capabilities struct {
	OS             string `json:"os"`
	Arch           string `json:"arch"`
	Version        string `json:"version"`
	NmapPath       string `json:"nmapPath,omitempty"`
	NmapVersion    string `json:"nmapVersion,omitempty"`
	Capture        bool   `json:"capture"` // Npcap présent
	CaptureDetail  string `json:"captureDetail,omitempty"`
	CaptureState   string `json:"captureState,omitempty"` // code discovery.Capture*
	OUIEntries     int    `json:"ouiEntries"`
	ConfigDir      string `json:"configDir,omitempty"`
	Demo           bool   `json:"demo,omitempty"` // données de démonstration
	Hostname       string `json:"hostname,omitempty"`
	ProtocolsCount int    `json:"protocolsCount,omitempty"`
	Secrets        bool   `json:"secrets"` // mots de passe chiffrés à l'enregistrement
	// Des mots de passe enregistrés n'ont pas pu être relus : ils sont
	// conservés tels quels en attendant une nouvelle saisie.
	SecretsUnreadable bool `json:"secretsUnreadable,omitempty"`
	ShareSession      bool `json:"shareSession"` // la session Windows peut servir à lister les partages
	// Fichiers de données trouvés illisibles au lancement.
	DataProblems []DataProblem `json:"dataProblems,omitempty"`
}

// DataProblem signale un fichier de données illisible au lancement. Il n'a
// pas été écrasé : il est gardé à côté, sous le même nom suivi de
// « .corrompu ».
type DataProblem struct {
	File string `json:"file"` // "settings.json", "devices.json"...
	// Restored : la version précédente a été reprise (ou l'historique
	// reconstitué) ; sinon ce fichier repart de zéro.
	Restored bool `json:"restored"`
}
