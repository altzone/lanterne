package model

import "time"

// GatewayInfo regroupe ce qu'une passerelle laisse lire sans authentification :
// services UPnP IGD (état de la connexion Internet, redirections de ports,
// réglages exposés) et NAT-PMP / PCP.
type GatewayInfo struct {
	Source string `json:"source"` // "upnp", "nat-pmp" ou "upnp+nat-pmp"

	ExternalIP       string `json:"externalIp,omitempty"`
	ConnectionStatus string `json:"connectionStatus,omitempty"` // "Connected", "Disconnected", "Connecting"...
	ConnectionType   string `json:"connectionType,omitempty"`   // "IP_Routed", "PPPoE"...
	WANAccessType    string `json:"wanAccessType,omitempty"`    // "DSL", "Ethernet", "Cable", "POTS"...
	LinkStatus       string `json:"linkStatus,omitempty"`       // "Up", "Down"...
	UptimeSeconds    int64  `json:"uptimeSeconds,omitempty"`    // durée de la connexion Internet
	LastError        string `json:"lastError,omitempty"`        // dernière erreur de connexion, hors "ERROR_NONE"

	NATEnabled    *bool  `json:"natEnabled,omitempty"`
	UpstreamBps   int64  `json:"upstreamBps,omitempty"`   // débit montant maximal annoncé
	DownstreamBps int64  `json:"downstreamBps,omitempty"` // débit descendant maximal annoncé
	BytesSent     uint64 `json:"bytesSent,omitempty"`
	BytesReceived uint64 `json:"bytesReceived,omitempty"`

	DNSServers []string `json:"dnsServers,omitempty"`

	// Redirections de ports actives (GetGenericPortMappingEntry).
	PortMappings          []PortMapping `json:"portMappings,omitempty"`
	PortMappingsTruncated bool          `json:"portMappingsTruncated,omitempty"`
	// AllowsPortMapping : le routeur expose AddPortMapping, donc n'importe quel
	// appareil du réseau peut lui demander d'ouvrir un port vers Internet.
	AllowsPortMapping bool `json:"allowsPortMapping,omitempty"`

	// Pare-feu IPv6 (WANIPv6FirewallControl).
	FirewallEnabled       *bool `json:"firewallEnabled,omitempty"`
	InboundPinholeAllowed *bool `json:"inboundPinholeAllowed,omitempty"`

	// Services : tout ce que chaque service UPnP a accepté de dire (actions de
	// lecture sans argument), pour ne rien laisser de côté.
	Services []UPnPService `json:"services,omitempty"`

	NATPMP *NATPMPInfo `json:"natPmp,omitempty"`

	CollectedAt time.Time `json:"collectedAt"`
	Errors      []string  `json:"errors,omitempty"` // lectures qui ont échoué (non bloquant)
}

// PortMapping est une redirection de port de la passerelle vers un appareil
// du réseau local.
type PortMapping struct {
	Protocol       string `json:"protocol"` // "TCP" ou "UDP"
	ExternalPort   int    `json:"externalPort"`
	InternalClient string `json:"internalClient"`
	InternalPort   int    `json:"internalPort"`
	Description    string `json:"description,omitempty"`
	Enabled        bool   `json:"enabled"`
	RemoteHost     string `json:"remoteHost,omitempty"`   // vide = toute origine
	LeaseSeconds   int64  `json:"leaseSeconds,omitempty"` // 0 = permanente
}

// UPnPService est un service UPnP d'un équipement et les valeurs qu'il a
// retournées aux actions de lecture.
type UPnPService struct {
	Type    string      `json:"type"`              // "urn:schemas-upnp-org:service:WANIPConnection:1"
	ID      string      `json:"id,omitempty"`      // serviceId
	Device  string      `json:"device,omitempty"`  // type court de l'équipement porteur ("WANConnectionDevice")
	Actions []string    `json:"actions,omitempty"` // toutes les actions exposées (lecture et écriture)
	Values  []UPnPValue `json:"values,omitempty"`  // résultats des actions de lecture appelées
}

// UPnPValue est une valeur retournée par une action de lecture.
type UPnPValue struct {
	Action string `json:"action"` // "GetStatusInfo"
	Name   string `json:"name"`   // "NewConnectionStatus"
	Value  string `json:"value"`
	// Redacted : la passerelle a livré ici un secret (mot de passe, clé
	// Wi-Fi...) ; la valeur n'est pas conservée, Value reste vide.
	Redacted bool `json:"redacted,omitempty"`
}

// NATPMPInfo est la réponse d'une passerelle à NAT-PMP (RFC 6886).
type NATPMPInfo struct {
	ExternalIP   string `json:"externalIp,omitempty"`
	EpochSeconds int64  `json:"epochSeconds,omitempty"` // secondes depuis le démarrage du service
}
