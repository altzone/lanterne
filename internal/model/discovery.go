package model

import "time"

// MDNSService est un service annoncé en mDNS / DNS-SD (Bonjour).
type MDNSService struct {
	Instance string            `json:"instance,omitempty"` // "Imprimante bureau"
	Type     string            `json:"type"`               // "_ipp._tcp" (sans domaine, minuscules)
	Host     string            `json:"host,omitempty"`     // "imprimante.local"
	Port     int               `json:"port,omitempty"`
	TXT      map[string]string `json:"txt,omitempty"` // clés en minuscules
}

// UPnPDevice est un équipement annoncé en SSDP, complété par sa description
// UPnP (document XML de LOCATION) quand elle est accessible.
type UPnPDevice struct {
	Location         string   `json:"location,omitempty"`
	Server           string   `json:"server,omitempty"` // en-tête SERVER
	USN              string   `json:"usn,omitempty"`
	ST               []string `json:"st,omitempty"`         // types de recherche/annonce vus
	DeviceType       string   `json:"deviceType,omitempty"` // URN, ex. urn:schemas-upnp-org:device:MediaRenderer:1
	FriendlyName     string   `json:"friendlyName,omitempty"`
	Manufacturer     string   `json:"manufacturer,omitempty"`
	ModelName        string   `json:"modelName,omitempty"`
	ModelNumber      string   `json:"modelNumber,omitempty"`
	ModelDescription string   `json:"modelDescription,omitempty"`
	SerialNumber     string   `json:"serialNumber,omitempty"`
	UDN              string   `json:"udn,omitempty"`
	PresentationURL  string   `json:"presentationUrl,omitempty"`
	Services         []string `json:"services,omitempty"` // serviceType des services exposés
}

// NetBIOSInfo est la réponse à une requête d'état de nœud NetBIOS (NBSTAT).
type NetBIOSInfo struct {
	Name             string        `json:"name,omitempty"`      // nom de machine
	Workgroup        string        `json:"workgroup,omitempty"` // groupe de travail ou domaine
	MAC              string        `json:"mac,omitempty"`       // MAC annoncée (utile hors du sous-réseau local)
	Names            []NetBIOSName `json:"names,omitempty"`
	FileServer       bool          `json:"fileServer,omitempty"`       // suffixe 0x20
	DomainController bool          `json:"domainController,omitempty"` // suffixe 0x1C
	MasterBrowser    bool          `json:"masterBrowser,omitempty"`    // suffixe 0x1D / __MSBROWSE__
}

// NetBIOSName est une entrée de la table de noms NetBIOS.
type NetBIOSName struct {
	Name   string `json:"name"`
	Suffix int    `json:"suffix"` // 0x00, 0x20, 0x1C...
	Group  bool   `json:"group,omitempty"`
}

// WSDInfo est la réponse WS-Discovery (imprimantes, caméras ONVIF, Windows).
type WSDInfo struct {
	EndpointRef  string   `json:"endpointRef,omitempty"`
	Types        []string `json:"types,omitempty"` // noms locaux : "Device", "PrintDeviceType", "NetworkVideoTransmitter"...
	Scopes       []string `json:"scopes,omitempty"`
	XAddrs       []string `json:"xAddrs,omitempty"`
	FriendlyName string   `json:"friendlyName,omitempty"`
	Manufacturer string   `json:"manufacturer,omitempty"`
	ModelName    string   `json:"modelName,omitempty"`
	Firmware     string   `json:"firmware,omitempty"`
	Serial       string   `json:"serial,omitempty"`
	// Computer et Workgroup : nom de machine et groupe de travail/domaine
	// publiés par les postes Windows (type "Computer").
	Computer  string `json:"computer,omitempty"`
	Workgroup string `json:"workgroup,omitempty"`
}

// VendorDiscovery est une annonce d'un protocole de découverte propre à un
// constructeur (MikroTik MNDP, Ubiquiti, Hikvision SADP...). Les champs
// communs sont normalisés ; le reste est dans Fields.
type VendorDiscovery struct {
	Protocol string `json:"protocol"`           // "mndp","ubnt","sadp","dahua","kasa"...
	Name     string `json:"name,omitempty"`     // identité / nom d'hôte annoncé
	Model    string `json:"model,omitempty"`    // carte / modèle
	Platform string `json:"platform,omitempty"` // "MikroTik", "UniFi"...
	Version  string `json:"version,omitempty"`  // version logicielle
	MAC      string `json:"mac,omitempty"`
	// Capabilities : rôles annoncés par l'équipement lui-même (LLDP, CDP) :
	// "router","bridge","wlan-ap","phone","station","repeater","docsis"...
	Capabilities []string          `json:"capabilities,omitempty"`
	Fields       map[string]string `json:"fields,omitempty"` // autres attributs bruts
}

// FeedItem est une ligne du flux de découverte affiché en direct : tout ce
// qui est entendu en multicast/broadcast, protocole par protocole.
type FeedItem struct {
	Time     time.Time         `json:"time"`
	Protocol string            `json:"protocol"` // "mdns","ssdp","wsd","netbios","mndp","ubnt","lldp","cdp","arp","dhcp"...
	IP       string            `json:"ip,omitempty"`
	MAC      string            `json:"mac,omitempty"`
	Summary  string            `json:"summary"` // une ligne lisible
	Detail   map[string]string `json:"detail,omitempty"`
}
