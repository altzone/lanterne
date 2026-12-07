package model

import "time"

// Protocoles de partage (Share.Protocol).
const (
	ShareSMB   = "smb"   // partages Windows / Samba / macOS (port 445)
	ShareAFP   = "afp"   // volumes Apple Filing Protocol (port 548)
	ShareADisk = "adisk" // disques Time Machine annoncés en mDNS (_adisk._tcp)
)

// Natures de partage (Share.Kind).
const (
	ShareKindDisk        = "disk"
	ShareKindPrinter     = "printer"
	ShareKindIPC         = "ipc"    // canal de communication (IPC$)
	ShareKindDevice      = "device" // périphérique de communication
	ShareKindTimeMachine = "timemachine"
)

// Façons dont la liste a été obtenue (ShareScan.Auth).
const (
	ShareAuthSession   = "session"   // session Windows de l'utilisateur en cours
	ShareAuthAccount   = "account"   // compte saisi dans les réglages
	ShareAuthGuest     = "guest"     // compte invité
	ShareAuthAnonymous = "anonymous" // session nulle, sans identité
	ShareAuthAnnounced = "announced" // annoncé par l'appareil (mDNS), sans connexion
)

// Accès constaté à un partage (Share.Access).
const (
	ShareAccessRead   = "read"   // le contenu se laisse lister
	ShareAccessDenied = "denied" // accès refusé
)

// ShareScan est le résultat de l'énumération des partages d'un hôte.
type ShareScan struct {
	Shares      []Share   `json:"shares,omitempty"`
	Auth        string    `json:"auth,omitempty"`    // code ShareAuth* de la méthode qui a abouti
	User        string    `json:"user,omitempty"`    // compte utilisé ("DOMAINE\\nom"), jamais le mot de passe
	Server      string    `json:"server,omitempty"`  // nom annoncé par le serveur (AFP, NetBIOS)
	Machine     string    `json:"machine,omitempty"` // type de machine annoncé (AFP : « Macmini9,1 », « Netatalk3.1.12 »)
	Errors      []string  `json:"errors,omitempty"`  // "smb: access_denied", "afp: login_refused"...
	CollectedAt time.Time `json:"collectedAt"`
}

// Share est un partage de fichiers ou d'imprimante.
type Share struct {
	Protocol string `json:"protocol"`          // code Share*
	Name     string `json:"name"`              // "Documents", "C$"
	Kind     string `json:"kind"`              // code ShareKind*
	Comment  string `json:"comment,omitempty"` // remarque saisie par l'administrateur
	Hidden   bool   `json:"hidden,omitempty"`  // partage administratif ou masqué (nom terminé par $)
	Access   string `json:"access,omitempty"`  // code ShareAccess* ; vide = non testé
	// Guest : le contenu se laisse lister sans identité (compte invité ou
	// session anonyme), quelle que soit la méthode qui a obtenu la liste.
	Guest bool `json:"guest,omitempty"`
}
