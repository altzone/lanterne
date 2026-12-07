package model

import "time"

// Port décrit un port ouvert et le service identifié derrière.
type Port struct {
	Number  int               `json:"port"`
	Proto   string            `json:"proto"`             // "tcp" ou "udp"
	Service string            `json:"service,omitempty"` // nom court : http, https, ssh, smb, rdp...
	Product string            `json:"product,omitempty"` // "OpenSSH", "nginx", "Microsoft IIS"...
	Version string            `json:"version,omitempty"`
	Banner  string            `json:"banner,omitempty"` // première ligne brute, tronquée
	TLS     bool              `json:"tls,omitempty"`    // le service parle TLS (direct ou STARTTLS)
	HTTP    *HTTPInfo         `json:"http,omitempty"`
	Extra   map[string]string `json:"extra,omitempty"` // ex. smb.os, smb.domain, ssh.hostkey, rdp.nla
}

// HTTPInfo résume la réponse d'un service web.
type HTTPInfo struct {
	Status    int    `json:"status,omitempty"`
	Title     string `json:"title,omitempty"`
	Server    string `json:"server,omitempty"`    // en-tête Server
	PoweredBy string `json:"poweredBy,omitempty"` // en-tête X-Powered-By
	Location  string `json:"location,omitempty"`  // redirection
	AuthRealm string `json:"authRealm,omitempty"` // WWW-Authenticate
	Generator string `json:"generator,omitempty"` // <meta name="generator">
}

// Sévérité d'un constat TLS (TLSIssue.Severity).
const (
	SeverityCritical = "critical"
	SeverityWarning  = "warning"
	SeverityInfo     = "info"
)

// TLSReport est le résultat de l'audit SSL/TLS d'un port.
type TLSReport struct {
	Port       int    `json:"port"`
	StartTLS   string `json:"startTls,omitempty"`   // "smtp","imap","pop3","ftp","rdp","ldap","postgres" ou vide (TLS direct)
	ServerName string `json:"serverName,omitempty"` // SNI utilisé

	// Versions : prise en charge de chaque version de protocole, de la plus
	// ancienne à la plus récente ("SSL 2.0" ... "TLS 1.3"). Vide si l'audit
	// approfondi n'a pas été fait.
	Versions []TLSVersion `json:"versions,omitempty"`

	NegotiatedVersion string   `json:"negotiatedVersion,omitempty"` // meilleure version négociée
	NegotiatedCipher  string   `json:"negotiatedCipher,omitempty"`
	ALPN              string   `json:"alpn,omitempty"`
	WeakCiphers       []string `json:"weakCiphers,omitempty"` // suites faibles acceptées

	Cert  *CertInfo  `json:"cert,omitempty"`  // certificat feuille
	Chain []CertInfo `json:"chain,omitempty"` // intermédiaires/racine présentés

	Trusted     bool     `json:"trusted"`              // chaîne validée par le magasin système
	TrustError  string   `json:"trustError,omitempty"` // raison si non validée
	HostnameOK  bool     `json:"hostnameOk"`           // un des noms testés correspond au certificat
	NamesTested []string `json:"namesTested,omitempty"`

	Issues []TLSIssue `json:"issues,omitempty"`
	Grade  string     `json:"grade,omitempty"` // "A" (sain) à "F" (critique)

	Deep      bool      `json:"deep,omitempty"` // versions et suites testées une à une
	CheckedAt time.Time `json:"checkedAt"`
	Error     string    `json:"error,omitempty"` // échec de la poignée de main
}

// TLSVersion indique si une version de protocole est acceptée par le serveur.
type TLSVersion struct {
	Name      string `json:"name"` // "SSL 3.0", "TLS 1.0", "TLS 1.2"...
	Supported bool   `json:"supported"`
	Tested    bool   `json:"tested"` // false si le test n'a pas pu être fait
}

// CertInfo décrit un certificat X.509.
type CertInfo struct {
	Subject    string    `json:"subject"`
	CommonName string    `json:"commonName,omitempty"`
	Issuer     string    `json:"issuer"`
	IssuerCN   string    `json:"issuerCn,omitempty"`
	SANs       []string  `json:"sans,omitempty"` // noms DNS et adresses IP
	NotBefore  time.Time `json:"notBefore"`
	NotAfter   time.Time `json:"notAfter"`
	DaysLeft   int       `json:"daysLeft"` // négatif si expiré
	Expired    bool      `json:"expired,omitempty"`
	NotYet     bool      `json:"notYet,omitempty"` // pas encore valide
	SelfSigned bool      `json:"selfSigned,omitempty"`
	IsCA       bool      `json:"isCa,omitempty"`
	SigAlg     string    `json:"sigAlg,omitempty"`  // "SHA256-RSA"...
	KeyType    string    `json:"keyType,omitempty"` // "RSA","ECDSA","Ed25519"
	KeyBits    int       `json:"keyBits,omitempty"`
	Serial     string    `json:"serial,omitempty"`
	SHA256     string    `json:"sha256,omitempty"` // empreinte hexadécimale
	SHA1       string    `json:"sha1,omitempty"`
}

// TLSIssue est un constat de l'audit. Code est stable et traduit côté
// interface ; Detail porte la valeur concrète (date, nom, suite...).
type TLSIssue struct {
	Severity string `json:"severity"` // code Severity*
	Code     string `json:"code"`     // ex. "cert_expired", "self_signed", "tls10_enabled"
	Detail   string `json:"detail,omitempty"`
}

// NmapResult est le résultat d'une analyse Nmap optionnelle sur un hôte.
type NmapResult struct {
	Version    string    `json:"version,omitempty"` // version de Nmap utilisée
	OSName     string    `json:"osName,omitempty"`  // meilleure correspondance
	OSAccuracy int       `json:"osAccuracy,omitempty"`
	OSFamily   string    `json:"osFamily,omitempty"`
	OSMatches  []string  `json:"osMatches,omitempty"`
	DeviceType string    `json:"deviceType,omitempty"` // "general purpose", "router"...
	Ports      []Port    `json:"ports,omitempty"`
	RanAt      time.Time `json:"ranAt"`
	Error      string    `json:"error,omitempty"`
}
