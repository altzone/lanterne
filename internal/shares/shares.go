// Package shares énumère les partages de fichiers et d'imprimantes d'un hôte :
// SMB (Windows, Samba, macOS), AFP et disques Time Machine annoncés en mDNS.
// Il ne fait que lire : rien n'est jamais écrit, créé, renommé ni supprimé sur
// un partage.
package shares

import (
	"context"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"
	"unicode"

	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'énumération.
type Options struct {
	// Compte facultatif essayé sur l'hôte.
	Domain, User, Password string
	// UseSession : sous Windows, utiliser la session de l'utilisateur en cours.
	UseSession bool
	// TryGuest : essayer le compte invité puis la session anonyme.
	TryGuest bool
	// TestAccess : vérifier si le contenu de chaque partage disque se laisse lister.
	TestAccess bool
	// AllowPublic : autoriser l'authentification auprès d'une adresse publique.
	AllowPublic bool
	// Gate, s'il est donné, limite la présentation du compte pendant un scan
	// (voir AccountGate). Commun à tous les hôtes du scan.
	Gate    *AccountGate
	Timeout time.Duration // par connexion ; 0 = 4 s
	Budget  time.Duration // durée totale par hôte ; 0 = 12 s
}

const (
	defaultTimeout = 4 * time.Second
	defaultBudget  = 12 * time.Second

	// maxShares borne le nombre de partages retenus par hôte.
	maxShares = 128
	// maxAccessTests borne le nombre de partages disque dont l'accès est testé.
	maxAccessTests = 64
	// maxNameLen et maxCommentLen bornent ce qu'un serveur peut faire afficher.
	maxNameLen    = 96
	maxCommentLen = 256
)

// Ports et ouverture de connexion : des variables pour que les tests puissent
// viser un serveur local.
var (
	smbPort = 445
	afpPort = 548

	dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, address)
	}
)

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = defaultTimeout
	}
	if o.Budget <= 0 {
		o.Budget = defaultBudget
	}
	return o
}

// SessionAvailable indique si la session de l'utilisateur en cours peut servir
// (Windows uniquement).
func SessionAvailable() bool { return sessionSupported }

// cgnat : plage partagée des opérateurs (RFC 6598), traitée comme privée.
var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// IsPrivateAddr : voir isPrivateAddr.
func IsPrivateAddr(a netip.Addr) bool { return isPrivateAddr(a) }

// UNCHost donne le nom de serveur à écrire dans un chemin UNC pour une
// adresse (une adresse IPv6 n'y figure pas telle quelle).
func UNCHost(a netip.Addr) string { return uncHost(a.Unmap()) }

// Openable dit si un partage s'ouvre comme un dossier : un partage SMB de
// fichiers. Ouvrir une imprimante partagée l'installerait sur le poste.
func Openable(s model.Share) bool {
	return s.Protocol == model.ShareSMB && (s.Kind == model.ShareKindDisk || s.Kind == model.ShareKindTimeMachine)
}

// isPrivateAddr dit si l'adresse appartient à un réseau local : RFC 1918,
// lien local, CGNAT, boucle locale (et leurs équivalents IPv6).
func isPrivateAddr(a netip.Addr) bool {
	a = a.Unmap()
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || cgnat.Contains(a)
}

// dial ouvre une connexion TCP bornée par timeout et par le contexte. La fin
// du contexte (annulation, budget épuisé) interrompt les échanges en cours.
func dial(ctx context.Context, address string, timeout time.Duration) (net.Conn, error) {
	dctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	conn, err := dialContext(dctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(expired) })
	return &ctxConn{Conn: conn, stop: stop}, nil
}

// ctxConn lie une connexion à son contexte jusqu'à sa fermeture.
type ctxConn struct {
	net.Conn
	stop func() bool
}

func (c *ctxConn) Close() error {
	c.stop()
	return c.Conn.Close()
}

// expired : échéance déjà passée, pour interrompre une lecture en cours.
var expired = time.Unix(1, 0)

// ioDeadline donne l'échéance d'un échange : timeout, sans dépasser le
// contexte ; déjà passée si le contexte est terminé.
func ioDeadline(ctx context.Context, timeout time.Duration) time.Time {
	if ctx.Err() != nil {
		return expired
	}
	d := time.Now().Add(timeout)
	if cd, ok := ctx.Deadline(); ok && cd.Before(d) {
		return cd
	}
	return d
}

// cleanText rend affichable un texte venu du réseau : caractères de contrôle
// et non imprimables retirés, blancs resserrés en une espace, longueur bornée
// à max caractères.
func cleanText(s string, max int) string {
	var b strings.Builder
	n, gap := 0, false
	for _, r := range s {
		if unicode.IsSpace(r) {
			gap = n > 0
			continue
		}
		if r == unicode.ReplacementChar || !unicode.IsPrint(r) {
			continue
		}
		if gap {
			if n+2 > max {
				break
			}
			b.WriteByte(' ')
			n++
			gap = false
		}
		if n >= max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// protoRank ordonne les protocoles dans une liste fusionnée.
func protoRank(p string) int {
	switch p {
	case model.ShareSMB:
		return 0
	case model.ShareAFP:
		return 1
	case model.ShareADisk:
		return 2
	}
	return 3
}

// sortShares trie : par protocole, partages visibles d'abord, puis par nom.
func sortShares(list []model.Share) {
	sort.SliceStable(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if ra, rb := protoRank(a.Protocol), protoRank(b.Protocol); ra != rb {
			return ra < rb
		}
		if a.Hidden != b.Hidden {
			return !a.Hidden
		}
		la, lb := strings.ToLower(a.Name), strings.ToLower(b.Name)
		if la != lb {
			return la < lb
		}
		return a.Name < b.Name
	})
}

// finishShares dédoublonne, trie et borne une liste de partages.
func finishShares(list []model.Share) []model.Share {
	seen := make(map[string]bool, len(list))
	out := make([]model.Share, 0, len(list))
	for _, s := range list {
		if s.Name == "" {
			continue
		}
		k := shareKey(s)
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	sortShares(out)
	if len(out) > maxShares {
		out = out[:maxShares]
	}
	return out
}

func shareKey(s model.Share) string {
	return strings.ToLower(s.Protocol) + "\x00" + strings.ToLower(s.Name)
}

// Merge fusionne deux résultats (src complète dst) ; l'un ou l'autre peut
// être nil. dst est modifié et retourné ; src n'est jamais modifié.
func Merge(dst, src *model.ShareScan) *model.ShareScan {
	if src == nil {
		return dst
	}
	if dst == nil {
		c := *src
		c.Shares = append([]model.Share(nil), src.Shares...)
		c.Errors = append([]string(nil), src.Errors...)
		return &c
	}

	// Partages : clé protocole + nom, sans tenir compte de la casse.
	index := make(map[string]int, len(dst.Shares))
	for i, s := range dst.Shares {
		index[shareKey(s)] = i
	}
	for _, s := range src.Shares {
		if i, ok := index[shareKey(s)]; ok {
			dst.Shares[i] = mergeShare(dst.Shares[i], s)
			continue
		}
		index[shareKey(s)] = len(dst.Shares)
		dst.Shares = append(dst.Shares, s)
	}
	sortShares(dst.Shares)

	// Authentification : la première réelle l'emporte ; « announced » ne tient
	// que si rien d'autre n'est connu. Le compte suit l'authentification.
	if realAuth(src.Auth) && !realAuth(dst.Auth) || dst.Auth == "" && src.Auth != "" {
		dst.Auth, dst.User = src.Auth, src.User
	}
	if dst.Server == "" {
		dst.Server = src.Server
	}
	if dst.Machine == "" {
		dst.Machine = src.Machine
	}

	for _, e := range src.Errors {
		if !containsString(dst.Errors, e) {
			dst.Errors = append(dst.Errors, e)
		}
	}
	if src.CollectedAt.After(dst.CollectedAt) {
		dst.CollectedAt = src.CollectedAt
	}
	return dst
}

func realAuth(a string) bool { return a != "" && a != model.ShareAuthAnnounced }

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// mergeShare réunit deux descriptions du même partage : celle qui porte un
// accès testé ou un commentaire sert de base, l'autre comble les vides.
func mergeShare(a, b model.Share) model.Share {
	score := func(s model.Share) int {
		n := 0
		if s.Access != "" {
			n += 2
		}
		if s.Comment != "" {
			n++
		}
		return n
	}
	if score(b) > score(a) {
		a, b = b, a
	}
	if a.Access == "" {
		a.Access = b.Access
	}
	if a.Comment == "" {
		a.Comment = b.Comment
	}
	if a.Kind == "" || a.Kind == model.ShareKindDisk && b.Kind == model.ShareKindTimeMachine {
		a.Kind = b.Kind
	}
	a.Hidden = a.Hidden || b.Hidden
	a.Guest = a.Guest || b.Guest
	return a
}
