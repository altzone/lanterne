package term

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/altzone/lanterne/internal/safefile"
)

// maxRecent borne la liste des connexions récentes.
const maxRecent = 12

// Recent est une connexion déjà ouverte, sans aucun secret : de quoi la
// proposer à nouveau.
type Recent struct {
	Protocol string    `json:"protocol"`
	Host     string    `json:"host"`
	Port     int       `json:"port"`
	User     string    `json:"user,omitempty"`
	Name     string    `json:"name,omitempty"`
	KeyPath  string    `json:"keyPath,omitempty"`
	Legacy   bool      `json:"legacy,omitempty"`
	Last     time.Time `json:"last"`
}

type knownKey struct {
	Type  string    `json:"type"`
	Key   string    `json:"key"` // format réseau, en base64
	Added time.Time `json:"added"`
}

type bookFile struct {
	Hosts  map[string][]knownKey `json:"hosts"`
	Recent []Recent              `json:"recent"`
}

// Book garde, dans un fichier du dossier de données, les clés d'hôte que
// l'utilisateur a approuvées et ses connexions récentes. Jamais de mot de
// passe.
type Book struct {
	path string

	mu   sync.Mutex
	data bookFile
}

// OpenBook lit le carnet ; un fichier absent ou illisible donne un carnet
// vide. Un chemin vide donne un carnet qui ne s'enregistre pas.
func OpenBook(path string) (*Book, safefile.Outcome) {
	b := &Book{path: path, data: bookFile{Hosts: map[string][]knownKey{}}}
	if path == "" {
		return b, safefile.Missing
	}
	outcome := safefile.Read(path, func(raw []byte) error {
		var f bookFile
		if err := json.Unmarshal(raw, &f); err != nil {
			return err
		}
		if f.Hosts == nil {
			f.Hosts = map[string][]knownKey{}
		}
		b.data = f
		return nil
	})
	return b, outcome
}

func (b *Book) save() error {
	if b.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(b.data, "", "  ")
	if err != nil {
		return err
	}
	return safefile.Write(b.path, raw, 0o600)
}

// Reset efface le carnet.
func (b *Book) Reset() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.data = bookFile{Hosts: map[string][]knownKey{}}
	if b.path == "" {
		return nil
	}
	return safefile.Remove(b.path)
}

// check compare la clé présentée à celles approuvées pour addr.
func (b *Book) check(addr string, key ssh.PublicKey) *HostKeyError {
	b.mu.Lock()
	known := b.data.Hosts[addr]
	b.mu.Unlock()
	wire := base64.StdEncoding.EncodeToString(key.Marshal())
	e := &HostKeyError{Host: addr, Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key), Key: wire}
	for _, k := range known {
		if k.Key == wire {
			return nil
		}
		if fp := fingerprintOf(k.Key); fp != "" {
			e.Known = append(e.Known, fp)
		}
	}
	e.Changed = len(known) > 0
	return e
}

// knownTypes : types des clés approuvées pour addr, pour les demander en
// premier à l'appareil.
func (b *Book) knownTypes(addr string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	var types []string
	for _, k := range b.data.Hosts[addr] {
		types = append(types, k.Type)
	}
	return types
}

func fingerprintOf(wire string) string {
	raw, err := base64.StdEncoding.DecodeString(wire)
	if err != nil {
		return ""
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(key)
}

// Trust approuve une clé pour addr (« hôte:port »). replace oublie d'abord
// les clés déjà connues de cet hôte : c'est la réponse à une clé qui a
// changé.
func (b *Book) Trust(addr, wire string, replace bool) error {
	raw, err := base64.StdEncoding.DecodeString(wire)
	if err != nil {
		return errors.New("clé d'hôte invalide")
	}
	key, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return errors.New("clé d'hôte invalide")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	known := b.data.Hosts[addr]
	if replace {
		known = nil
	}
	for _, k := range known {
		if k.Key == wire {
			return nil
		}
	}
	b.data.Hosts[addr] = append(known, knownKey{Type: key.Type(), Key: wire, Added: time.Now().UTC().Truncate(time.Second)})
	return b.save()
}

// Remember place une connexion en tête des connexions récentes.
func (b *Book) Remember(r Recent) error {
	r.Host = strings.TrimSpace(r.Host)
	r.Last = time.Now().UTC().Truncate(time.Second)
	b.mu.Lock()
	defer b.mu.Unlock()
	list := []Recent{r}
	for _, old := range b.data.Recent {
		if old.Protocol == r.Protocol && strings.EqualFold(old.Host, r.Host) && old.Port == r.Port && old.User == r.User {
			continue
		}
		list = append(list, old)
	}
	if len(list) > maxRecent {
		list = list[:maxRecent]
	}
	b.data.Recent = list
	return b.save()
}

// Recent retourne les connexions récentes, la dernière d'abord.
func (b *Book) Recent() []Recent {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := append([]Recent{}, b.data.Recent...)
	sort.SliceStable(out, func(i, j int) bool { return out[i].Last.After(out[j].Last) })
	return out
}

// Forget retire une connexion récente.
func (b *Book) Forget(protocol, host string, port int, user string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	kept := b.data.Recent[:0:0]
	for _, old := range b.data.Recent {
		if old.Protocol == protocol && strings.EqualFold(old.Host, host) && old.Port == port && old.User == user {
			continue
		}
		kept = append(kept, old)
	}
	b.data.Recent = kept
	return b.save()
}

// ReadKey lit une clé privée sur le disque. Les clés PuTTY (.ppk) ne sont pas
// comprises : le message le dit plutôt que d'échouer sans explication.
func ReadKey(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, errors.New("fichier de clé introuvable")
	}
	if info.IsDir() || info.Size() > 64<<10 {
		return nil, ErrKey
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.New("fichier de clé illisible")
	}
	if strings.HasPrefix(string(raw), "PuTTY-User-Key-File") {
		return nil, ErrPuTTYKey
	}
	return raw, nil
}

// ErrPuTTYKey : la clé est au format de PuTTY.
var ErrPuTTYKey = errors.New("clé au format PuTTY (.ppk) : exportez-la au format OpenSSH avec PuTTYgen")
