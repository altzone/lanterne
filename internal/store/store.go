// Package store persiste les réglages, le registre des appareils connus et
// l'historique des scans dans le dossier de configuration de l'utilisateur
// (fichiers JSON, sans base de données).
package store

import (
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/safefile"
	"github.com/altzone/lanterne/internal/secret"
)

// Known est un appareil déjà rencontré.
type Known struct {
	ID        string            `json:"id"`
	Network   string            `json:"network"` // réseau où il a été vu en dernier
	FirstSeen time.Time         `json:"firstSeen"`
	LastSeen  time.Time         `json:"lastSeen"`
	Meta      *model.DeviceMeta `json:"meta,omitempty"`
	Last      *model.Device     `json:"last,omitempty"` // dernière fiche connue
}

// Store est le point d'accès unique aux données persistées.
type Store struct {
	dir string

	mu       sync.Mutex
	settings model.Settings
	known    map[string]*Known
	scans    []model.ScanSummary
	// Mots de passe enregistrés que Windows n'a pas su relire au
	// chargement : leur forme chiffrée, par compte. Ils sont réécrits tels
	// quels tant que l'utilisateur ne les a pas remplacés.
	kept map[string]string

	// problems : fichiers trouvés illisibles à l'ouverture.
	problems []model.DataProblem
}

// ErrSecretsNotSaved : les réglages sont enregistrés, mais pas les mots de
// passe, que Windows n'a pas pu chiffrer. Ils ne sont jamais écrits en clair.
var ErrSecretsNotSaved = errors.New("réglages enregistrés, sauf les mots de passe : Windows n'a pas pu les chiffrer. Ils restent utilisables jusqu'à la fermeture de Lanterne")

// DefaultDir retourne le dossier de données de l'application.
func DefaultDir() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "Lanterne")
}

// Open charge (ou crée) le dossier de données.
func Open(dir string) (*Store, error) {
	if dir == "" {
		dir = DefaultDir()
	}
	if err := os.MkdirAll(filepath.Join(dir, "scans"), 0o700); err != nil {
		return nil, err
	}
	s := &Store{dir: dir, settings: model.DefaultSettings(), known: map[string]*Known{}, kept: map[string]string{}}
	// Un fichier illisible n'empêche jamais l'application de démarrer, et
	// n'est jamais écrasé : il est mis de côté, la version précédente est
	// reprise si elle existe, et le problème est signalé (Problems).
	s.load("settings.json", func(data []byte) error {
		st := model.DefaultSettings()
		if err := json.Unmarshal(data, &st); err != nil {
			return err
		}
		s.settings = st
		return nil
	})
	s.settings = normalize(s.openSecrets(s.settings))
	s.load("devices.json", func(data []byte) error {
		var list []*Known
		if err := json.Unmarshal(data, &list); err != nil {
			return err
		}
		for _, k := range list {
			if k != nil && k.ID != "" {
				s.known[k.ID] = k
			}
		}
		return nil
	})
	index := filepath.Join("scans", "index.json")
	out := safefile.Read(filepath.Join(dir, index), func(data []byte) error {
		var scans []model.ScanSummary
		if err := json.Unmarshal(data, &scans); err != nil {
			return err
		}
		s.scans = scans
		return nil
	})
	switch out {
	case safefile.Restored:
		s.problems = append(s.problems, model.DataProblem{File: "scans/index.json", Restored: true})
	case safefile.Lost, safefile.Missing:
		// La liste des scans se reconstitue à partir des scans eux-mêmes.
		s.scans = s.rebuildIndex()
		if out == safefile.Lost {
			s.problems = append(s.problems, model.DataProblem{File: "scans/index.json", Restored: len(s.scans) > 0})
		}
		if len(s.scans) > 0 {
			_ = writeJSON(filepath.Join(dir, index), s.scans)
		}
	}
	return s, nil
}

// load lit un fichier du dossier de données et note s'il était illisible.
func (s *Store) load(name string, decode func(data []byte) error) {
	switch safefile.Read(filepath.Join(s.dir, name), decode) {
	case safefile.Restored:
		s.problems = append(s.problems, model.DataProblem{File: name, Restored: true})
	case safefile.Lost:
		s.problems = append(s.problems, model.DataProblem{File: name})
	}
}

// Problems liste les fichiers trouvés illisibles à l'ouverture.
func (s *Store) Problems() []model.DataProblem {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.DataProblem(nil), s.problems...)
}

// rebuildIndex relit le résumé de chaque scan enregistré, du plus récent au
// plus ancien. Les fichiers illisibles sont ignorés.
func (s *Store) rebuildIndex() []model.ScanSummary {
	files, _ := filepath.Glob(filepath.Join(s.dir, "scans", "*.json.gz"))
	var scans []model.ScanSummary
	for _, path := range files {
		id := strings.TrimSuffix(filepath.Base(path), ".json.gz")
		snap, err := s.LoadSnapshot(id)
		if err != nil || snap.Summary.ID != id {
			continue
		}
		scans = append(scans, snap.Summary)
	}
	sort.SliceStable(scans, func(i, j int) bool { return scans[i].StartedAt.After(scans[j].StartedAt) })
	return scans
}

// Reset efface tout ce que le dossier garde — réglages et mots de passe,
// appareils connus, historique des scans, avec leurs copies de secours — et
// repart des réglages d'origine, comme à un premier lancement. Retourne la
// première erreur rencontrée : un fichier qui n'a pas pu être effacé serait
// relu au lancement suivant.
func (s *Store) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = normalize(model.DefaultSettings())
	s.known = map[string]*Known{}
	s.scans = nil
	s.kept = map[string]string{}
	s.problems = nil

	var first error
	note := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	for _, name := range []string{"settings.json", "devices.json"} {
		note(safefile.Remove(filepath.Join(s.dir, name)))
	}
	scans := filepath.Join(s.dir, "scans")
	note(os.RemoveAll(scans))
	note(os.MkdirAll(scans, 0o700))
	return first
}

// Dir retourne le dossier de données.
func (s *Store) Dir() string { return s.dir }

// normalize remet des valeurs saines là où un réglage est absent ou absurde.
func normalize(in model.Settings) model.Settings {
	d := model.DefaultSettings()
	if in.Language == "" {
		in.Language = d.Language
	}
	if in.Theme == "" {
		in.Theme = d.Theme
	}
	switch in.Profile {
	case model.ProfileQuick, model.ProfileStandard, model.ProfileDeep:
	default:
		in.Profile = d.Profile
	}
	if in.PingTimeoutMs < 100 || in.PingTimeoutMs > 10000 {
		in.PingTimeoutMs = d.PingTimeoutMs
	}
	if in.ConnectTimeoutMs < 100 || in.ConnectTimeoutMs > 15000 {
		in.ConnectTimeoutMs = d.ConnectTimeoutMs
	}
	if in.HostConcurrency < 1 || in.HostConcurrency > 128 {
		in.HostConcurrency = d.HostConcurrency
	}
	if in.Discovery.DurationSec < 2 || in.Discovery.DurationSec > 60 {
		in.Discovery.DurationSec = d.Discovery.DurationSec
	}
	if in.SNMP.Port <= 0 || in.SNMP.Port > 65535 {
		in.SNMP.Port = d.SNMP.Port
	}
	if in.SNMP.TimeoutMs < 200 || in.SNMP.TimeoutMs > 20000 {
		in.SNMP.TimeoutMs = d.SNMP.TimeoutMs
	}
	if in.SNMP.Retries < 0 || in.SNMP.Retries > 5 {
		in.SNMP.Retries = d.SNMP.Retries
	}
	if in.TLS.ExpiryDays <= 0 {
		in.TLS.ExpiryDays = d.TLS.ExpiryDays
	}
	if in.Monitor.IntervalMin < 1 {
		in.Monitor.IntervalMin = d.Monitor.IntervalMin
	}
	if in.HistoryKeep < 1 || in.HistoryKeep > 1000 {
		in.HistoryKeep = d.HistoryKeep
	}
	var comms []string
	seen := map[string]bool{}
	for _, c := range in.SNMP.Communities {
		c = strings.TrimSpace(c)
		if c != "" && !seen[c] {
			seen[c] = true
			comms = append(comms, c)
		}
	}
	in.SNMP.Communities = comms
	return in
}

// Settings retourne les réglages courants.
func (s *Store) Settings() model.Settings {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.settings
}

// SaveSettings valide et enregistre les réglages. Si Windows ne peut pas
// chiffrer un mot de passe, tout le reste est enregistré et l'erreur est
// ErrSecretsNotSaved.
func (s *Store) SaveSettings(in model.Settings) (model.Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.settings = normalize(in)
	out, sealErr := s.sealSecrets(s.settings)
	if err := writeJSON(filepath.Join(s.dir, "settings.json"), out); err != nil {
		return s.settings, err
	}
	return s.settings, sealErr
}

// UnreadableSecrets dit si des mots de passe enregistrés n'ont pas pu être
// relus (et attendent d'être saisis de nouveau).
func (s *Store) UnreadableSecrets() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.kept) > 0
}

// Chiffrement et déchiffrement d'un secret : remplacés dans les tests pour
// simuler un Windows dont la clé du profil est indisponible.
var (
	sealSecret = secret.Seal
	openSecret = secret.Open
)

// eachSecret appelle f pour chaque mot de passe des réglages, avec une clé
// qui désigne le compte auquel il appartient. Les réglages rendus sont une
// copie : ceux reçus ne sont pas modifiés.
func eachSecret(in model.Settings, f func(key string, value *string)) model.Settings {
	f("partages\x00"+in.Shares.User, &in.Shares.Password)
	if len(in.SNMP.V3) > 0 {
		v3 := make([]model.SNMPv3Cred, len(in.SNMP.V3))
		copy(v3, in.SNMP.V3)
		for i := range v3 {
			f("snmpv3\x00"+v3[i].User+"\x00auth", &v3[i].AuthPass)
			f("snmpv3\x00"+v3[i].User+"\x00priv", &v3[i].PrivPass)
		}
		in.SNMP.V3 = v3
	}
	return in
}

// openSecrets déchiffre les mots de passe après la lecture. Celui que
// Windows ne sait pas relire (profil chargé sans sa clé, fichier copié
// d'un autre poste) est laissé vide en mémoire, et sa forme chiffrée mise
// de côté : l'effacer du fichier le perdrait pour de bon.
func (s *Store) openSecrets(in model.Settings) model.Settings {
	return eachSecret(in, func(key string, value *string) {
		plain, err := openSecret(*value)
		if err != nil {
			s.kept[key] = *value
			plain = ""
		}
		*value = plain
	})
}

// sealSecrets chiffre les mots de passe avant l'écriture. Aucun n'est
// jamais écrit en clair là où le chiffrement existe : si Windows échoue, le
// champ garde ce que le fichier contenait de chiffré, ou reste vide.
func (s *Store) sealSecrets(in model.Settings) (model.Settings, error) {
	var failed error
	current := map[string]bool{}
	out := eachSecret(in, func(key string, value *string) {
		current[key] = true
		if *value == "" {
			// Pas de nouvelle saisie : un mot de passe illisible reste en place.
			*value = s.kept[key]
			return
		}
		sealed, err := sealSecret(*value)
		if err != nil {
			failed = ErrSecretsNotSaved
			*value = s.kept[key]
			return
		}
		*value = sealed
		delete(s.kept, key)
	})
	// Compte supprimé ou renommé : son ancien mot de passe ne sert plus.
	for key := range s.kept {
		if !current[key] {
			delete(s.kept, key)
		}
	}
	return out, failed
}

// Meta retourne les données saisies par l'utilisateur pour un appareil.
func (s *Store) Meta(id string) *model.DeviceMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	if k := s.known[id]; k != nil && k.Meta != nil {
		cp := *k.Meta
		return &cp
	}
	return nil
}

// MetaOf rend ce qui a été saisi pour l'appareil d'identité id, vu à
// l'adresse ip sur ce réseau. Un appareil connu jusque-là par son adresse
// seule et dont l'adresse MAC vient d'apparaître garde son nom et ses notes :
// même règle que Reconcile, qui rattachera sa fiche à sa MAC en fin de scan.
func (s *Store) MetaOf(id, ip, network string) *model.DeviceMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.known[id]
	if k == nil && strings.HasPrefix(id, "mac:") {
		if old := s.known["ip:"+ip]; old != nil && old.Network == network {
			k = old
		}
	}
	if k != nil && k.Meta != nil {
		cp := *k.Meta
		return &cp
	}
	return nil
}

// SetMeta enregistre les données saisies pour un appareil.
func (s *Store) SetMeta(id string, meta model.DeviceMeta) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.known[id]
	if k == nil {
		k = &Known{ID: id, FirstSeen: time.Now(), LastSeen: time.Now()}
		s.known[id] = k
	}
	if meta.CustomName == "" && meta.Notes == "" && meta.TypeOverride == "" && len(meta.Tags) == 0 && !meta.Trusted {
		k.Meta = nil
	} else {
		k.Meta = &meta
	}
	return s.saveKnown()
}

// Identify attribue un identifiant à chacune des adresses qu'une même carte
// réseau porte pendant un scan. L'adresse sous laquelle l'appareil est connu
// garde « mac:<MAC> » ; à défaut c'est la plus petite adresse inconnue qui le
// prend (l'appareil a changé d'adresse, ou n'a jamais été vu). Toute autre
// adresse a sa propre identité, « mac:<MAC>@<adresse> » : un second appareil
// derrière la même MAC, ou un alias, se suit et s'annote séparément.
func (s *Store) Identify(mac string, ips []string) map[string]string {
	base := "mac:" + mac
	out := make(map[string]string, len(ips))
	s.mu.Lock()
	defer s.mu.Unlock()
	primary := ""
	if k := s.known[base]; k != nil && k.Last != nil {
		primary = k.Last.IP
	}
	taken := false
	var rest []string
	for _, ip := range ips {
		switch {
		case ip == primary:
			out[ip] = base
			taken = true
		case s.known[base+"@"+ip] != nil:
			out[ip] = base + "@" + ip
		default:
			rest = append(rest, ip)
		}
	}
	sort.Slice(rest, func(i, j int) bool { return ipLess(rest[i], rest[j]) })
	for _, ip := range rest {
		if _, done := out[ip]; done {
			continue
		}
		if !taken {
			out[ip] = base
			taken = true
			continue
		}
		out[ip] = base + "@" + ip
	}
	return out
}

func ipLess(a, b string) bool {
	x, errX := netip.ParseAddr(a)
	y, errY := netip.ParseAddr(b)
	if errX != nil || errY != nil {
		return a < b
	}
	return x.Less(y)
}

// Forget oublie un appareil (il redeviendra « nouveau » s'il réapparaît).
func (s *Store) Forget(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.known, id)
	return s.saveKnown()
}

func (s *Store) saveKnown() error {
	list := make([]*Known, 0, len(s.known))
	for _, k := range s.known {
		list = append(list, k)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].ID < list[j].ID })
	return writeJSON(filepath.Join(s.dir, "devices.json"), list)
}

// goneRetention : au-delà, un appareil absent n'est plus listé comme disparu.
const goneRetention = 30 * 24 * time.Hour

// Reconcile confronte les appareils vus pendant un scan au registre : fixe
// FirstSeen, Status et Changes de chacun, met le registre à jour, et retourne
// les appareils connus de ce réseau qui n'ont pas été revus.
func (s *Store) Reconcile(network string, startedAt time.Time, devices []*model.Device) []model.Device {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	// Premier scan d'un réseau : tout y est forcément inédit. Ce scan sert de
	// référence, rien n'y est signalé comme « nouveau ».
	baseline := true
	for _, k := range s.known {
		if k.Network == network {
			baseline = false
			break
		}
	}
	seen := map[string]bool{}
	for _, d := range devices {
		if d.ID == "" {
			continue
		}
		seen[d.ID] = true
		k := s.known[d.ID]
		// Un appareil d'abord connu par son IP seule puis par sa MAC garde
		// son ancienneté.
		if k == nil && strings.HasPrefix(d.ID, "mac:") {
			if old := s.known["ip:"+d.IP]; old != nil && old.Network == network {
				k = old
				delete(s.known, old.ID)
				k.ID = d.ID
				s.known[d.ID] = k
			}
		}
		if k == nil {
			d.Status = model.StatusNew
			if baseline {
				d.Status = model.StatusKnown
			}
			d.Changes = nil
			d.FirstSeen = now
			k = &Known{ID: d.ID, FirstSeen: now}
			s.known[d.ID] = k
		} else {
			d.FirstSeen = k.FirstSeen
			d.Changes = diffLight(k.Last, d)
			if len(d.Changes) > 0 {
				d.Status = model.StatusChanged
			} else {
				d.Status = model.StatusKnown
			}
		}
		d.LastSeen = now
		k.LastSeen = now
		k.Network = network
		cp := *d
		cp.Status, cp.Changes = "", nil
		k.Last = &cp
	}
	var gone []model.Device
	for id, k := range s.known {
		if seen[id] || k.Network != network || k.Last == nil {
			continue
		}
		if now.Sub(k.LastSeen) > goneRetention {
			continue
		}
		g := *k.Last
		g.Key = "gone:" + id
		g.Online = false
		g.Status = model.StatusGone
		g.Changes = nil
		g.FirstSeen, g.LastSeen = k.FirstSeen, k.LastSeen
		g.Meta = k.Meta
		gone = append(gone, g)
	}
	sort.Slice(gone, func(i, j int) bool { return gone[i].IP < gone[j].IP })
	_ = s.saveKnown()
	return gone
}

// diffLight compare, d'un scan à l'autre, ce qui identifie un appareil et ce
// qu'il expose durablement (partages, redirections de ports). Les ports
// ouverts n'y figurent pas : ils dépendent du profil de scan.
func diffLight(old *model.Device, cur *model.Device) []string {
	if old == nil {
		return nil
	}
	var out []string
	if old.IP != "" && cur.IP != "" && old.IP != cur.IP {
		out = append(out, "ip:"+old.IP+"→"+cur.IP)
	}
	if old.MAC != "" && cur.MAC != "" && old.MAC != cur.MAC {
		out = append(out, "mac:"+old.MAC+"→"+cur.MAC)
	}
	if old.Name != "" && cur.Name != "" && !strings.EqualFold(old.Name, cur.Name) {
		out = append(out, "name:"+old.Name+"→"+cur.Name)
	}
	// Partages : comparés seulement si les deux scans les ont listés de la
	// même façon (une autre identité ne voit pas les mêmes partages).
	if old.Shares != nil && cur.Shares != nil && old.Shares.Auth == cur.Shares.Auth {
		out = append(out, diffSet("share", shareNames(old.Shares), shareNames(cur.Shares))...)
	}
	// Passerelle : adresse publique et redirections de ports.
	if old.Gateway != nil && cur.Gateway != nil {
		if a, b := old.Gateway.ExternalIP, cur.Gateway.ExternalIP; a != "" && b != "" && a != b {
			out = append(out, "wan:"+a+"→"+b)
		}
		if !old.Gateway.PortMappingsTruncated && !cur.Gateway.PortMappingsTruncated && strings.Contains(old.Gateway.Source, "upnp") && strings.Contains(cur.Gateway.Source, "upnp") {
			out = append(out, diffSet("map", mappingNames(old.Gateway), mappingNames(cur.Gateway))...)
		}
	}
	return out
}

// --- Historique des scans ---

func (s *Store) scanPath(id string) string {
	return filepath.Join(s.dir, "scans", id+".json.gz")
}

// SaveSnapshot enregistre un scan et applique la limite de conservation.
func (s *Store) SaveSnapshot(snap model.Snapshot) error {
	if snap.Summary.ID == "" || strings.ContainsAny(snap.Summary.ID, `/\.`) {
		return errors.New("identifiant de scan invalide")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	path := s.scanPath(snap.Summary.ID)
	err := safefile.WriteFunc(path, 0o600, func(w io.Writer) error {
		zw := gzip.NewWriter(w)
		err := json.NewEncoder(zw).Encode(snap)
		if cerr := zw.Close(); err == nil {
			err = cerr
		}
		return err
	})
	if err != nil {
		return err
	}
	_ = os.Remove(path + safefile.BackupSuffix) // un scan ne se réécrit pas : pas de copie à garder
	scans := []model.ScanSummary{snap.Summary}
	for _, sc := range s.scans {
		if sc.ID != snap.Summary.ID {
			scans = append(scans, sc)
		}
	}
	var dropped []model.ScanSummary
	s.scans, dropped = pruneScans(scans, s.settings.HistoryKeep)
	for _, sc := range dropped {
		_ = os.Remove(s.scanPath(sc.ID))
	}
	return writeJSON(filepath.Join(s.dir, "scans", "index.json"), s.scans)
}

// monitorKeep : nombre de passages de la surveillance gardés dans l'historique.
const monitorKeep = 20

// pruneScans applique la limite de conservation à une liste triée du plus
// récent au plus ancien. Les passages de la surveillance, un toutes les
// quelques minutes, ont leur propre limite : ils ne chassent pas de
// l'historique les scans lancés à la main.
func pruneScans(scans []model.ScanSummary, keep int) (kept, dropped []model.ScanSummary) {
	auto := monitorKeep
	if keep < auto {
		auto = keep
	}
	manual := keep
	for _, sc := range scans {
		left := &manual
		if sc.Monitor {
			left = &auto
		}
		if *left > 0 {
			*left--
			kept = append(kept, sc)
		} else {
			dropped = append(dropped, sc)
		}
	}
	return kept, dropped
}

// Scans liste les scans enregistrés, du plus récent au plus ancien.
func (s *Store) Scans() []model.ScanSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]model.ScanSummary(nil), s.scans...)
}

// LoadSnapshot relit un scan enregistré.
func (s *Store) LoadSnapshot(id string) (model.Snapshot, error) {
	var snap model.Snapshot
	if id == "" || strings.ContainsAny(id, `/\.`) {
		return snap, errors.New("identifiant de scan invalide")
	}
	f, err := os.Open(s.scanPath(id))
	if err != nil {
		return snap, err
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		return snap, err
	}
	defer zr.Close()
	err = json.NewDecoder(zr).Decode(&snap)
	return snap, err
}

// DeleteScan supprime un scan de l'historique.
func (s *Store) DeleteScan(id string) error {
	if id == "" || strings.ContainsAny(id, `/\.`) {
		return errors.New("identifiant de scan invalide")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.scans[:0]
	for _, sc := range s.scans {
		if sc.ID != id {
			out = append(out, sc)
		}
	}
	s.scans = out
	_ = os.Remove(s.scanPath(id))
	return writeJSON(filepath.Join(s.dir, "scans", "index.json"), s.scans)
}

// Compare détaille les différences entre deux scans (from = le plus ancien).
func (s *Store) Compare(fromID, toID string) (model.ScanDiff, error) {
	var diff model.ScanDiff
	a, err := s.LoadSnapshot(fromID)
	if err != nil {
		return diff, fmt.Errorf("scan %s: %w", fromID, err)
	}
	b, err := s.LoadSnapshot(toID)
	if err != nil {
		return diff, fmt.Errorf("scan %s: %w", toID, err)
	}
	diff.From, diff.To = a.Summary, b.Summary
	diff.Added, diff.Removed, diff.Changed = []model.Device{}, []model.Device{}, []model.DeviceChange{}
	before := map[string]model.Device{}
	for _, d := range a.Devices {
		if d.Status != model.StatusGone {
			before[d.ID] = d
		}
	}
	after := map[string]bool{}
	for _, d := range b.Devices {
		if d.Status == model.StatusGone {
			continue
		}
		after[d.ID] = true
		old, ok := before[d.ID]
		if !ok {
			diff.Added = append(diff.Added, d)
			continue
		}
		if ch := DiffFull(&old, &d); len(ch) > 0 {
			diff.Changed = append(diff.Changed, model.DeviceChange{Before: old, After: d, Changes: ch})
		} else {
			diff.Same++
		}
	}
	for id, d := range before {
		if !after[id] {
			diff.Removed = append(diff.Removed, d)
		}
	}
	sort.Slice(diff.Removed, func(i, j int) bool { return diff.Removed[i].IP < diff.Removed[j].IP })
	return diff, nil
}

// DiffFull compare deux fiches en détail : diffLight, plus le type, la
// présence et les ports ouverts.
func DiffFull(old, cur *model.Device) []string {
	out := diffLight(old, cur)
	if old.Type != cur.Type && old.Type != "" && cur.Type != "" {
		out = append(out, "type:"+old.Type+"→"+cur.Type)
	}
	if old.Online != cur.Online {
		if cur.Online {
			out = append(out, "online:+")
		} else {
			out = append(out, "online:-")
		}
	}
	// Les ports ne sont comparés que si les deux scans en ont relevé.
	if len(old.Ports) > 0 && len(cur.Ports) > 0 {
		was, is := map[int]bool{}, map[int]bool{}
		for _, p := range old.Ports {
			was[p.Number] = true
		}
		for _, p := range cur.Ports {
			is[p.Number] = true
		}
		var opened, closed []int
		for p := range is {
			if !was[p] {
				opened = append(opened, p)
			}
		}
		for p := range was {
			if !is[p] {
				closed = append(closed, p)
			}
		}
		sort.Ints(opened)
		sort.Ints(closed)
		for _, p := range opened {
			out = append(out, "port+:"+strconv.Itoa(p))
		}
		for _, p := range closed {
			out = append(out, "port-:"+strconv.Itoa(p))
		}
	}
	return out
}

func shareNames(s *model.ShareScan) []string {
	var out []string
	for _, sh := range s.Shares {
		out = append(out, sh.Name)
	}
	return out
}

func mappingNames(g *model.GatewayInfo) []string {
	var out []string
	for _, pm := range g.PortMappings {
		if !pm.Enabled {
			continue
		}
		out = append(out, pm.Protocol+" "+strconv.Itoa(pm.ExternalPort)+" ⇒ "+pm.InternalClient+":"+strconv.Itoa(pm.InternalPort))
	}
	return out
}

// diffSet retourne "kind+:x" pour chaque élément apparu et "kind-:x" pour
// chaque élément disparu, triés.
func diffSet(kind string, was, is []string) []string {
	old, cur := map[string]bool{}, map[string]bool{}
	for _, v := range was {
		old[v] = true
	}
	for _, v := range is {
		cur[v] = true
	}
	var added, removed []string
	for v := range cur {
		if !old[v] {
			added = append(added, kind+"+:"+v)
		}
	}
	for v := range old {
		if !cur[v] {
			removed = append(removed, kind+"-:"+v)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return append(added, removed...)
}

// --- Fichiers ---

// writeJSON remplace un fichier d'un bloc et garde la version précédente
// (voir safefile.Write).
func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", " ")
	if err != nil {
		return err
	}
	return safefile.Write(path, b, 0o600)
}
