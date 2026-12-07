package store

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/safefile"
	"github.com/altzone/lanterne/internal/secret"
)

func open(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func dev(id, ip string) *model.Device {
	return &model.Device{ID: id, Key: ip, IP: ip, Online: true}
}

func TestReconcileBaselineThenNew(t *testing.T) {
	s := open(t)
	const net = "192.168.1.0/24"

	// Premier scan d'un réseau : il sert de référence, rien n'est « nouveau ».
	first := []*model.Device{dev("mac:AA", "192.168.1.10"), dev("mac:BB", "192.168.1.11")}
	if gone := s.Reconcile(net, time.Now(), first); len(gone) != 0 {
		t.Fatalf("aucun disparu attendu au premier scan, reçu %d", len(gone))
	}
	for _, d := range first {
		if d.Status != model.StatusKnown {
			t.Errorf("%s : statut %q au premier scan, attendu %q", d.IP, d.Status, model.StatusKnown)
		}
		if d.FirstSeen.IsZero() || d.LastSeen.IsZero() {
			t.Errorf("%s : dates non renseignées", d.IP)
		}
	}

	// Deuxième scan : un inconnu apparaît, un connu manque, un connu change d'IP.
	second := []*model.Device{dev("mac:AA", "192.168.1.50"), dev("mac:CC", "192.168.1.12")}
	gone := s.Reconcile(net, time.Now(), second)
	if second[0].Status != model.StatusChanged || len(second[0].Changes) != 1 || !strings.HasPrefix(second[0].Changes[0], "ip:192.168.1.10") {
		t.Errorf("changement d'IP non relevé : %q %v", second[0].Status, second[0].Changes)
	}
	if second[1].Status != model.StatusNew {
		t.Errorf("appareil inédit : statut %q, attendu %q", second[1].Status, model.StatusNew)
	}
	if len(gone) != 1 || gone[0].ID != "mac:BB" || gone[0].Status != model.StatusGone || gone[0].Online {
		t.Fatalf("disparu attendu : mac:BB hors ligne, reçu %+v", gone)
	}

	// Un autre réseau repart d'une référence vierge.
	other := []*model.Device{dev("mac:DD", "10.0.0.5")}
	if gone := s.Reconcile("10.0.0.0/24", time.Now(), other); len(gone) != 0 {
		t.Errorf("les appareils d'un autre réseau ne sont pas des disparus : %+v", gone)
	}
	if other[0].Status != model.StatusKnown {
		t.Errorf("premier scan d'un second réseau : statut %q", other[0].Status)
	}
}

func TestReconcileKeepsSeniorityWhenMACAppears(t *testing.T) {
	s := open(t)
	const net = "192.168.1.0/24"
	first := []*model.Device{dev("ip:192.168.1.10", "192.168.1.10")}
	s.Reconcile(net, time.Now(), first)
	seen := first[0].FirstSeen

	second := []*model.Device{dev("mac:AA", "192.168.1.10")}
	s.Reconcile(net, time.Now(), second)
	if second[0].Status == model.StatusNew {
		t.Error("un appareil déjà connu par son IP ne doit pas redevenir nouveau quand sa MAC apparaît")
	}
	if !second[0].FirstSeen.Equal(seen) {
		t.Errorf("ancienneté perdue : %v devient %v", seen, second[0].FirstSeen)
	}
}

func TestDiffFull(t *testing.T) {
	old := &model.Device{
		IP: "192.168.1.1", Type: "router", Online: true,
		Ports:  []model.Port{{Number: 22}, {Number: 80}},
		Shares: &model.ShareScan{Shares: []model.Share{{Name: "public"}, {Name: "video"}}},
		Gateway: &model.GatewayInfo{Source: "upnp", ExternalIP: "198.51.100.7", PortMappings: []model.PortMapping{
			{Protocol: "TCP", ExternalPort: 443, InternalClient: "192.168.1.8", InternalPort: 443, Enabled: true},
			{Protocol: "TCP", ExternalPort: 8080, InternalClient: "192.168.1.9", InternalPort: 80},
		}},
	}
	cur := &model.Device{
		IP: "192.168.1.1", Type: "router", Online: true,
		Ports:  []model.Port{{Number: 80}, {Number: 8291}},
		Shares: &model.ShareScan{Shares: []model.Share{{Name: "public"}, {Name: "photo"}}},
		Gateway: &model.GatewayInfo{Source: "upnp+nat-pmp", ExternalIP: "198.51.100.9", PortMappings: []model.PortMapping{
			{Protocol: "UDP", ExternalPort: 51820, InternalClient: "192.168.1.8", InternalPort: 51820, Enabled: true},
		}},
	}
	got := DiffFull(old, cur)
	want := []string{
		"share+:photo", "share-:video",
		"wan:198.51.100.7→198.51.100.9",
		"map+:UDP 51820 ⇒ 192.168.1.8:51820", "map-:TCP 443 ⇒ 192.168.1.8:443",
		"port+:8291", "port-:22",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("DiffFull :\n reçu    %q\n attendu %q", got, want)
	}

	// Une liste obtenue sous une autre identité n'est pas comparable.
	cur.Shares.Auth = "guest"
	for _, c := range DiffFull(old, cur) {
		if strings.HasPrefix(c, "share") {
			t.Errorf("partages comparés malgré une identité différente : %q", c)
		}
	}

	// Sans relevé des deux côtés, rien n'est conclu.
	cur.Shares, cur.Gateway, cur.Ports = nil, nil, nil
	if got := DiffFull(old, cur); len(got) != 0 {
		t.Errorf("un relevé manquant ne vaut pas disparition : %q", got)
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	in := s.Settings()
	in.Shares.User, in.Shares.Password = "scan", "s3cret é"
	in.SNMP.Communities = []string{" public ", "public", "", "prive"}
	in.SNMP.V3 = []model.SNMPv3Cred{{User: "admin", AuthProto: "SHA", AuthPass: "auth-pass", PrivProto: "AES", PrivPass: "priv-pass"}}
	in.HostConcurrency = 100000
	saved, err := s.SaveSettings(in)
	if err != nil {
		t.Fatal(err)
	}
	if saved.HostConcurrency != model.DefaultSettings().HostConcurrency {
		t.Errorf("valeur absurde non corrigée : %d", saved.HostConcurrency)
	}
	if !reflect.DeepEqual(saved.SNMP.Communities, []string{"public", "prive"}) {
		t.Errorf("communautés non nettoyées : %q", saved.SNMP.Communities)
	}
	// Ce que l'appelant a passé n'est pas modifié par le chiffrement.
	if in.SNMP.V3[0].AuthPass != "auth-pass" {
		t.Error("SaveSettings a modifié les réglages de l'appelant")
	}

	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := again.Settings()
	if got.Shares.Password != "s3cret é" || got.SNMP.V3[0].AuthPass != "auth-pass" || got.SNMP.V3[0].PrivPass != "priv-pass" {
		t.Errorf("mots de passe non relus : %+v %+v", got.Shares, got.SNMP.V3)
	}
}

func TestOpenSurvivesCorruptFiles(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"settings.json", "devices.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("{pas du json"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("un fichier corrompu ne doit pas empêcher le démarrage : %v", err)
	}
	if !reflect.DeepEqual(s.Settings(), normalize(model.DefaultSettings())) {
		t.Error("réglages par défaut attendus après un fichier illisible")
	}
	// Les fichiers illisibles sont signalés et gardés à côté : la première
	// écriture ne les écrase pas.
	want := []model.DataProblem{{File: "settings.json"}, {File: "devices.json"}}
	if got := s.Problems(); !reflect.DeepEqual(got, want) {
		t.Errorf("problèmes signalés : %+v", got)
	}
	if _, err := s.SaveSettings(s.Settings()); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"settings.json", "devices.json"} {
		kept, err := os.ReadFile(filepath.Join(dir, name+safefile.CorruptSuffix))
		if err != nil || string(kept) != "{pas du json" {
			t.Errorf("%s : l'original n'a pas été gardé (%v, %q)", name, err, kept)
		}
	}
}

// Un fichier tronqué par une coupure de courant : la version précédente est
// reprise, rien de ce que l'utilisateur avait saisi avant n'est perdu.
func TestOpenRestoresPreviousVersion(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Problems()) != 0 {
		t.Fatalf("premier lancement : %+v", s.Problems())
	}
	if err := s.SetMeta("mac:AA", model.DeviceMeta{CustomName: "Imprimante"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMeta("mac:BB", model.DeviceMeta{CustomName: "Routeur"}); err != nil {
		t.Fatal(err)
	}
	settings := s.Settings()
	settings.Language = "en"
	if _, err := s.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	settings.Theme = "dark"
	if _, err := s.SaveSettings(settings); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"settings.json", "devices.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o600); err != nil { // fichier vidé
			t.Fatal(err)
		}
	}

	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	want := []model.DataProblem{{File: "settings.json", Restored: true}, {File: "devices.json", Restored: true}}
	if got := s.Problems(); !reflect.DeepEqual(got, want) {
		t.Errorf("problèmes signalés : %+v", got)
	}
	if got := s.Settings().Language; got != "en" {
		t.Errorf("langue %q : les réglages précédents n'ont pas été repris", got)
	}
	if m := s.Meta("mac:AA"); m == nil || m.CustomName != "Imprimante" {
		t.Errorf("nom donné à l'appareil perdu : %+v", m)
	}
}

// La liste des scans se reconstitue à partir des scans enregistrés.
func TestIndexIsRebuiltFromScans(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	one := []model.Device{{Key: "192.168.1.10", IP: "192.168.1.10"}}
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i, id := range []string{"ancien", "milieu", "recent"} {
		sum := model.ScanSummary{ID: id, StartedAt: base.Add(time.Duration(i) * time.Hour), Devices: 1}
		if err := s.SaveSnapshot(model.Snapshot{Summary: sum, Devices: one}); err != nil {
			t.Fatal(err)
		}
	}
	index := filepath.Join(dir, "scans", "index.json")
	ids := func(s *Store) string {
		var out []string
		for _, sc := range s.Scans() {
			out = append(out, sc.ID)
		}
		return strings.Join(out, " ")
	}

	// Liste supprimée : reconstituée sans rien signaler.
	for _, f := range []string{index, index + safefile.BackupSuffix} {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	// Un fichier de scan abîmé est ignoré.
	if err := os.WriteFile(filepath.Join(dir, "scans", "abime.json.gz"), []byte("pas du gzip"), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(s); got != "recent milieu ancien" {
		t.Errorf("liste reconstituée : %q", got)
	}
	if len(s.Problems()) != 0 {
		t.Errorf("liste supprimée : %+v", s.Problems())
	}

	// Liste illisible, sans version précédente : reconstituée et signalée.
	_ = os.Remove(index + safefile.BackupSuffix)
	if err := os.WriteFile(index, []byte("["), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := ids(s); got != "recent milieu ancien" {
		t.Errorf("liste reconstituée : %q", got)
	}
	want := []model.DataProblem{{File: "scans/index.json", Restored: true}}
	if got := s.Problems(); !reflect.DeepEqual(got, want) {
		t.Errorf("problèmes signalés : %+v", got)
	}
}

// fakeDPAPI remplace le chiffrement de Windows : « chiffrer » retourne le
// texte à l'envers, précédé de « dpapi: », et chaque sens peut tomber en
// panne, comme quand la clé du profil est indisponible.
type fakeDPAPI struct{ sealFails, openFails bool }

func (f *fakeDPAPI) install(t *testing.T) {
	t.Helper()
	prevSeal, prevOpen := sealSecret, openSecret
	t.Cleanup(func() { sealSecret, openSecret = prevSeal, prevOpen })
	reverse := func(s string) string {
		r := []rune(s)
		for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
			r[i], r[j] = r[j], r[i]
		}
		return string(r)
	}
	sealSecret = func(plain string) (string, error) {
		if plain == "" {
			return "", nil
		}
		if f.sealFails {
			return "", errors.New("clé indisponible")
		}
		return "dpapi:" + reverse(plain), nil
	}
	openSecret = func(stored string) (string, error) {
		if !strings.HasPrefix(stored, "dpapi:") {
			return stored, nil
		}
		if f.openFails {
			return "", secret.ErrUnreadable
		}
		return reverse(strings.TrimPrefix(stored, "dpapi:")), nil
	}
}

func settingsFile(t *testing.T, dir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// Si Windows ne peut pas chiffrer, le mot de passe n'est pas écrit du tout —
// surtout pas en clair — et le reste des réglages est enregistré quand même.
func TestSecretsNeverWrittenInClear(t *testing.T) {
	dpapi := &fakeDPAPI{sealFails: true}
	dpapi.install(t)
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	in := s.Settings()
	in.Shares.User, in.Shares.Password = "scan", "MotDePasseTresSecret"
	in.SNMP.V3 = []model.SNMPv3Cred{{User: "admin", AuthPass: "AuthTresSecret", PrivPass: "PrivTresSecret"}}
	in.HistoryKeep = 77
	saved, err := s.SaveSettings(in)
	if !errors.Is(err, ErrSecretsNotSaved) {
		t.Fatalf("erreur attendue : ErrSecretsNotSaved, reçu %v", err)
	}
	file := settingsFile(t, dir)
	for _, clear := range []string{"MotDePasseTresSecret", "AuthTresSecret", "PrivTresSecret"} {
		if strings.Contains(file, clear) {
			t.Errorf("%q est écrit en clair dans settings.json", clear)
		}
	}
	if !strings.Contains(file, `"historyKeep": 77`) && !strings.Contains(file, `"historyKeep":77`) {
		t.Errorf("le reste des réglages n'a pas été enregistré :\n%s", file)
	}
	// Pour la session en cours, le mot de passe saisi reste utilisable.
	if saved.Shares.Password != "MotDePasseTresSecret" || s.Settings().SNMP.V3[0].AuthPass != "AuthTresSecret" {
		t.Error("le mot de passe saisi est perdu pour la session")
	}

	// Le chiffrement revient : l'enregistrement suivant écrit les secrets.
	dpapi.sealFails = false
	if _, err := s.SaveSettings(s.Settings()); err != nil {
		t.Fatal(err)
	}
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := again.Settings(); got.Shares.Password != "MotDePasseTresSecret" || got.SNMP.V3[0].PrivPass != "PrivTresSecret" {
		t.Errorf("secrets non relus après le retour du chiffrement : %+v", got.Shares)
	}
}

// Un mot de passe que Windows ne sait pas relire au démarrage (profil
// chargé sans sa clé) n'est pas remplacé par du vide au premier
// enregistrement : il attend dans le fichier, et se relit quand la clé
// revient.
func TestUnreadableSecretIsKept(t *testing.T) {
	dpapi := &fakeDPAPI{}
	dpapi.install(t)
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	in := s.Settings()
	in.Shares.User, in.Shares.Password = "scan", "partage"
	in.SNMP.V3 = []model.SNMPv3Cred{
		{User: "admin", AuthPass: "auth-admin", PrivPass: "priv-admin"},
		{User: "lecteur", AuthPass: "auth-lecteur"},
	}
	if _, err := s.SaveSettings(in); err != nil {
		t.Fatal(err)
	}
	if s.UnreadableSecrets() {
		t.Error("secrets signalés illisibles alors que tout va bien")
	}

	// Session sans la clé : rien n'est lisible.
	dpapi.openFails = true
	broken, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := broken.Settings()
	if got.Shares.Password != "" || got.SNMP.V3[0].AuthPass != "" {
		t.Errorf("un secret illisible doit être vide en mémoire : %+v", got.Shares)
	}
	if !broken.UnreadableSecrets() {
		t.Error("secrets illisibles non signalés")
	}
	// L'utilisateur change un autre réglage, ressaisit un seul mot de passe
	// et supprime un compte SNMP.
	got.HistoryKeep = 42
	got.SNMP.V3 = got.SNMP.V3[:1]
	got.SNMP.V3[0].PrivPass = "nouveau-priv"
	if _, err := broken.SaveSettings(got); err != nil {
		t.Fatal(err)
	}
	file := settingsFile(t, dir)
	if strings.Contains(file, "lecteur") {
		t.Error("le compte supprimé est encore dans le fichier")
	}
	if !broken.UnreadableSecrets() {
		t.Error("il reste des secrets illisibles : le signalement doit rester")
	}

	// La clé revient : les anciens mots de passe sont toujours là, le
	// nouveau a remplacé celui qu'il devait remplacer.
	dpapi.openFails = false
	healed, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	final := healed.Settings()
	if final.Shares.Password != "partage" {
		t.Errorf("mot de passe des partages perdu : %q", final.Shares.Password)
	}
	if len(final.SNMP.V3) != 1 || final.SNMP.V3[0].AuthPass != "auth-admin" || final.SNMP.V3[0].PrivPass != "nouveau-priv" {
		t.Errorf("secrets SNMPv3 : %+v", final.SNMP.V3)
	}
	if final.HistoryKeep != 42 {
		t.Errorf("réglage modifié perdu : %d", final.HistoryKeep)
	}
	if healed.UnreadableSecrets() {
		t.Error("secrets signalés illisibles alors que la clé est revenue")
	}
}

// Changer de compte abandonne le mot de passe illisible de l'ancien : il ne
// doit pas être présenté pour le nouveau.
func TestUnreadableSecretDroppedWithItsAccount(t *testing.T) {
	dpapi := &fakeDPAPI{}
	dpapi.install(t)
	dir := t.TempDir()
	s, _ := Open(dir)
	in := s.Settings()
	in.Shares.User, in.Shares.Password = "ancien", "secret-ancien"
	if _, err := s.SaveSettings(in); err != nil {
		t.Fatal(err)
	}
	dpapi.openFails = true
	broken, _ := Open(dir)
	got := broken.Settings()
	got.Shares.User = "nouveau"
	if _, err := broken.SaveSettings(got); err != nil {
		t.Fatal(err)
	}
	dpapi.openFails = false
	healed, _ := Open(dir)
	if final := healed.Settings(); final.Shares.User != "nouveau" || final.Shares.Password != "" {
		t.Errorf("le mot de passe de l'ancien compte a suivi : %+v", final.Shares)
	}
}

// Identify : l'adresse connue garde l'identité de la carte, une adresse
// supplémentaire a la sienne.
func TestIdentify(t *testing.T) {
	s := open(t)
	const net = "192.168.1.0/24"
	const mac = "AA:AA:AA:00:00:01"

	// Jamais vu : la plus petite adresse prend l'identité de la carte.
	got := s.Identify(mac, []string{"192.168.1.9", "192.168.1.10", "192.168.1.100"})
	want := map[string]string{
		"192.168.1.9":   "mac:" + mac,
		"192.168.1.10":  "mac:" + mac + "@192.168.1.10",
		"192.168.1.100": "mac:" + mac + "@192.168.1.100",
	}
	for ip, id := range want {
		if got[ip] != id {
			t.Errorf("jamais vu, %s : %q, attendu %q", ip, got[ip], id)
		}
	}

	// Connu à .10 : c'est .10 qui garde l'identité, même si .9 apparaît.
	s.Reconcile(net, time.Now(), []*model.Device{dev("mac:"+mac, "192.168.1.10")})
	got = s.Identify(mac, []string{"192.168.1.9", "192.168.1.10"})
	if got["192.168.1.10"] != "mac:"+mac || got["192.168.1.9"] != "mac:"+mac+"@192.168.1.9" {
		t.Errorf("adresse connue : %v", got)
	}

	// L'appareil a changé d'adresse : la nouvelle reprend son identité.
	got = s.Identify(mac, []string{"192.168.1.77"})
	if got["192.168.1.77"] != "mac:"+mac {
		t.Errorf("changement d'adresse : %v", got)
	}

	// Une adresse supplémentaire déjà connue garde la sienne, même seule.
	s.Reconcile(net, time.Now(), []*model.Device{dev("mac:"+mac, "192.168.1.10"), dev("mac:"+mac+"@192.168.1.11", "192.168.1.11")})
	got = s.Identify(mac, []string{"192.168.1.11"})
	if got["192.168.1.11"] != "mac:"+mac+"@192.168.1.11" {
		t.Errorf("adresse supplémentaire seule : %v", got)
	}
}

// Les passages de la surveillance ne chassent pas les scans lancés à la main.
func TestPruneScans(t *testing.T) {
	var scans []model.ScanSummary
	for i := 0; i < 200; i++ { // du plus récent au plus ancien
		scans = append(scans, model.ScanSummary{ID: "auto-" + strconv.Itoa(i), Monitor: true})
		if i%50 == 0 {
			scans = append(scans, model.ScanSummary{ID: "main-" + strconv.Itoa(i)})
		}
	}
	kept, dropped := pruneScans(scans, 3)
	var manual, auto []string
	for _, sc := range kept {
		if sc.Monitor {
			auto = append(auto, sc.ID)
		} else {
			manual = append(manual, sc.ID)
		}
	}
	if strings.Join(manual, " ") != "main-0 main-50 main-100" {
		t.Errorf("scans manuels gardés : %v", manual)
	}
	if strings.Join(auto, " ") != "auto-0 auto-1 auto-2" {
		t.Errorf("passages gardés : %v", auto)
	}
	if len(kept)+len(dropped) != len(scans) {
		t.Errorf("%d gardés + %d retirés pour %d scans", len(kept), len(dropped), len(scans))
	}

	kept, _ = pruneScans(scans, 50)
	manual, auto = nil, nil
	for _, sc := range kept {
		if sc.Monitor {
			auto = append(auto, sc.ID)
		} else {
			manual = append(manual, sc.ID)
		}
	}
	if len(manual) != 4 || len(auto) != monitorKeep {
		t.Errorf("%d scans manuels et %d passages gardés, attendu 4 et %d", len(manual), len(auto), monitorKeep)
	}
}

// Enregistrer des passages de surveillance laisse les scans manuels en place
// et supprime les fichiers des passages retirés.
func TestSaveSnapshotKeepsManualScans(t *testing.T) {
	s := open(t)
	one := []model.Device{{Key: "192.168.1.10", IP: "192.168.1.10"}}
	if err := s.SaveSnapshot(model.Snapshot{Summary: model.ScanSummary{ID: "manuel"}, Devices: one}); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < monitorKeep+5; i++ {
		id := "passage-" + strconv.Itoa(i)
		if err := s.SaveSnapshot(model.Snapshot{Summary: model.ScanSummary{ID: id, Monitor: true}, Devices: one}); err != nil {
			t.Fatal(err)
		}
	}
	scans := s.Scans()
	if len(scans) != monitorKeep+1 {
		t.Fatalf("%d scans dans l'historique, attendu %d", len(scans), monitorKeep+1)
	}
	if scans[len(scans)-1].ID != "manuel" {
		t.Errorf("le scan manuel a été chassé : dernier = %s", scans[len(scans)-1].ID)
	}
	if _, err := s.LoadSnapshot("manuel"); err != nil {
		t.Errorf("scan manuel illisible : %v", err)
	}
	if _, err := s.LoadSnapshot("passage-0"); err == nil {
		t.Error("le fichier du passage retiré existe encore")
	}
	// Un scan réenregistré sous le même identifiant ne figure qu'une fois.
	if err := s.SaveSnapshot(model.Snapshot{Summary: model.ScanSummary{ID: "manuel"}, Devices: one}); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, sc := range s.Scans() {
		if sc.ID == "manuel" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("le scan « manuel » figure %d fois", n)
	}
}

// tree liste tout ce que contient dir, dossiers compris.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || path == dir {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestReset(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	settings := s.Settings()
	settings.Language, settings.Shares.User, settings.Shares.Password = "en", "scan", "secret"
	for i := 0; i < 2; i++ { // deux écritures : une copie de secours existe
		if _, err := s.SaveSettings(settings); err != nil && !errors.Is(err, ErrSecretsNotSaved) {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"mac:AA", "mac:BB"} {
		if err := s.SetMeta(id, model.DeviceMeta{CustomName: "Imprimante"}); err != nil {
			t.Fatal(err)
		}
	}
	one := []model.Device{{Key: "192.168.1.10", IP: "192.168.1.10"}}
	for _, id := range []string{"premier", "second"} {
		if err := s.SaveSnapshot(model.Snapshot{Summary: model.ScanSummary{ID: id}, Devices: one}); err != nil {
			t.Fatal(err)
		}
	}
	// Ce qu'un fichier abîmé ou une écriture interrompue ont pu laisser.
	for _, name := range []string{"settings.json" + safefile.CorruptSuffix, "devices.json.tmp", "scans/index.json" + safefile.CorruptSuffix} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte("{"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Ce qui n'est pas au magasin n'est pas à lui d'effacer.
	if err := os.WriteFile(filepath.Join(dir, "crash.log"), []byte("# en-tête\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if len(tree(t, dir)) < 10 {
		t.Fatalf("préparation incomplète : %v", tree(t, dir))
	}

	if err := s.Reset(); err != nil {
		t.Fatal(err)
	}
	if got, want := tree(t, dir), []string{"crash.log", "scans"}; !reflect.DeepEqual(got, want) {
		t.Errorf("reste %v, attendu %v", got, want)
	}
	check := func(s *Store, when string) {
		t.Helper()
		if got, want := s.Settings(), normalize(model.DefaultSettings()); !reflect.DeepEqual(got, want) {
			t.Errorf("%s : réglages %+v", when, got)
		}
		if s.Meta("mac:AA") != nil || s.Meta("mac:BB") != nil {
			t.Errorf("%s : des appareils sont encore connus", when)
		}
		if n := len(s.Scans()); n != 0 {
			t.Errorf("%s : %d scan(s) dans l'historique", when, n)
		}
		if _, err := s.LoadSnapshot("premier"); err == nil {
			t.Errorf("%s : un scan effacé se rouvre", when)
		}
		if len(s.Problems()) != 0 || s.UnreadableSecrets() {
			t.Errorf("%s : problèmes signalés %+v", when, s.Problems())
		}
	}
	check(s, "après la remise à zéro")

	// Rien ne revient au lancement suivant.
	again, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	check(again, "au lancement suivant")

	// Le magasin remis à zéro sert comme un neuf.
	if err := s.SetMeta("mac:CC", model.DeviceMeta{CustomName: "Routeur"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveSnapshot(model.Snapshot{Summary: model.ScanSummary{ID: "troisieme"}, Devices: one}); err != nil {
		t.Fatal(err)
	}
	if n := len(s.Scans()); n != 1 {
		t.Errorf("%d scan(s) après un nouvel enregistrement", n)
	}
	if _, err := s.LoadSnapshot("troisieme"); err != nil {
		t.Errorf("scan enregistré après la remise à zéro illisible : %v", err)
	}
}

func TestMetaOf(t *testing.T) {
	s := open(t)
	const lan, other = "192.168.1.0/24", "10.0.0.0/24"
	s.Reconcile(lan, time.Now(), []*model.Device{dev("ip:192.168.1.10", "192.168.1.10"), dev("mac:BB", "192.168.1.11")})
	if err := s.SetMeta("ip:192.168.1.10", model.DeviceMeta{CustomName: "Enceinte"}); err != nil {
		t.Fatal(err)
	}
	// La MAC de l'appareil apparaît : ses notes le suivent.
	if m := s.MetaOf("mac:AA", "192.168.1.10", lan); m == nil || m.CustomName != "Enceinte" {
		t.Errorf("MAC nouvelle à l'adresse connue : %+v", m)
	}
	// Pas sur un autre réseau qui emploie les mêmes adresses.
	if m := s.MetaOf("mac:AA", "192.168.1.10", other); m != nil {
		t.Errorf("autre réseau : %+v", m)
	}
	// Un appareil déjà connu par sa MAC n'hérite pas des notes d'un autre.
	if m := s.MetaOf("mac:BB", "192.168.1.10", lan); m != nil {
		t.Errorf("appareil connu par sa MAC, arrivé à cette adresse : %+v", m)
	}
	// Une identité par adresse ne suit que la sienne.
	if m := s.MetaOf("ip:192.168.1.12", "192.168.1.10", lan); m != nil {
		t.Errorf("autre identité par adresse : %+v", m)
	}
	if m := s.MetaOf("ip:192.168.1.10", "192.168.1.10", lan); m == nil || m.CustomName != "Enceinte" {
		t.Errorf("identité exacte : %+v", m)
	}
	// La copie rendue n'est pas celle du registre.
	m := s.MetaOf("ip:192.168.1.10", "192.168.1.10", lan)
	m.CustomName = "modifié"
	if again := s.Meta("ip:192.168.1.10"); again.CustomName != "Enceinte" {
		t.Error("le registre a été modifié à travers la copie")
	}
}
