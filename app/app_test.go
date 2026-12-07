package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/version"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/kb"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/store"
)

// fakePlatform enregistre ce que l'application demande à l'hôte graphique.
type fakePlatform struct {
	mu       sync.Mutex
	urls     []string
	launches [][]string
	saved    map[string][]byte
	events   map[string]int
}

func (f *fakePlatform) Emit(event string, _ any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.events == nil {
		f.events = map[string]int{}
	}
	f.events[event]++
}

func (f *fakePlatform) OpenURL(url string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.urls = append(f.urls, url)
	return nil
}

func (f *fakePlatform) SaveFile(name string, data []byte) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.saved == nil {
		f.saved = map[string][]byte{}
	}
	f.saved[name] = data
	return "/tmp/" + name, nil
}

func (f *fakePlatform) Launch(name string, args ...string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.launches = append(f.launches, append([]string{name}, args...))
	return nil
}

func (f *fakePlatform) Notify(string, string) {}

func newApp(t *testing.T) (*App, *fakePlatform) {
	t.Helper()
	p := &fakePlatform{}
	a, err := New(p, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Close(a) })
	return a, p
}

func TestOpenWeb(t *testing.T) {
	a, p := newApp(t)
	cases := []struct {
		ip     string
		port   int
		secure bool
		want   string
	}{
		{"192.168.1.1", 80, false, "http://192.168.1.1/"},
		{"192.168.1.1", 443, true, "https://192.168.1.1/"},
		{"192.168.1.1", 8443, true, "https://192.168.1.1:8443/"},
		{"192.168.1.1", 443, false, "http://192.168.1.1:443/"},
		{"fe80::1", 8080, false, "http://[fe80::1]:8080/"},
	}
	for _, c := range cases {
		if err := a.OpenWeb(c.ip, c.port, c.secure); err != nil {
			t.Fatalf("%+v : %v", c, err)
		}
		if got := p.urls[len(p.urls)-1]; got != c.want {
			t.Errorf("%+v : %q, attendu %q", c, got, c.want)
		}
	}
	for _, bad := range []string{"", "routeur.lan", "192.168.1.1/admin", "192.168.1.1 & calc"} {
		if a.OpenWeb(bad, 80, false) == nil {
			t.Errorf("OpenWeb(%q) aurait dû être refusé", bad)
		}
	}
	if a.OpenWeb("192.168.1.1", 0, false) == nil || a.OpenWeb("192.168.1.1", 70000, false) == nil {
		t.Error("un port hors plage aurait dû être refusé")
	}
}

// nasShares : ce qu'un scan a relevé sur le NAS des essais.
func nasShares() *model.ShareScan {
	smb := func(name, kind string) model.Share {
		return model.Share{Protocol: model.ShareSMB, Name: name, Kind: kind}
	}
	return &model.ShareScan{Auth: model.ShareAuthSession, Shares: []model.Share{
		smb("Dossier public de Claire", model.ShareKindDisk),
		smb("Photos, vacances=2024", model.ShareKindDisk),
		smb("Sauvegardes", model.ShareKindTimeMachine),
		smb("Laser du bureau", model.ShareKindPrinter),
		smb("IPC$", model.ShareKindIPC),
		smb("COM1", model.ShareKindDevice),
		{Protocol: model.ShareAFP, Name: "Volume AFP", Kind: model.ShareKindDisk},
	}}
}

// seenLive fait passer des appareils pour vus par un scan de cette session.
func seenLive(a *App, devices ...model.Device) {
	a.live = func(ip string) (model.Device, bool) {
		for _, d := range devices {
			if d.IP == ip {
				return d, true
			}
		}
		return model.Device{}, false
	}
}

func TestOpenShare(t *testing.T) {
	a, p := newApp(t)
	seenLive(a,
		model.Device{IP: "192.168.1.5", Shares: nasShares()},
		model.Device{IP: "fd00::5", Shares: nasShares()},
		model.Device{IP: "8.8.8.8", Shares: nasShares()},
		model.Device{IP: "fe80::5%eth0", Shares: nasShares()},
		model.Device{IP: "192.168.1.6"},
	)
	opened := []struct{ ip, share, want string }{
		{"192.168.1.5", "Dossier public de Claire", `\\192.168.1.5\Dossier public de Claire`},
		{"192.168.1.5", "Photos, vacances=2024", `\\192.168.1.5\Photos, vacances=2024`},
		{"192.168.1.5", "Sauvegardes", `\\192.168.1.5\Sauvegardes`},
		{" 192.168.1.5 ", "Sauvegardes", `\\192.168.1.5\Sauvegardes`},
		{"::ffff:192.168.1.5", "Sauvegardes", `\\192.168.1.5\Sauvegardes`},
		{"fd00::5", "Sauvegardes", `\\fd00--5.ipv6-literal.net\Sauvegardes`},
	}
	for _, c := range opened {
		if err := a.OpenShare(c.ip, c.share); err != nil {
			t.Fatalf("OpenShare(%q, %q) : %v", c.ip, c.share, err)
		}
		if got := p.launches[len(p.launches)-1]; len(got) != 2 || got[0] != "explorer.exe" || got[1] != c.want {
			t.Errorf("OpenShare(%q, %q) : %q, attendu explorer.exe %q", c.ip, c.share, got, c.want)
		}
	}

	n := len(p.launches)
	refused := []struct{ why, ip, share string }{
		{"hôte sans partage nommé", "192.168.1.5", ""},
		{"imprimante partagée", "192.168.1.5", "Laser du bureau"},
		{"canal IPC$", "192.168.1.5", "IPC$"},
		{"périphérique", "192.168.1.5", "COM1"},
		{"volume AFP", "192.168.1.5", "Volume AFP"},
		{"partage jamais relevé", "192.168.1.5", "C$"},
		{"autre casse que celle relevée", "192.168.1.5", "sauvegardes"},
		{"appareil sans partage", "192.168.1.6", "Sauvegardes"},
		{"appareil jamais vu", "192.168.1.7", "Sauvegardes"},
		{"adresse publique", "8.8.8.8", "Sauvegardes"},
		{"nom d'hôte", "nas.lan", "Sauvegardes"},
		{"adresse avec zone", "fe80::5%eth0", "Sauvegardes"},
	}
	for _, bad := range []string{`..\..\Windows`, `a/b`, `a\b`, "nom\x00", `a"b`, "..", " espace", strings.Repeat("x", 81), "a|b", "a:b"} {
		refused = append(refused, struct{ why, ip, share string }{"nom invalide", "192.168.1.5", bad})
	}
	for _, c := range refused {
		if a.OpenShare(c.ip, c.share) == nil {
			t.Errorf("%s : OpenShare(%q, %q) aurait dû être refusé", c.why, c.ip, c.share)
		}
	}
	if len(p.launches) != n {
		t.Errorf("une demande refusée a tout de même lancé un programme : %q", p.launches[n:])
	}
}

// Dans la démonstration ou un scan rouvert depuis l'historique, les adresses
// affichées ne désignent pas forcément l'appareil qui y répond aujourd'hui :
// l'Explorateur n'est pas lancé.
func TestOpenShareNeedsALiveScan(t *testing.T) {
	a, p := newApp(t)
	if err := a.LoadDemo(); err != nil {
		t.Fatal(err)
	}
	tried := 0
	for _, d := range a.GetDevices() {
		if d.Shares == nil {
			continue
		}
		for _, s := range d.Shares.Shares {
			if s.Protocol != model.ShareSMB || s.Kind != model.ShareKindDisk {
				continue
			}
			tried++
			if err := a.OpenShare(d.IP, s.Name); err == nil {
				t.Errorf("démonstration : \\\\%s\\%s a été ouvert", d.IP, s.Name)
			}
			// Même sans le drapeau de démonstration, la liste n'a pas été
			// scannée pendant cette session.
			a.demo.Store(false)
			if err := a.OpenShare(d.IP, s.Name); err == nil {
				t.Errorf("liste rouverte : \\\\%s\\%s a été ouvert", d.IP, s.Name)
			}
			a.demo.Store(true)
		}
	}
	if tried == 0 {
		t.Fatal("la démonstration ne montre aucun partage SMB : l'essai ne vérifie rien")
	}
	if len(p.launches) != 0 {
		t.Errorf("programme lancé : %q", p.launches)
	}
}

func TestOpenSSH(t *testing.T) {
	a, p := newApp(t)
	for user, want := range map[string]string{"": "192.168.1.8", "admin": "admin@192.168.1.8", ` BUREAU\j.martin `: `BUREAU\j.martin@192.168.1.8`} {
		if err := a.OpenSSH("192.168.1.8", user); err != nil {
			t.Fatalf("OpenSSH(%q) : %v", user, err)
		}
		if got := p.launches[len(p.launches)-1]; len(got) != 2 || got[0] != "ssh" || got[1] != want {
			t.Errorf("OpenSSH(%q) : %q, attendu ssh %q", user, got, want)
		}
	}
	n := len(p.launches)
	for _, bad := range []string{"-oProxyCommand=calc", "a b", "a&calc", "a|b", "root@autre", `a"b`, "a;b", "a%PATH%", "a^b", "a(b)", strings.Repeat("u", 65)} {
		if a.OpenSSH("192.168.1.8", bad) == nil {
			t.Errorf("OpenSSH(%q) aurait dû être refusé", bad)
		}
	}
	if len(p.launches) != n {
		t.Error("un nom refusé a tout de même lancé ssh")
	}
}

func TestWakeOnLANRejectsBadMAC(t *testing.T) {
	a, _ := newApp(t)
	for _, bad := range []string{"", "pas une mac", "00:11:22:33:44", "00:11:22:33:44:55:66:77"} {
		if a.WakeOnLAN(bad) == nil {
			t.Errorf("WakeOnLAN(%q) aurait dû être refusé", bad)
		}
	}
}

func TestDemoExportAndHistory(t *testing.T) {
	a, p := newApp(t)
	if err := a.LoadDemo(); err != nil {
		t.Fatal(err)
	}
	devices := a.GetDevices()
	if len(devices) < 20 {
		t.Fatalf("réseau de démonstration : %d appareils", len(devices))
	}
	if !a.GetCapabilities().Demo {
		t.Error("le mode démonstration n'est pas signalé")
	}
	if len(a.GetFeed()) == 0 {
		t.Error("journal de découverte vide en démonstration")
	}
	var gw, shares, open int
	for _, d := range devices {
		if d.Gateway != nil {
			gw++
		}
		if d.Shares != nil {
			shares++
			for _, sh := range d.Shares.Shares {
				if d.Shares.Auth == model.ShareAuthGuest && sh.Access == model.ShareAccessRead {
					open++
				}
			}
		}
	}
	if gw != 1 || shares < 3 || open == 0 {
		t.Errorf("démonstration : %d passerelle(s), %d hôtes à partages, %d partages ouverts", gw, shares, open)
	}

	for _, format := range []string{"csv", "html", "json"} {
		path, err := a.Export(format, nil, "fr")
		if err != nil || !strings.HasSuffix(path, "."+format) {
			t.Fatalf("export %s : %q, %v", format, path, err)
		}
	}
	if len(p.saved) != 3 {
		t.Errorf("%d fichiers enregistrés, 3 attendus", len(p.saved))
	}
	// Export restreint à une sélection.
	path, err := a.Export("csv", []string{devices[0].Key}, "en")
	if err != nil {
		t.Fatal(err)
	}
	name := path[strings.LastIndex(path, "/")+1:]
	if lines := strings.Count(strings.TrimSpace(string(p.saved[name])), "\n"); lines != 1 {
		t.Errorf("export d'un seul appareil : %d lignes de données", lines)
	}
	if _, err := a.Export("exe", nil, "fr"); err == nil {
		t.Error("un format inconnu doit être refusé")
	}
}

func TestSettingsPersist(t *testing.T) {
	dir := t.TempDir()
	a, err := New(&fakePlatform{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	s := a.GetSettings()
	if !s.Shares.Enabled || !s.Discovery.Gateway {
		t.Fatalf("réglages par défaut inattendus : %+v %+v", s.Shares, s.Discovery)
	}
	s.Language, s.Shares.UseSession, s.Shares.User, s.Shares.Password = "en", false, "scan", "secret"
	if _, err := a.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	Close(a)

	raw, err := os.ReadFile(dir + "/settings.json")
	if err != nil {
		t.Fatal(err)
	}
	if a.GetCapabilities().Secrets && strings.Contains(string(raw), `"secret"`) {
		t.Error("le mot de passe est enregistré en clair alors que le chiffrement est disponible")
	}
	b, err := New(&fakePlatform{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(b)
	got := b.GetSettings()
	if got.Language != "en" || got.Shares.UseSession || got.Shares.Password != "secret" {
		t.Errorf("réglages non relus : %+v", got.Shares)
	}
}

// La version existe à deux endroits : dans le code (affichée dans
// l'application) et dans wails.json (propriétés de l'exécutable, version du
// paquet Store). Elles doivent dire la même chose.
func TestVersionMatchesWailsConfig(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "wails.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Info struct {
			ProductVersion string `json:"productVersion"`
		} `json:"info"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Info.ProductVersion != Version {
		t.Errorf("wails.json annonce %q, le code %q", cfg.Info.ProductVersion, Version)
	}
}

// files liste tout ce que contient dir, dossiers compris.
func files(t *testing.T, dir string) []string {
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

func TestResetData(t *testing.T) {
	dir := t.TempDir()
	p := &fakePlatform{}
	a, err := New(p, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { Close(a); _ = kb.OpenLocal("") })

	// Tout ce que l'application sait garder : réglages et mot de passe,
	// appareil nommé, règle apprise, scan dans l'historique, liste affichée,
	// erreur consignée, rapport de diagnostic, fichier signalé illisible.
	s := a.GetSettings()
	s.Language, s.Shares.User, s.Shares.Password = "en", "scan", "secret"
	for i := 0; i < 2; i++ {
		if _, err := a.SaveSettings(s); err != nil && !errors.Is(err, store.ErrSecretsNotSaved) {
			t.Fatal(err)
		}
	}
	if err := a.LoadDemo(); err != nil {
		t.Fatal(err)
	}
	var named model.Device
	for _, d := range a.GetDevices() {
		if d.ID != "" && d.MACInfo != nil && d.MACInfo.Vendor != "" {
			named = d
			break
		}
	}
	if named.ID == "" {
		t.Fatal("aucun appareil de démonstration avec constructeur")
	}
	if err := a.SetDeviceMeta(named.ID, model.DeviceMeta{CustomName: "Mon NAS"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.LearnDeviceType(named.Key, kb.ScopeVendor, model.TypeIoT); err != nil {
		t.Fatal(err)
	}
	if err := a.store.SaveSnapshot(model.Snapshot{Summary: model.ScanSummary{ID: "ancien"}, Devices: a.GetDevices()}); err != nil {
		t.Fatal(err)
	}
	crashlog.Report("essai", "erreur consignée", "pile")
	a.mu.Lock()
	a.lastDiag = "rapport de diagnostic"
	a.dataProblems = []model.DataProblem{{File: "devices.json"}}
	a.pings["192.168.1.1"] = func() {}
	a.mu.Unlock()
	a.monitor.mu.Lock()
	a.monitor.state.Targets = "192.168.1.0/24"
	a.monitor.state.Events = []model.MonitorEvent{{Kind: "new"}}
	a.monitor.online["mac:AA"] = true
	a.monitor.mu.Unlock()
	if len(files(t, dir)) < 6 || len(a.GetHistory()) != 1 || len(a.GetKnowledge().Learned) != 1 {
		t.Fatalf("préparation incomplète : %v", files(t, dir))
	}

	if err := a.ResetData(); err != nil {
		t.Fatal(err)
	}

	if got, want := files(t, dir), []string{"scans"}; !reflect.DeepEqual(got, want) {
		t.Errorf("le dossier de données contient encore %v", got)
	}
	check := func(a *App, when string) {
		t.Helper()
		if got, want := a.GetSettings(), model.DefaultSettings(); got.Language != want.Language || got.Shares.User != "" || got.Shares.Password != "" || got.Shares.UseSession != want.Shares.UseSession {
			t.Errorf("%s : réglages %+v", when, got.Shares)
		}
		if n := len(a.GetDevices()); n != 0 {
			t.Errorf("%s : %d appareil(s) affiché(s)", when, n)
		}
		if n := len(a.GetFeed()); n != 0 {
			t.Errorf("%s : %d annonce(s) dans le flux", when, n)
		}
		if n := len(a.GetHistory()); n != 0 {
			t.Errorf("%s : %d scan(s) dans l'historique", when, n)
		}
		if n := len(a.GetKnowledge().Learned); n != 0 {
			t.Errorf("%s : %d règle(s) apprise(s)", when, n)
		}
		if a.store.Meta(named.ID) != nil {
			t.Errorf("%s : l'appareil nommé est encore connu", when)
		}
		caps := a.GetCapabilities()
		if caps.Demo || len(caps.DataProblems) != 0 || caps.SecretsUnreadable {
			t.Errorf("%s : état signalé %+v", when, caps)
		}
		if st := a.GetMonitorState(); st.Running || len(st.Events) != 0 || st.Targets != "" {
			t.Errorf("%s : surveillance %+v", when, st)
		}
	}
	check(a, "après la réinitialisation")
	if st := a.GetScanState(); st.Phase != model.PhaseIdle || st.ID != "" {
		t.Errorf("état du scan : %+v", st)
	}
	if rep := a.GetCrashReport(); rep.Text != "" || len(rep.Errors) != 0 {
		t.Errorf("rapport d'erreurs : %+v", rep)
	}
	if _, err := a.SaveDiagnostics(); err == nil {
		t.Error("un diagnostic effacé peut encore être enregistré")
	}
	a.mu.Lock()
	pings := len(a.pings)
	a.mu.Unlock()
	if pings != 0 {
		t.Errorf("%d ping(s) encore en cours", pings)
	}
	p.mu.Lock()
	reset := p.events["scan:reset"]
	p.mu.Unlock()
	if reset < 2 { // la démonstration, puis la réinitialisation
		t.Errorf("l'interface n'a pas été prévenue (%d)", reset)
	}

	// Rien ne revient au lancement suivant.
	Close(a)
	b, err := New(&fakePlatform{}, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer Close(b)
	check(b, "au lancement suivant")

	// L'application réinitialisée sert comme une neuve.
	s = b.GetSettings()
	s.Language = "en"
	if _, err := b.SaveSettings(s); err != nil {
		t.Fatal(err)
	}
	if err := b.LoadDemo(); err != nil || len(b.GetDevices()) == 0 {
		t.Errorf("démonstration après la réinitialisation : %v", err)
	}
	if err := b.ResetData(); err != nil {
		t.Errorf("seconde réinitialisation : %v", err)
	}
}

func TestSaveCrashReport(t *testing.T) {
	a, p := newApp(t)
	t.Cleanup(func() { _ = crashlog.Reset() })
	_ = crashlog.Reset()
	if path, err := a.SaveCrashReport(); err == nil || path != "" {
		t.Errorf("rien à enregistrer : %q, %v", path, err)
	}
	if rep := a.GetCrashReport(); rep.Text != "" {
		t.Errorf("résumé sans rien à dire : %q", rep.Text)
	}

	for i := 0; i < 8; i++ {
		crashlog.Report("analyse d'un hôte", fmt.Sprintf("panique : cas %d", i), "goroutine 12 [running]:\nmain.main()\n\t/src/main.go:12 +0x1f")
	}
	a.mu.Lock()
	a.lastDiag = "Diagnostic Lanterne\r\nARP : ok\r\n"
	a.mu.Unlock()

	path, err := a.SaveCrashReport()
	if err != nil {
		t.Fatal(err)
	}
	name := path[strings.LastIndex(path, "/")+1:]
	if !strings.HasPrefix(name, "lanterne-rapport-") || !strings.HasSuffix(name, ".txt") {
		t.Errorf("nom du fichier : %q", name)
	}
	p.mu.Lock()
	data := string(p.saved[name])
	p.mu.Unlock()
	// Marque d'ordre des octets et fins de ligne de Windows : le Bloc-notes
	// affiche les accents et les lignes.
	if !strings.HasPrefix(data, "\ufeff"+Banner()+"\r\n") {
		t.Errorf("début du fichier : %q", data[:min(len(data), 80)])
	}
	if strings.Contains(strings.ReplaceAll(data, "\r\n", ""), "\n") || strings.Contains(data, "\r\r") {
		t.Error("fins de ligne mélangées")
	}
	// Tout y est : chaque erreur avec sa pile, et le dernier diagnostic.
	for i := 0; i < 8; i++ {
		if !strings.Contains(data, fmt.Sprintf("panique : cas %d", i)) {
			t.Errorf("erreur %d absente du rapport complet", i)
		}
	}
	for _, want := range []string{"/src/main.go:12", "=== Dernier diagnostic ===", "ARP : ok"} {
		if !strings.Contains(data, want) {
			t.Errorf("%q absent du rapport complet", want)
		}
	}
	// Le résumé, lui, reste court et commence par dire qui parle.
	rep := a.GetCrashReport()
	if !strings.HasPrefix(rep.Text, Banner()+"\n") || strings.Contains(rep.Text, "cas 0") || !strings.Contains(rep.Text, "cas 7") {
		t.Errorf("résumé :\n%s", rep.Text)
	}
	if len(rep.Text) >= len(data) {
		t.Errorf("le résumé (%d octets) n'est pas plus court que le rapport (%d)", len(rep.Text), len(data))
	}
}

// Go 1.26.0 et 1.26.1 corrompent la mémoire sous Windows quand une réponse
// UDP arrive pendant que la pile de la goroutine est déplacée : Lanterne
// tombait au premier scan. Corrigé à partir de Go 1.26.2 ; cet essai empêche
// de reconstruire avec une version fautive.
func TestToolchainHasWindowsUDPFix(t *testing.T) {
	v := runtime.Version()
	if !version.IsValid(v) {
		t.Skipf("version de Go non numérotée : %s", v)
	}
	if version.Compare(v, "go1.26.2") < 0 {
		t.Fatalf("%s : il faut Go 1.26.2 ou plus récent (lecture UDP fautive sous Windows avant)", v)
	}
	data, err := os.ReadFile(filepath.Join("..", "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), "go "); ok {
			if version.Compare("go"+strings.TrimSpace(rest), "go1.26.2") < 0 {
				t.Errorf("go.mod accepte Go %s : il doit exiger 1.26.2 au moins", rest)
			}
			return
		}
	}
	t.Error("go.mod ne dit pas quelle version de Go il exige")
}

func TestOpenToolPage(t *testing.T) {
	a, p := newApp(t)
	for tool, host := range map[string]string{"nmap": "https://nmap.org/", "npcap": "https://npcap.com/"} {
		if err := a.OpenToolPage(tool); err != nil {
			t.Fatalf("%s : %v", tool, err)
		}
		p.mu.Lock()
		last := p.urls[len(p.urls)-1]
		p.mu.Unlock()
		if !strings.HasPrefix(last, host) {
			t.Errorf("%s ouvre %q", tool, last)
		}
	}
	// Seules ces deux pages : jamais une adresse fournie par l'appelant.
	for _, bad := range []string{"", "Nmap", "wireshark", "https://exemple.fr/", "nmap "} {
		if err := a.OpenToolPage(bad); err == nil {
			t.Errorf("%q accepté", bad)
		}
	}
	p.mu.Lock()
	n := len(p.urls)
	p.mu.Unlock()
	if n != 2 {
		t.Errorf("%d pages ouvertes, 2 attendues", n)
	}
}
