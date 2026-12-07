package app

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/altzone/lanterne/internal/model"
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
