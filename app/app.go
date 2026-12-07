// Package app expose à l'interface toutes les opérations de Lanterne. Chaque
// méthode publique de App est appelable depuis le frontend (liaison Wails en
// production, pont HTTP en développement).
package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/demo"
	"github.com/altzone/lanterne/internal/discovery"
	"github.com/altzone/lanterne/internal/engine"
	"github.com/altzone/lanterne/internal/export"
	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/kb"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/nmap"
	"github.com/altzone/lanterne/internal/oui"
	"github.com/altzone/lanterne/internal/secret"
	"github.com/altzone/lanterne/internal/shares"
	"github.com/altzone/lanterne/internal/store"
	"github.com/altzone/lanterne/internal/tlsaudit"
	"github.com/altzone/lanterne/internal/winpkg"
)

// Version de l'application (remplacée à la compilation par -ldflags).
var Version = "1.0.1"

// Banner décrit le programme qui tourne : version, système, processeur et
// version de Go. Il figure en tête des rapports, où chacun de ces éléments
// peut expliquer une panne.
func Banner() string {
	return fmt.Sprintf("Lanterne %s — %s/%s — %s", Version, runtime.GOOS, runtime.GOARCH, runtime.Version())
}

// Platform regroupe ce qui dépend de l'hôte graphique.
type Platform interface {
	// Emit publie un événement vers l'interface.
	Emit(event string, data any)
	// OpenURL ouvre une adresse dans le navigateur par défaut.
	OpenURL(url string) error
	// SaveFile propose d'enregistrer des données ; retourne le chemin choisi
	// ("" si l'utilisateur annule).
	SaveFile(defaultName string, data []byte) (string, error)
	// Launch démarre un programme externe détaché.
	Launch(name string, args ...string) error
	// Notify affiche une notification système.
	Notify(title, body string)
}

// App est l'objet lié à l'interface.
type App struct {
	platform Platform
	store    *store.Store
	engine   *engine.Engine
	monitor  *monitor
	demo     atomic.Bool
	// dataProblems : fichiers de données trouvés illisibles au lancement.
	dataProblems []model.DataProblem
	// live remplace engine.Live dans les essais.
	live func(ip string) (model.Device, bool)

	mu          sync.Mutex
	pings       map[string]context.CancelFunc
	diagRunning bool
	lastDiag    string // dernier rapport de diagnostic, en texte
}

// New ouvre le dossier de données et prépare le moteur.
func New(p Platform, dataDir string) (*App, error) {
	st, err := store.Open(dataDir)
	if err != nil {
		return nil, err
	}
	problems := append(st.Problems(), openKnowledge(st.Dir())...)
	a := &App{platform: p, store: st, pings: map[string]context.CancelFunc{}, dataProblems: problems}
	a.engine = engine.New(p, st)
	a.monitor = newMonitor(a)
	a.engine.OnFinish = a.monitor.onScanFinished
	return a, nil
}

// Close arrête proprement les tâches de fond. (Fonction de paquet et non
// méthode : elle n'a pas à être exposée à l'interface.)
func Close(a *App) {
	a.monitor.stop()
	a.engine.StopListen()
	a.engine.Stop()
	a.mu.Lock()
	for _, c := range a.pings {
		c()
	}
	a.mu.Unlock()
}

// Resume relance la surveillance si elle était active à la fermeture.
func Resume(a *App) {
	if s := a.store.Settings(); s.Monitor.Enabled {
		_, _ = a.monitor.start(s.Monitor, false)
	}
}

// ---------------------------------------------------------------------------
// Informations générales

// GetCapabilities décrit le poste et les outils facultatifs présents.
func (a *App) GetCapabilities() model.Capabilities {
	c := model.Capabilities{
		OS: runtime.GOOS, Arch: runtime.GOARCH, Version: Version,
		OUIEntries: oui.Count(), ConfigDir: winpkg.RealPath(a.store.Dir()), Demo: a.demo.Load(),
		ProtocolsCount: len(discovery.Protocols()),
		Secrets:        secret.Available(), ShareSession: shares.SessionAvailable(),
		SecretsUnreadable: a.store.UnreadableSecrets(),
	}
	a.mu.Lock()
	c.DataProblems = a.dataProblems
	a.mu.Unlock()
	c.Hostname, _ = os.Hostname()
	settings := a.store.Settings()
	if path, version, ok := nmap.Find(settings.Nmap.Path); ok {
		c.NmapPath, c.NmapVersion = path, version
	}
	c.Capture, c.CaptureDetail = discovery.CaptureAvailable()
	c.CaptureState = discovery.CaptureState()
	return c
}

// GetProtocols liste les protocoles de découverte pris en charge.
func (a *App) GetProtocols() []discovery.ProtocolInfo {
	return discovery.Protocols()
}

// GetNetworks liste les interfaces réseau locales.
func (a *App) GetNetworks() ([]model.Network, error) {
	nets, err := netinfo.Networks()
	if nets == nil {
		nets = []model.Network{}
	}
	return nets, err
}

// GetSettings retourne les réglages.
func (a *App) GetSettings() model.Settings {
	return a.store.Settings()
}

// SaveSettings enregistre les réglages (valeurs hors bornes corrigées).
func (a *App) SaveSettings(s model.Settings) (model.Settings, error) {
	return a.store.SaveSettings(s)
}

// ResetData efface tout ce que Lanterne a enregistré sur ce poste et remet
// l'application dans l'état d'un premier lancement : réglages et mots de
// passe des partages, appareils connus (noms, notes, types), historique des
// scans, règles apprises, journaux d'erreurs. Tout ce qui tourne — scan,
// surveillance, écoute, pings — est d'abord arrêté.
//
// Une erreur signale un fichier qui n'a pas pu être effacé ; tout le reste
// l'a été, et l'application est déjà repartie de zéro.
func (a *App) ResetData() error {
	a.monitor.reset()
	a.engine.StopListen()
	a.engine.Stop()
	a.engine.StopRescans()
	a.mu.Lock()
	for ip, cancel := range a.pings {
		cancel()
		delete(a.pings, ip)
	}
	a.mu.Unlock()
	if err := a.engine.Clear(); err != nil {
		return err
	}
	a.demo.Store(false)
	a.mu.Lock()
	a.lastDiag = ""
	a.dataProblems = nil
	a.mu.Unlock()

	var failed error
	for _, err := range []error{a.store.Reset(), kb.ResetLocal(), crashlog.Reset()} {
		if err != nil && failed == nil {
			failed = err
		}
	}
	if failed != nil {
		return fmt.Errorf("certaines données n'ont pas pu être effacées : %w", failed)
	}
	return nil
}

// ---------------------------------------------------------------------------
// Scan

// LoadDemo affiche un réseau fictif, pour découvrir l'interface sans scanner.
func (a *App) LoadDemo() error {
	if err := a.engine.LoadSnapshot(demo.Snapshot()); err != nil {
		return err
	}
	a.demo.Store(true)
	a.engine.SetFeed(demo.Feed())
	return nil
}

// StartScan lance un scan.
func (a *App) StartScan(req model.ScanRequest) (model.ScanState, error) {
	a.demo.Store(false)
	return a.engine.Start(req, engine.StartOptions{})
}

// StopScan annule le scan en cours.
func (a *App) StopScan() model.ScanState {
	a.engine.Stop()
	return a.engine.State()
}

// GetScanState retourne l'avancement.
func (a *App) GetScanState() model.ScanState {
	return a.engine.State()
}

// GetDevices retourne toutes les fiches du scan affiché.
func (a *App) GetDevices() []model.Device {
	return a.engine.Devices()
}

// GetFeed retourne le flux de découverte accumulé.
func (a *App) GetFeed() []model.FeedItem {
	f := a.engine.Feed()
	if f == nil {
		f = []model.FeedItem{}
	}
	return f
}

// RescanDevice relance l'analyse d'un appareil (deep : 1000 ports, audit TLS
// approfondi, Nmap si présent).
func (a *App) RescanDevice(key string, deep bool) error {
	return a.engine.Rescan(key, deep)
}

// SetDeviceMeta enregistre le nom, les notes et le type saisis.
func (a *App) SetDeviceMeta(id string, meta model.DeviceMeta) error {
	if id == "" {
		return errors.New("identifiant manquant")
	}
	meta.CustomName = strings.TrimSpace(meta.CustomName)
	if err := a.store.SetMeta(id, meta); err != nil {
		return err
	}
	a.engine.Refresh(id)
	return nil
}

// ForgetDevice oublie un appareil et le retire de la liste.
func (a *App) ForgetDevice(id, key string) error {
	if err := a.store.Forget(id); err != nil {
		return err
	}
	a.engine.Remove(key)
	a.platform.Emit("scan:removed", []string{key})
	return nil
}

// StartListen active l'écoute passive des annonces (flux en direct).
func (a *App) StartListen(iface string) error { return a.engine.StartListen(iface) }

// StopListen arrête l'écoute passive.
func (a *App) StopListen() { a.engine.StopListen() }

// IsListening indique si l'écoute passive est active.
func (a *App) IsListening() bool { return a.engine.Listening() }

// AuditTLS relance un audit SSL/TLS approfondi sur un port.
func (a *App) AuditTLS(ip string, port int, names []string) (*model.TLSReport, error) {
	if net.ParseIP(ip) == nil || port <= 0 || port > 65535 {
		return nil, errors.New("cible invalide")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	// Le préambule (STARTTLS, RDP...) est celui que le scan a établi pour ce
	// port ; à défaut, il est déduit du numéro de port.
	startTLS := "auto"
	for _, d := range a.engine.Devices() {
		if d.IP != ip {
			continue
		}
		for _, p := range d.Ports {
			if p.Number == port {
				if st, ok := tlsaudit.ForPort(p); ok {
					startTLS = st
				}
			}
		}
	}
	rep := tlsaudit.Audit(ctx, ip, port, tlsaudit.Options{
		Names: names, StartTLS: startTLS, Deep: true, Timeout: 5 * time.Second,
	})
	a.engine.SetTLS(ip, rep)
	return rep, nil
}

// ---------------------------------------------------------------------------
// Historique

// GetHistory liste les scans enregistrés.
func (a *App) GetHistory() []model.ScanSummary {
	s := a.store.Scans()
	if s == nil {
		s = []model.ScanSummary{}
	}
	return s
}

// OpenScan affiche un scan de l'historique.
func (a *App) OpenScan(id string) error {
	snap, err := a.store.LoadSnapshot(id)
	if err != nil {
		return err
	}
	if err := a.engine.LoadSnapshot(snap); err != nil {
		return err
	}
	a.demo.Store(false)
	return nil
}

// DeleteScan supprime un scan de l'historique.
func (a *App) DeleteScan(id string) error { return a.store.DeleteScan(id) }

// CompareScans détaille les différences entre deux scans.
func (a *App) CompareScans(fromID, toID string) (model.ScanDiff, error) {
	return a.store.Compare(fromID, toID)
}

// ---------------------------------------------------------------------------
// Export

// Export enregistre la liste (ou la sélection) au format "csv", "json" ou
// "html". keys vide = tous les appareils. Retourne le chemin du fichier, ou
// "" si l'utilisateur a annulé.
func (a *App) Export(format string, keys []string, lang string) (string, error) {
	devices := a.engine.Devices()
	if len(keys) > 0 {
		want := map[string]bool{}
		for _, k := range keys {
			want[k] = true
		}
		sel := devices[:0]
		for _, d := range devices {
			if want[d.Key] {
				sel = append(sel, d)
			}
		}
		devices = sel
	}
	state := a.engine.State()
	data, ext, err := export.Render(format, devices, state, lang)
	if err != nil {
		return "", err
	}
	stamp := state.StartedAt
	if stamp.IsZero() {
		stamp = time.Now()
	}
	name := fmt.Sprintf("lanterne-%s.%s", stamp.Format("2006-01-02-1504"), ext)
	return a.platform.SaveFile(name, data)
}

// ---------------------------------------------------------------------------
// Actions rapides

// OpenWeb ouvre l'interface web d'un appareil dans le navigateur.
func (a *App) OpenWeb(ip string, port int, secure bool) error {
	if net.ParseIP(ip) == nil || port <= 0 || port > 65535 {
		return errors.New("cible invalide")
	}
	scheme := "http"
	if secure {
		scheme = "https"
	}
	host := ip
	if strings.Contains(ip, ":") {
		host = "[" + ip + "]" // adresse IPv6
	}
	url := scheme + "://" + host
	if (secure && port != 443) || (!secure && port != 80) {
		url += ":" + strconv.Itoa(port)
	}
	return a.platform.OpenURL(url + "/")
}

// toolPages : page de téléchargement officielle de chaque outil facultatif.
var toolPages = map[string]string{
	"nmap":  "https://nmap.org/download.html#windows",
	"npcap": "https://npcap.com/#download",
}

// OpenToolPage ouvre dans le navigateur la page de téléchargement officielle
// d'un outil facultatif ("nmap" ou "npcap"). Lanterne n'installe rien
// lui-même : la licence de Npcap n'autorise ni sa redistribution ni son
// installation automatisée (réservée à son édition payante) et demande que
// chacun le télécharge soi-même ; le paquet winget de Nmap est resté à la
// version de 2019, la dernière à s'installer sans dialogue.
func (a *App) OpenToolPage(tool string) error {
	url, ok := toolPages[tool]
	if !ok {
		return errors.New("outil inconnu")
	}
	return a.platform.OpenURL(url)
}

// OpenRDP lance le client Bureau à distance.
func (a *App) OpenRDP(ip string) error {
	if net.ParseIP(ip) == nil {
		return errors.New("adresse invalide")
	}
	return a.platform.Launch("mstsc.exe", "/v:"+ip)
}

// OpenSSH ouvre une session SSH dans un terminal.
func (a *App) OpenSSH(ip, user string) error {
	if net.ParseIP(ip) == nil {
		return errors.New("adresse invalide")
	}
	target := ip
	if user = strings.TrimSpace(user); user != "" {
		if !validSSHUser(user) {
			return errors.New("nom d'utilisateur invalide")
		}
		target = user + "@" + ip
	}
	return a.platform.Launch("ssh", target)
}

// validSSHUser n'admet que des lettres, des chiffres et « . _ - \ » : le nom
// est passé à une ligne de commande. Un tiret en tête en ferait une option.
func validSSHUser(user string) bool {
	if len(user) > 64 || strings.HasPrefix(user, "-") {
		return false
	}
	for _, r := range user {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune(`._-\`, r) {
			return false
		}
	}
	return true
}

// OpenShare ouvre un partage de fichiers d'un appareil dans l'Explorateur.
//
// L'Explorateur présente la session Windows de l'utilisateur à l'hôte qu'il
// ouvre. Il n'est donc lancé que vers un partage relevé sur un appareil qu'un
// scan de cette session a vu à cette adresse, sur un réseau local : jamais
// vers une adresse de la démonstration ou d'un scan ancien, où un autre
// appareil peut répondre aujourd'hui.
func (a *App) OpenShare(ip, share string) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil || addr.Zone() != "" {
		return errors.New("adresse invalide")
	}
	addr = addr.Unmap()
	if !validShareName(share) {
		return errors.New("nom de partage invalide")
	}
	if a.demo.Load() {
		return errors.New("les appareils de la démonstration n'existent pas : il n'y a rien à ouvrir")
	}
	if !shares.IsPrivateAddr(addr) {
		return errors.New("cette adresse n'est pas celle d'un réseau local")
	}
	lookup := a.live
	if lookup == nil {
		lookup = a.engine.Live
	}
	d, ok := lookup(addr.String())
	if !ok {
		return errors.New("cet appareil n'a pas été vu par un scan depuis le lancement de Lanterne : relancez un scan avant d'ouvrir ses partages")
	}
	if !hasOpenableShare(d.Shares, share) {
		return errors.New("ce partage n'a pas été relevé sur cet appareil, ou ne s'ouvre pas comme un dossier")
	}
	return a.platform.Launch("explorer.exe", `\\`+shares.UNCHost(addr)+`\`+share)
}

// validShareName écarte ce qui ne peut pas être un nom de partage, et ce qui
// sortirait du chemin « \\hôte\partage ».
func validShareName(share string) bool {
	if share == "" || len(share) > 80 || strings.ContainsAny(share, "\\/:*?\"<>|") ||
		strings.TrimSpace(share) != share || strings.Trim(share, ".") == "" {
		return false
	}
	for _, r := range share {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// hasOpenableShare cherche le partage, tel que le scan l'a nommé, parmi ceux
// qui s'ouvrent comme un dossier.
func hasOpenableShare(scan *model.ShareScan, name string) bool {
	if scan == nil {
		return false
	}
	for _, s := range scan.Shares {
		if s.Name == name && shares.Openable(s) {
			return true
		}
	}
	return false
}

// WakeOnLAN envoie un paquet magique à une adresse MAC.
func (a *App) WakeOnLAN(mac string) error {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) != 6 {
		return errors.New("adresse MAC invalide")
	}
	packet := make([]byte, 0, 102)
	for i := 0; i < 6; i++ {
		packet = append(packet, 0xff)
	}
	for i := 0; i < 16; i++ {
		packet = append(packet, hw...)
	}
	nets, _ := netinfo.Networks()
	sent := 0
	var lastErr error
	send := func(local net.IP, dst string) {
		for _, port := range []int{9, 7} {
			var laddr *net.UDPAddr
			if local != nil {
				laddr = &net.UDPAddr{IP: local}
			}
			c, err := net.DialUDP("udp4", laddr, &net.UDPAddr{IP: net.ParseIP(dst), Port: port})
			if err != nil {
				lastErr = err
				continue
			}
			if _, err := c.Write(packet); err != nil {
				lastErr = err
			} else {
				sent++
			}
			c.Close()
		}
	}
	// Diffusion dirigée sur chaque interface, plus la diffusion générale.
	for _, n := range nets {
		p, err := netip.ParsePrefix(n.CIDR)
		if err != nil {
			continue
		}
		b := p.Addr().As4()
		bits := p.Bits()
		for i := 0; i < 4; i++ {
			for j := 0; j < 8; j++ {
				if i*8+j >= bits {
					b[i] |= 1 << uint(7-j)
				}
			}
		}
		send(net.ParseIP(n.IP), netip.AddrFrom4(b).String())
	}
	send(nil, "255.255.255.255")
	if sent == 0 {
		if lastErr != nil {
			return lastErr
		}
		return errors.New("aucun paquet envoyé")
	}
	return nil
}

// PingReply est un résultat du ping continu (événement "ping:reply").
type PingReply struct {
	IP    string  `json:"ip"`
	Seq   int     `json:"seq"`
	OK    bool    `json:"ok"`
	RTTMs float64 `json:"rttMs,omitempty"`
	TTL   int     `json:"ttl,omitempty"`
}

// StartPing lance un ping continu ; les réponses arrivent par l'événement
// "ping:reply".
func (a *App) StartPing(ip string) error {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return errors.New("adresse invalide")
	}
	a.mu.Lock()
	if _, running := a.pings[ip]; running {
		a.mu.Unlock()
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.pings[ip] = cancel
	a.mu.Unlock()
	go func() {
		defer crashlog.Recover("app.StartPing")
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for seq := 1; ; seq++ {
			rtt, ttl, ok := hostdisc.Ping(ctx, addr, 950*time.Millisecond)
			if ctx.Err() != nil {
				return
			}
			a.platform.Emit("ping:reply", PingReply{
				IP: ip, Seq: seq, OK: ok, RTTMs: float64(rtt.Microseconds()) / 1000, TTL: ttl,
			})
			select {
			case <-t.C:
			case <-ctx.Done():
				return
			}
		}
	}()
	return nil
}

// StopPing arrête le ping continu.
func (a *App) StopPing(ip string) {
	a.mu.Lock()
	if c := a.pings[ip]; c != nil {
		c()
		delete(a.pings, ip)
	}
	a.mu.Unlock()
}

// Traceroute retourne le chemin vers une adresse ; chaque saut est aussi
// publié au fil de l'eau par l'événement "trace:hop".
func (a *App) Traceroute(ip string) ([]hostdisc.Hop, error) {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !addr.Is4() {
		return nil, errors.New("adresse invalide")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 75*time.Second)
	defer cancel()
	hops := []hostdisc.Hop{}
	err = hostdisc.Traceroute(ctx, addr, 30, 1500*time.Millisecond, func(h hostdisc.Hop) {
		hops = append(hops, h)
		a.platform.Emit("trace:hop", map[string]any{"ip": ip, "hop": h})
	})
	return hops, err
}

// ---------------------------------------------------------------------------
// Surveillance

// StartMonitor active la surveillance continue.
func (a *App) StartMonitor(cfg model.MonitorSettings) (model.MonitorState, error) {
	return a.monitor.start(cfg, true)
}

// StopMonitor arrête la surveillance continue.
func (a *App) StopMonitor() model.MonitorState {
	a.monitor.stop()
	s := a.store.Settings()
	s.Monitor.Enabled = false
	_, _ = a.store.SaveSettings(s)
	return a.monitor.snapshot()
}

// GetMonitorState retourne l'état de la surveillance.
func (a *App) GetMonitorState() model.MonitorState {
	return a.monitor.snapshot()
}
