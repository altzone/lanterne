// Package diag vérifie, sur le poste, chaque mécanisme dont le scan dépend :
// ARP, ICMP, TCP, UDP et multicast, capture, chiffrement, session Windows, lecture
// de la passerelle. Le rapport dit ce qui marche, ce qui échoue et pourquoi,
// sans rien modifier sur le réseau.
//
// Le rapport est fait pour être transmis : les adresses MAC y sont réduites
// à leur préfixe constructeur, et ni l'adresse IP publique, ni le nom du
// poste, ni le nom du compte n'y figurent.
package diag

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/discovery"
	"github.com/altzone/lanterne/internal/hostdisc"
	"github.com/altzone/lanterne/internal/igd"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/netinfo"
	"github.com/altzone/lanterne/internal/nmap"
	"github.com/altzone/lanterne/internal/secret"
	"github.com/altzone/lanterne/internal/shares"
)

// États d'une vérification.
const (
	OK   = "ok"   // fonctionne
	Warn = "warn" // fonctionne en partie, ou résultat inhabituel
	Fail = "fail" // ne fonctionne pas
	Info = "info" // constat sans jugement (composant facultatif absent...)
)

// Check est le résultat d'une vérification.
type Check struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Detail string `json:"detail"`
	Ms     int64  `json:"ms"`
}

// Report est le rapport complet.
type Report struct {
	Version    string    `json:"version"`
	OS         string    `json:"os"`
	Arch       string    `json:"arch"`
	System     string    `json:"system"`
	Time       time.Time `json:"time"`
	DurationMs int64     `json:"durationMs"`
	Checks     []Check   `json:"checks"`
	Text       string    `json:"text"` // le rapport en texte, prêt à transmettre
}

// Options règle le diagnostic.
type Options struct {
	Version  string
	DataDir  string       // dossier de données à éprouver
	NmapPath string       // chemin de Nmap choisi dans les réglages
	Notify   func() error // envoie une notification de test (facultatif)
	Notes    string       // texte ajouté à la fin du rapport (arrêt brutal précédent...)
	Skip     []string     // vérifications à ne pas lancer (identifiants de IDs)

	OnStart func(id string) // appelé avant chaque vérification
	OnCheck func(c Check)   // appelé après chaque vérification
}

// IDs liste les vérifications, dans l'ordre d'exécution.
func IDs() []string {
	out := make([]string, len(steps))
	for i, s := range steps {
		out[i] = s.id
	}
	return out
}

type state struct {
	opts Options
	net  *model.Network // interface par défaut
	gw   netip.Addr     // passerelle par défaut
	self netip.Addr     // adresse locale sur cette interface
}

type step struct {
	id      string
	timeout time.Duration
	run     func(ctx context.Context, st *state) (status, detail string)
}

var steps = []step{
	{"system", 5 * time.Second, checkSystem},
	{"network", 5 * time.Second, checkNetwork},
	{"storage", 5 * time.Second, checkStorage},
	{"secrets", 5 * time.Second, checkSecrets},
	{"icmp", 6 * time.Second, checkICMP},
	{"arp", 8 * time.Second, checkARP},
	{"neighbors", 5 * time.Second, checkNeighbors},
	{"tcp", 12 * time.Second, checkTCP},
	{"udp", 5 * time.Second, checkUDP},
	{"sweep", 40 * time.Second, checkSweep},
	{"announce", 10 * time.Second, checkAnnounce},
	{"capture", 5 * time.Second, checkCapture},
	{"gateway", 20 * time.Second, checkGateway},
	{"shares", 15 * time.Second, checkShares},
	{"nmap", 8 * time.Second, checkNmap},
	{"notify", 15 * time.Second, checkNotify},
}

// Run exécute toutes les vérifications, l'une après l'autre. Une
// vérification qui dépasse son délai ou qui panique est notée en échec et
// n'arrête pas les suivantes.
func Run(ctx context.Context, opts Options) Report {
	start := time.Now()
	rep := Report{
		Version: opts.Version, OS: runtime.GOOS, Arch: runtime.GOARCH,
		System: systemInfo(), Time: start,
	}
	st := &state{opts: opts}
	for _, s := range steps {
		if ctx.Err() != nil {
			break
		}
		if opts.OnStart != nil {
			opts.OnStart(s.id)
		}
		var c Check
		if slices.Contains(opts.Skip, s.id) {
			c = Check{ID: s.id, Status: Info, Detail: "vérification non lancée (demandé)"}
		} else {
			c = runStep(ctx, s, st)
		}
		rep.Checks = append(rep.Checks, c)
		if opts.OnCheck != nil {
			opts.OnCheck(c)
		}
	}
	rep.DurationMs = time.Since(start).Milliseconds()
	rep.Text = rep.text()
	if opts.Notes != "" {
		rep.Text += "\n" + opts.Notes
	}
	return rep
}

func runStep(ctx context.Context, s step, st *state) Check {
	sctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	type result struct{ status, detail string }
	done := make(chan result, 1)
	start := time.Now()
	go func() {
		defer func() {
			if r := recover(); r != nil {
				done <- result{Fail, fmt.Sprintf("panique : %v", r)}
			}
		}()
		status, detail := s.run(sctx, st)
		done <- result{status, detail}
	}()
	var res result
	select {
	case res = <-done:
	case <-time.After(s.timeout + 2*time.Second):
		// L'appel ne rend pas la main : on le note et on continue sans lui.
		res = result{Fail, fmt.Sprintf("aucune réponse après %s (appel bloqué)", s.timeout+2*time.Second)}
	}
	return Check{ID: s.id, Status: res.status, Detail: res.detail, Ms: time.Since(start).Milliseconds()}
}

// --- Vérifications ---

func checkSystem(context.Context, *state) (string, string) {
	return Info, fmt.Sprintf("%s ; %s/%s ; %s ; %d processeurs", systemInfo(), runtime.GOOS, runtime.GOARCH, runtime.Version(), runtime.NumCPU())
}

func checkNetwork(_ context.Context, st *state) (string, string) {
	nets, err := netinfo.Networks()
	if err != nil {
		return Fail, "lecture des interfaces : " + err.Error()
	}
	if len(nets) == 0 {
		return Fail, "aucune interface IPv4 active"
	}
	def := netinfo.Default(nets)
	if def == nil {
		return Warn, fmt.Sprintf("%d interface(s), aucune par défaut", len(nets))
	}
	st.net = def
	st.self, _ = netip.ParseAddr(def.IP)
	st.gw, _ = netip.ParseAddr(def.Gateway)
	detail := fmt.Sprintf("%d interface(s) ; défaut : %s (%s) %s/%d", len(nets), def.Name, def.Kind, def.IP, def.PrefixLen)
	if !st.gw.IsValid() {
		return Warn, detail + " ; pas de passerelle"
	}
	return OK, detail + fmt.Sprintf(" ; passerelle %s ; %d DNS", def.Gateway, len(def.DNS))
}

func checkStorage(_ context.Context, st *state) (string, string) {
	dir := st.opts.DataDir
	if dir == "" {
		return Info, "dossier de données non précisé"
	}
	f, err := os.CreateTemp(dir, "diag-*.tmp")
	if err != nil {
		return Fail, "écriture impossible dans le dossier de données : " + lastPart(err)
	}
	name := f.Name()
	_, werr := f.WriteString("lanterne")
	f.Close()
	os.Remove(name)
	if werr != nil {
		return Fail, "écriture impossible : " + lastPart(werr)
	}
	return OK, "dossier de données accessible en écriture (" + filepath.Base(dir) + ")"
}

func checkSecrets(context.Context, *state) (string, string) {
	if !secret.Supported() {
		return Info, "pas de chiffrement des mots de passe sur ce système"
	}
	how := "DPAPI"
	if runtime.GOOS == "darwin" {
		how = "trousseau macOS"
	}
	const sample = "lanterne-diagnostic-é"
	sealed, err := secret.Seal(sample)
	if err != nil {
		return Fail, how + " : " + lastPart(err) + " ; les mots de passe saisis ne seront pas enregistrés"
	}
	if !secret.Sealed(sealed) {
		return Fail, how + " : la valeur n'a pas été chiffrée"
	}
	if back, err := secret.Open(sealed); err != nil || back != sample {
		return Fail, how + " : la valeur chiffrée n'est pas relue"
	}
	return OK, "chiffrement et relecture corrects (" + how + ")"
}

func checkICMP(ctx context.Context, st *state) (string, string) {
	lo := netip.MustParseAddr("127.0.0.1")
	rtt, ttl, ok := hostdisc.Ping(ctx, lo, time.Second)
	if !ok {
		return Fail, "pas de réponse de la boucle locale (127.0.0.1)"
	}
	detail := fmt.Sprintf("boucle locale %s (TTL %d)", ms(rtt), ttl)
	if !st.gw.IsValid() {
		return OK, detail
	}
	rtt, ttl, ok = hostdisc.Ping(ctx, st.gw, 1500*time.Millisecond)
	if !ok {
		return Warn, detail + " ; la passerelle ne répond pas à l'ICMP"
	}
	return OK, detail + fmt.Sprintf(" ; passerelle %s (TTL %d)", ms(rtt), ttl)
}

func checkARP(_ context.Context, st *state) (string, string) {
	if runtime.GOOS != "windows" {
		return Info, "ARP actif réservé à Windows : la table ARP du système est lue après les sondes"
	}
	if !st.gw.IsValid() {
		return Warn, "pas de passerelle à interroger"
	}
	mac, err := hostdisc.ARPLookup(st.gw, st.self)
	if err != nil {
		return Fail, fmt.Sprintf("passerelle %s : %v", st.gw, err)
	}
	return OK, fmt.Sprintf("passerelle %s → %s", st.gw, maskMAC(mac))
}

func checkNeighbors(_ context.Context, st *state) (string, string) {
	table := hostdisc.Neighbors()
	if len(table) == 0 {
		return Warn, "table de voisinage vide ou illisible"
	}
	detail := fmt.Sprintf("%d entrée(s)", len(table))
	if st.gw.IsValid() {
		mac := ""
		for _, n := range table {
			if n.IP == st.gw {
				mac = n.MAC
			}
		}
		if mac != "" {
			detail += " ; passerelle présente (" + maskMAC(mac) + ")"
		} else {
			detail += " ; passerelle absente de la table"
		}
	}
	return OK, detail
}

func checkTCP(ctx context.Context, st *state) (string, string) {
	// Un port local fermé : le refus doit être reconnu, et vite.
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return Fail, "ouverture d'un port local : " + lastPart(err)
	}
	addr := l.Addr().String()
	l.Close()
	start := time.Now()
	d := net.Dialer{Timeout: 5 * time.Second}
	c, err := d.DialContext(ctx, "tcp4", addr)
	took := time.Since(start)
	status := OK
	var detail string
	switch {
	case err == nil:
		c.Close()
		detail = "port local fermé : connexion acceptée (inattendu)"
		status = Warn
	case hostdisc.IsRefused(err):
		detail = "refus d'un port fermé reconnu en " + ms(took)
	default:
		detail = fmt.Sprintf("refus d'un port fermé non reconnu (%s, %s)", lastPart(err), ms(took))
		status = Fail
	}
	if !st.gw.IsValid() {
		return status, detail
	}
	// La passerelle : ouvert, fermé ou filtré, sur trois ports courants.
	type res struct {
		port  int
		state string
	}
	ports := []int{53, 80, 443}
	out := make([]res, len(ports))
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(i, p int) {
			defer wg.Done()
			d := net.Dialer{Timeout: 3 * time.Second}
			c, err := d.DialContext(ctx, "tcp4", net.JoinHostPort(st.gw.String(), strconv.Itoa(p)))
			switch {
			case err == nil:
				c.Close()
				out[i] = res{p, "ouvert"}
			case hostdisc.IsRefused(err):
				out[i] = res{p, "fermé"}
			default:
				out[i] = res{p, "sans réponse"}
			}
		}(i, p)
	}
	wg.Wait()
	parts := make([]string, len(out))
	for i, r := range out {
		parts[i] = fmt.Sprintf("%d %s", r.port, r.state)
	}
	return status, detail + " ; passerelle : " + strings.Join(parts, ", ")
}

func checkUDP(_ context.Context, st *state) (string, string) {
	conn, err := net.ListenUDP("udp4", nil)
	if err != nil {
		return Fail, "ouverture d'une socket UDP : " + lastPart(err)
	}
	conn.Close()

	// Port UDP fermé : le système signale-t-il le refus ? (Sinon une sonde
	// SNMP sans réponse attend tout son délai : plus lent, pas faux.)
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return Warn, "socket UDP ouverte ; port local de test indisponible"
	}
	closed := probe.LocalAddr().(*net.UDPAddr)
	probe.Close()
	c, err := net.DialUDP("udp4", nil, closed)
	if err != nil {
		return Warn, "socket UDP ouverte ; connexion locale impossible : " + lastPart(err)
	}
	defer c.Close()
	start := time.Now()
	_, _ = c.Write([]byte{0})
	_ = c.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
	_, err = c.Read(make([]byte, 16))
	var ne net.Error
	if err != nil && !(asNetError(err, &ne) && ne.Timeout()) {
		return OK, fmt.Sprintf("socket UDP ouverte ; refus d'un port fermé signalé en %s (%s)", ms(time.Since(start)), lastPart(err))
	}
	return OK, "socket UDP ouverte ; un port fermé reste silencieux"
}

func checkSweep(ctx context.Context, st *state) (string, string) {
	if st.net == nil || !st.self.IsValid() {
		return Warn, "pas d'interface par défaut"
	}
	prefix, err := netip.ParsePrefix(st.net.CIDR)
	if err != nil {
		return Warn, "sous-réseau illisible : " + st.net.CIDR
	}
	scope := prefix
	if prefix.Bits() < 24 {
		// Réseau plus grand qu'un /24 : seul le /24 du poste est balayé.
		scope = netip.PrefixFrom(st.self, 24).Masked()
	}
	var targets []netip.Addr
	for a := scope.Addr(); scope.Contains(a) && len(targets) < 256; a = a.Next() {
		targets = append(targets, a)
	}
	if len(targets) > 2 {
		targets = targets[1 : len(targets)-1] // sans l'adresse de réseau ni la diffusion
	}
	var (
		mu      sync.Mutex
		hosts   = map[netip.Addr]hostdisc.Host{}
		methods = map[string]int{}
	)
	start := time.Now()
	hostdisc.Sweep(ctx, targets, hostdisc.Options{Links: []hostdisc.Link{{Prefix: prefix, Source: st.self, Index: st.net.Index}}}, func(h hostdisc.Host) {
		mu.Lock()
		defer mu.Unlock()
		prev, seen := hosts[h.IP]
		if !seen {
			methods[h.Method]++
		}
		if h.MAC == "" {
			h.MAC = prev.MAC
		}
		hosts[h.IP] = h
	}, nil)
	took := time.Since(start)
	mu.Lock()
	defer mu.Unlock()
	withMAC := 0
	for _, h := range hosts {
		if h.MAC != "" {
			withMAC++
		}
	}
	detail := fmt.Sprintf("%d hôte(s) sur %d adresses en %s ; %d avec adresse MAC ; %s",
		len(hosts), len(targets), secs(took), withMAC, counts(methods))
	switch {
	case ctx.Err() != nil:
		return Fail, "balayage interrompu au bout de " + secs(took) + " ; " + detail
	case len(hosts) == 0:
		return Fail, detail
	case len(hosts) == 1 || withMAC == 0:
		return Warn, detail
	}
	return OK, detail
}

func checkAnnounce(ctx context.Context, st *state) (string, string) {
	opts := discovery.Options{Duration: 4 * time.Second}
	var (
		mu     sync.Mutex
		logs   []string
		counts = map[string]int{}
		hosts  = map[string]bool{}
	)
	if st.net != nil {
		if ifc, err := net.InterfaceByIndex(st.net.Index); err == nil {
			opts.Interface = ifc
		}
		opts.LocalIP = net.ParseIP(st.net.IP).To4()
		if _, ipn, err := net.ParseCIDR(st.net.CIDR); err == nil {
			opts.Subnet = ipn
		}
	}
	// Sans capture : elle a sa propre vérification.
	for _, p := range discovery.Protocols() {
		if !p.NeedsCapture {
			opts.Protocols = append(opts.Protocols, p.ID)
		}
	}
	opts.Logf = func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		if len(logs) < 4 {
			logs = append(logs, clip(fmt.Sprintf(format, args...), 120))
		}
	}
	err := discovery.Run(ctx, opts, func(f discovery.Finding) {
		mu.Lock()
		defer mu.Unlock()
		counts[f.Protocol]++
		if f.IP != "" && f.IP != st.net0IP() {
			hosts[f.IP] = true
		}
	})
	mu.Lock()
	defer mu.Unlock()
	if err != nil {
		return Fail, "aucun protocole n'a démarré : " + lastPart(err) + notes(logs)
	}
	if len(counts) == 0 {
		return Warn, "aucune annonce reçue en 4 s (pare-feu du système, ou réseau sans mDNS / SSDP / NetBIOS)" + notes(logs)
	}
	status := OK
	if len(hosts) == 0 {
		// Seul le poste s'est entendu lui-même.
		status = Warn
	}
	return status, fmt.Sprintf("%d appareil(s) entendu(s) ; %s", len(hosts), countsOf(counts)) + notes(logs)
}

func (st *state) net0IP() string {
	if st.net == nil {
		return ""
	}
	return st.net.IP
}

func checkCapture(ctx context.Context, st *state) (string, string) {
	ok, detail := discovery.CaptureAvailable()
	if !ok {
		return Info, "capture indisponible (LLDP et CDP ne seront pas écoutés) : " + clip(detail, 200)
	}
	// La bibliothèque est là ; reste à savoir si la carte se laisse ouvrir.
	err := discovery.CaptureProbe(ctx, net.ParseIP(st.net0IP()))
	if err != nil {
		_, detail = discovery.CaptureAvailable() // porte la raison de l'échec
		return Warn, clip(detail, 300)
	}
	_, detail = discovery.CaptureAvailable()
	return OK, clip(detail, 140) + " ; ouverture de la carte réussie"
}

func checkGateway(ctx context.Context, st *state) (string, string) {
	if !st.gw.IsValid() {
		return Info, "pas de passerelle"
	}
	gw := st.gw.String()
	var parts []string
	locs := igd.Locate(ctx, gw, 1500*time.Millisecond)
	if len(locs) == 0 {
		parts = append(parts, "UPnP : pas de réponse")
	} else {
		info, err := igd.Read(ctx, gw, locs, igd.Options{Budget: 8 * time.Second})
		switch {
		case err != nil:
			parts = append(parts, "UPnP : "+lastPart(err))
		case info == nil:
			parts = append(parts, fmt.Sprintf("UPnP : %d description(s), aucune de passerelle", len(locs)))
		default:
			p := fmt.Sprintf("UPnP : %d service(s), adresse publique %s, %d redirection(s)",
				len(info.Services), yesNo(info.ExternalIP != "", "lue", "non lue"), len(info.PortMappings))
			if info.AllowsPortMapping {
				p += ", ouverture de ports permise"
			}
			if n := len(info.Errors); n > 0 {
				p += fmt.Sprintf(", %d lecture(s) en échec", n)
			}
			parts = append(parts, p)
		}
	}
	if pmp := igd.NATPMP(ctx, gw, time.Second); pmp != nil {
		parts = append(parts, "NAT-PMP : répond")
	} else {
		parts = append(parts, "NAT-PMP : pas de réponse")
	}
	return Info, strings.Join(parts, " ; ")
}

func checkShares(ctx context.Context, _ *state) (string, string) {
	if !shares.SessionAvailable() {
		return Info, "session Windows indisponible sur ce système"
	}
	// Le poste lui-même : éprouve la liste des partages par la session en
	// cours, sans rien présenter à un autre hôte.
	c, err := (&net.Dialer{Timeout: 1500 * time.Millisecond}).DialContext(ctx, "tcp4", "127.0.0.1:445")
	if err != nil {
		return Info, "session Windows disponible ; le service de partage du poste n'écoute pas (445), essai local impossible"
	}
	c.Close()
	scan, err := shares.SMB(ctx, "127.0.0.1", shares.Options{UseSession: true, Timeout: 3 * time.Second, Budget: 10 * time.Second})
	switch {
	case err != nil:
		return Fail, "liste des partages du poste : " + lastPart(err)
	case scan == nil:
		return Warn, "le poste n'a pas répondu en SMB 2"
	case scan.Auth == "":
		return Fail, "liste des partages du poste refusée : " + strings.Join(scan.Errors, ", ")
	}
	detail := fmt.Sprintf("%d partage(s) listé(s) sur le poste (%s)", len(scan.Shares), scan.Auth)
	if len(scan.Errors) > 0 {
		detail += " ; " + strings.Join(scan.Errors, ", ")
	}
	return OK, detail
}

func checkNmap(_ context.Context, st *state) (string, string) {
	_, version, ok := nmap.Find(st.opts.NmapPath)
	if !ok {
		return Info, "Nmap absent (facultatif)"
	}
	return OK, "Nmap " + version
}

func checkNotify(_ context.Context, st *state) (string, string) {
	if st.opts.Notify == nil {
		return Info, "notification de test non envoyée dans ce mode"
	}
	if err := st.opts.Notify(); err != nil {
		return Fail, "notification Windows : " + clip(err.Error(), 200)
	}
	return OK, "notification de test envoyée : elle doit s'être affichée à l'écran"
}

// --- Rapport en texte ---

var labels = map[string]string{
	"system":    "Système",
	"network":   "Interfaces réseau",
	"storage":   "Dossier de données",
	"secrets":   "Chiffrement des mots de passe",
	"icmp":      "Ping (ICMP)",
	"arp":       "ARP",
	"neighbors": "Table de voisinage",
	"tcp":       "Sondes TCP",
	"udp":       "Sockets UDP",
	"sweep":     "Détection des hôtes",
	"announce":  "Protocoles d'annonce",
	"capture":   "Capture de niveau 2 (Npcap)",
	"gateway":   "Passerelle",
	"shares":    "Partages par la session",
	"nmap":      "Nmap",
	"notify":    "Notifications",
}

// Label donne le nom français d'une vérification.
func Label(id string) string {
	if l, ok := labels[id]; ok {
		return l
	}
	return id
}

var tags = map[string]string{OK: "OK", Warn: "ATTENTION", Fail: "ÉCHEC", Info: "INFO"}

// Header donne l'en-tête du rapport en texte.
func (r Report) Header() string {
	return fmt.Sprintf("Lanterne %s — diagnostic du %s\n%s/%s — %s\n",
		r.Version, r.Time.Format("2006-01-02 15:04:05"), r.OS, r.Arch, r.System)
}

// Line donne la ligne de texte d'une vérification.
func (c Check) Line() string {
	return fmt.Sprintf("[%-9s] %-30s %s (%s)", tags[c.Status], Label(c.ID), c.Detail, ms(time.Duration(c.Ms)*time.Millisecond))
}

func (r Report) text() string {
	var b strings.Builder
	b.WriteString(r.Header())
	b.WriteString("\n")
	n := map[string]int{}
	for _, c := range r.Checks {
		n[c.Status]++
		b.WriteString(c.Line())
		b.WriteString("\n")
	}
	fmt.Fprintf(&b, "\n%d OK, %d attention, %d échec, %d info — %s\n", n[OK], n[Warn], n[Fail], n[Info], secs(time.Duration(r.DurationMs)*time.Millisecond))
	return b.String()
}

// --- Utilitaires ---

// maskMAC ne garde que le préfixe constructeur d'une adresse MAC.
func maskMAC(mac string) string {
	if len(mac) != 17 {
		return "(adresse)"
	}
	return mac[:8] + ":xx:xx:xx"
}

func ms(d time.Duration) string {
	switch {
	case d < time.Millisecond:
		return "<1 ms"
	case d < 10*time.Second:
		return strconv.FormatInt(d.Milliseconds(), 10) + " ms"
	}
	return secs(d)
}

func secs(d time.Duration) string {
	return strings.Replace(strconv.FormatFloat(d.Seconds(), 'f', 1, 64), ".", ",", 1) + " s"
}

func yesNo(v bool, yes, no string) string {
	if v {
		return yes
	}
	return no
}

func counts(m map[string]int) string { return countsOf(m) }

// countsOf rend « mdns 12, ssdp 5 », du plus fréquent au plus rare.
func countsOf(m map[string]int) string {
	if len(m) == 0 {
		return "aucun"
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = fmt.Sprintf("%s %d", k, m[k])
	}
	return strings.Join(parts, ", ")
}

func notes(logs []string) string {
	if len(logs) == 0 {
		return ""
	}
	return " ; journal : " + strings.Join(logs, " | ")
}

func clip(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > max {
		return string(r[:max]) + "…"
	}
	return s
}

// lastPart garde la cause d'une erreur réseau, sans les adresses qui la
// précèdent (« dial tcp 127.0.0.1:1: connect: connection refused »).
func lastPart(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && i+2 < len(s) {
		return clip(s[i+2:], 160)
	}
	return clip(s, 160)
}

func asNetError(err error, target *net.Error) bool {
	for err != nil {
		if ne, ok := err.(net.Error); ok {
			*target = ne
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
