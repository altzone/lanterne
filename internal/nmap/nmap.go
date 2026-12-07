// Package nmap pilote un Nmap déjà installé sur le poste (facultatif).
//
// Lanterne n'embarque pas Nmap : s'il est présent, il complète l'analyse
// native par sa détection de système d'exploitation et sa base de signatures
// de services. La sortie est lue au format XML (-oX -).
package nmap

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Options règle l'analyse.
type Options struct {
	OSDetect      bool
	ServiceDetect bool
	// Ports à analyser ; vide = ports par défaut de Nmap. La détection de
	// système est plus fiable quand la liste contient au moins un port ouvert
	// et un port fermé.
	Ports   []int
	Timeout time.Duration // zéro : DefaultTimeout
}

// DefaultTimeout borne une analyse quand Options.Timeout est nul.
const DefaultTimeout = 3 * time.Minute

// ErrOSDetection est le code placé en tête de NmapResult.Error, sous la forme
// « code: détail », quand la détection de système n'a pas pu être faite
// (droits insuffisants, Npcap absent) et que l'analyse s'est repliée sur la
// seule détection de services.
const ErrOSDetection = "os_detection_unavailable"

// Clés ajoutées à Port.Extra.
const (
	ExtraInfo       = "nmap.extrainfo"  // précisions libres de Nmap sur le service
	ExtraOSType     = "nmap.ostype"     // système déduit du service ("Linux", "Windows"...)
	ExtraDeviceType = "nmap.devicetype" // type d'appareil déduit du service
	ExtraHostname   = "nmap.hostname"   // nom d'hôte annoncé par le service
	ExtraCPE        = "nmap.cpe"        // identifiants CPE, séparés par des espaces
)

const (
	versionTimeout = 5 * time.Second
	maxOutput      = 32 << 20 // sortie XML
	maxStderr      = 64 << 10
	maxOSMatches   = 5
)

var versionRe = regexp.MustCompile(`(?i)\bNmap version ([0-9][0-9A-Za-z.+_-]*)`)

// Find cherche nmap (chemin fourni, PATH, emplacements d'installation usuels).
// Un candidat n'est retenu que s'il répond à « --version ».
func Find(customPath string) (path, version string, ok bool) {
	for _, candidate := range candidates(customPath) {
		if v, err := probeVersion(candidate); err == nil {
			return candidate, v, true
		}
	}
	return "", "", false
}

// exeName est le nom de l'exécutable sur ce système.
func exeName() string {
	if runtime.GOOS == "windows" {
		return "nmap.exe"
	}
	return "nmap"
}

// candidates liste les chemins à essayer, sans doublon, dans l'ordre.
func candidates(customPath string) []string {
	var list []string
	add := func(p string) {
		if p != "" && !slices.Contains(list, p) {
			list = append(list, p)
		}
	}
	if p := strings.Trim(strings.TrimSpace(customPath), `"`); p != "" {
		if info, err := os.Stat(p); err == nil && info.IsDir() {
			p = filepath.Join(p, exeName()) // dossier d'installation
		}
		add(p)
	}
	if p, err := exec.LookPath("nmap"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		add(p)
	}
	if runtime.GOOS == "windows" {
		for _, env := range []string{"ProgramFiles(x86)", "ProgramFiles", "ProgramW6432"} {
			if dir := os.Getenv(env); dir != "" {
				add(filepath.Join(dir, "Nmap", "nmap.exe"))
			}
		}
	} else {
		for _, p := range []string{"/usr/bin/nmap", "/usr/local/bin/nmap", "/opt/homebrew/bin/nmap", "/opt/local/bin/nmap", "/snap/bin/nmap"} {
			add(p)
		}
	}
	return list
}

// probeVersion lance « nmap --version » et en extrait le numéro de version.
func probeVersion(path string) (string, error) {
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		return "", errors.New("exécutable introuvable")
	}
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	stdout, _, err := execute(ctx, path, []string{"--version"})
	if err != nil {
		return "", err
	}
	m := versionRe.FindSubmatch(stdout)
	if m == nil {
		return "", errors.New("ce programme n'est pas Nmap")
	}
	return string(m[1]), nil
}

// Run lance Nmap sur un hôte et analyse sa sortie XML.
//
// Si la détection de système échoue (droits insuffisants, Npcap absent),
// l'analyse est relancée avec la seule détection de services et
// NmapResult.Error l'indique (code ErrOSDetection). Une erreur n'est
// retournée que si aucun résultat n'est exploitable.
func Run(ctx context.Context, path, ip string, opts Options) (*model.NmapResult, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("nmap : chemin de l'exécutable non renseigné")
	}
	addr, err := parseAddr(ip)
	if err != nil {
		return nil, err
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()

	ranAt := time.Now()
	res, runErr := scan(ctx, path, addr, opts)
	if runErr != nil && opts.OSDetect && ctx.Err() == nil {
		var failed *scanError
		if errors.As(runErr, &failed) {
			// Nmap a refusé de travailler : sans doute la détection de
			// système, qui exige des droits que nous n'avons pas.
			fallback := opts
			fallback.OSDetect, fallback.ServiceDetect = false, true
			var err2 error
			if res, err2 = scan(ctx, path, addr, fallback); err2 == nil {
				res.Error = ErrOSDetection + ": " + failed.reason
				runErr = nil
			}
		}
	}
	if runErr != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("nmap : analyse interrompue : %w", ctx.Err())
		}
		return nil, runErr
	}
	res.RanAt = ranAt
	return res, nil
}

// parseAddr n'accepte qu'une adresse IP : ni nom, ni plage, ni rien qui
// puisse être pris pour une option de la ligne de commande.
func parseAddr(ip string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("nmap : adresse invalide %q", ip)
	}
	return addr, nil
}

// scanError : Nmap s'est exécuté mais a échoué de lui-même.
type scanError struct {
	reason string
}

func (e *scanError) Error() string { return "nmap : " + e.reason }

// scan exécute une analyse et en lit le résultat.
func scan(ctx context.Context, path string, addr netip.Addr, opts Options) (*model.NmapResult, error) {
	stdout, stderr, err := execute(ctx, path, buildArgs(addr, opts))
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) && ctx.Err() == nil {
			return nil, &scanError{reason: failureReason(stderr, stdout, err)}
		}
		return nil, fmt.Errorf("nmap : %w", err)
	}
	res, err := parseXML(stdout)
	if err != nil {
		return nil, &scanError{reason: err.Error()}
	}
	return res, nil
}

// buildArgs compose la ligne de commande.
func buildArgs(addr netip.Addr, opts Options) []string {
	// -oX - : XML sur la sortie standard ; -Pn : l'hôte est déjà connu comme
	// actif ; -n : pas de résolution DNS ; -T4 : cadence adaptée à un LAN.
	args := []string{"-oX", "-", "-Pn", "-n", "-T4"}
	if addr.Is6() && !addr.Is4In6() {
		args = append(args, "-6")
	}
	if opts.OSDetect {
		args = append(args, "-O", "--osscan-guess", "--max-os-tries", "2")
	}
	if opts.ServiceDetect {
		args = append(args, "-sV")
	}
	if spec := portSpec(opts.Ports); spec != "" {
		args = append(args, "-p", spec)
	}
	return append(args, addr.Unmap().String())
}

// portSpec compacte une liste de ports en « 22,80,8000-8010 ».
func portSpec(ports []int) string {
	var valid []int
	for _, p := range ports {
		if p >= 1 && p <= 65535 {
			valid = append(valid, p)
		}
	}
	slices.Sort(valid)
	valid = slices.Compact(valid)
	var parts []string
	for i := 0; i < len(valid); {
		j := i
		for j+1 < len(valid) && valid[j+1] == valid[j]+1 {
			j++
		}
		if j > i {
			parts = append(parts, strconv.Itoa(valid[i])+"-"+strconv.Itoa(valid[j]))
		} else {
			parts = append(parts, strconv.Itoa(valid[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, ",")
}

// execute lance le programme, fenêtre masquée, et retourne ses sorties
// bornées. Le processus est tué si le contexte expire.
func execute(ctx context.Context, path string, args []string) (stdout, stderr []byte, err error) {
	cmd := exec.CommandContext(ctx, path, args...)
	var out, errOut limitedBuffer
	out.max, errOut.max = maxOutput, maxStderr
	cmd.Stdout, cmd.Stderr = &out, &errOut
	cmd.WaitDelay = 2 * time.Second // ne pas rester suspendu aux tubes d'un processus tué
	hideWindow(cmd)
	err = cmd.Run()
	return out.buf.Bytes(), errOut.buf.Bytes(), err
}

// limitedBuffer accumule au plus max octets et ignore le reste.
type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		b.buf.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}

// failureReason extrait une ligne parlante des sorties d'un Nmap en échec.
func failureReason(stderr, stdout []byte, err error) string {
	var fallback string
	for _, line := range strings.Split(string(stderr), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.EqualFold(line, "QUITTING!") {
			continue
		}
		lower := strings.ToLower(line)
		if strings.Contains(lower, "requires root") || strings.Contains(lower, "raw socket") ||
			strings.Contains(lower, "npcap") || strings.Contains(lower, "privilege") {
			return clip(line)
		}
		if fallback == "" && !strings.HasPrefix(lower, "warning") {
			fallback = line
		}
	}
	if fallback != "" {
		return clip(fallback)
	}
	// Certaines erreurs ne figurent que dans le XML (<finished errormsg=...>).
	var doc xmlRun
	if xml.Unmarshal(stdout, &doc) == nil && doc.Stats.Finished.ErrorMsg != "" {
		return clip(doc.Stats.Finished.ErrorMsg)
	}
	return clip(err.Error())
}

func clip(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return s
}

// ---- sortie XML -------------------------------------------------------------

type xmlRun struct {
	Version string    `xml:"version,attr"`
	Hosts   []xmlHost `xml:"host"`
	Stats   struct {
		Finished struct {
			Exit     string `xml:"exit,attr"`
			ErrorMsg string `xml:"errormsg,attr"`
		} `xml:"finished"`
	} `xml:"runstats"`
}

type xmlHost struct {
	Ports []xmlPort `xml:"ports>port"`
	OS    struct {
		Matches []xmlOSMatch `xml:"osmatch"`
	} `xml:"os"`
}

type xmlPort struct {
	Protocol string `xml:"protocol,attr"`
	ID       string `xml:"portid,attr"` // texte : une valeur farfelue n'invalide pas tout le document
	State    struct {
		State string `xml:"state,attr"`
	} `xml:"state"`
	Service struct {
		Name       string   `xml:"name,attr"`
		Product    string   `xml:"product,attr"`
		Version    string   `xml:"version,attr"`
		ExtraInfo  string   `xml:"extrainfo,attr"`
		Tunnel     string   `xml:"tunnel,attr"`
		OSType     string   `xml:"ostype,attr"`
		DeviceType string   `xml:"devicetype,attr"`
		Hostname   string   `xml:"hostname,attr"`
		CPE        []string `xml:"cpe"`
	} `xml:"service"`
}

type xmlOSMatch struct {
	Name     string `xml:"name,attr"`
	Accuracy string `xml:"accuracy,attr"`
	Classes  []struct {
		Type   string `xml:"type,attr"`
		Vendor string `xml:"vendor,attr"`
		Family string `xml:"osfamily,attr"`
		Gen    string `xml:"osgen,attr"`
	} `xml:"osclass"`
}

// parseXML convertit la sortie « -oX » en NmapResult.
func parseXML(data []byte) (*model.NmapResult, error) {
	var doc xmlRun
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("sortie XML illisible : %v", err)
	}
	if doc.Stats.Finished.Exit == "error" {
		msg := doc.Stats.Finished.ErrorMsg
		if msg == "" {
			msg = "analyse en échec"
		}
		return nil, errors.New(clip(msg))
	}
	if len(doc.Hosts) == 0 {
		return nil, errors.New("aucun hôte dans la sortie de Nmap")
	}
	host := doc.Hosts[0]
	res := &model.NmapResult{Version: doc.Version}

	// Système : correspondances triées par Nmap, la meilleure d'abord.
	matches := slices.Clone(host.OS.Matches)
	slices.SortStableFunc(matches, func(a, b xmlOSMatch) int { return percent(b.Accuracy) - percent(a.Accuracy) })
	for _, m := range matches {
		name := clean(m.Name)
		if name == "" {
			continue
		}
		accuracy := percent(m.Accuracy)
		if res.OSName == "" {
			res.OSName = name
			res.OSAccuracy = accuracy
			if len(m.Classes) > 0 {
				res.OSFamily = clean(m.Classes[0].Family)
				res.DeviceType = clean(m.Classes[0].Type)
			}
		}
		if len(res.OSMatches) < maxOSMatches {
			res.OSMatches = append(res.OSMatches, fmt.Sprintf("%s (%d%%)", name, accuracy))
		}
	}

	osTypes := map[string]int{}
	for _, p := range host.Ports {
		number, err := strconv.Atoi(strings.TrimSpace(p.ID))
		if err != nil || p.State.State != "open" || number < 1 || number > 65535 {
			continue
		}
		port := model.Port{
			Number:  number,
			Proto:   strings.ToLower(clean(p.Protocol)),
			Product: clean(p.Service.Product),
			Version: clean(p.Service.Version),
			TLS:     p.Service.Tunnel == "ssl",
		}
		if port.Proto == "" {
			port.Proto = "tcp"
		}
		port.Service = serviceName(clean(p.Service.Name), port.TLS)
		extra := map[string]string{}
		set := func(key, value string) {
			if value = clean(value); value != "" {
				extra[key] = value
			}
		}
		set(ExtraInfo, p.Service.ExtraInfo)
		set(ExtraOSType, p.Service.OSType)
		set(ExtraDeviceType, p.Service.DeviceType)
		set(ExtraHostname, p.Service.Hostname)
		set(ExtraCPE, strings.Join(p.Service.CPE, " "))
		if len(extra) > 0 {
			port.Extra = extra
		}
		if t := extra[ExtraOSType]; t != "" {
			osTypes[t]++
		}
		if res.DeviceType == "" {
			res.DeviceType = extra[ExtraDeviceType]
		}
		res.Ports = append(res.Ports, port)
	}
	slices.SortStableFunc(res.Ports, func(a, b model.Port) int { return a.Number - b.Number })

	// Sans empreinte de système, les services donnent au moins la famille.
	if res.OSFamily == "" {
		best := 0
		for name, n := range osTypes {
			if n > best || n == best && name < res.OSFamily {
				res.OSFamily, best = name, n
			}
		}
	}
	return res, nil
}

// percent lit un pourcentage, borné à 0-100 (0 si illisible).
func percent(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return 0
	}
	return min(max(n, 0), 100)
}

// nmapNames aligne les noms de service de Nmap sur ceux de Lanterne.
var nmapNames = map[string]string{
	"microsoft-ds":  "smb",
	"ms-wbt-server": "rdp",
	"domain":        "dns",
	"ms-sql-s":      "mssql",
	"ms-sql-m":      "mssql-monitor",
	"printer":       "lpd",
	"http-alt":      "http",
	"https-alt":     "https",
	"kerberos-sec":  "kerberos",
	"wsman":         "winrm",
	"ssl":           "tls",
}

// tlsNames : nom d'un service quand Nmap le voit dans un tunnel TLS.
var tlsNames = map[string]string{
	"http": "https", "imap": "imaps", "pop3": "pop3s", "smtp": "smtps",
	"ftp": "ftps", "ldap": "ldaps", "telnet": "telnets", "mqtt": "mqtts",
	"sip": "sips", "": "tls",
}

// serviceName normalise un nom de service de Nmap.
func serviceName(name string, tunnel bool) string {
	name = strings.ToLower(name)
	if mapped, ok := nmapNames[name]; ok {
		name = mapped
	}
	if tunnel {
		if mapped, ok := tlsNames[name]; ok {
			return mapped
		}
	}
	return name
}

// clean retire les caractères de contrôle et borne la longueur.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200])
	}
	return s
}
