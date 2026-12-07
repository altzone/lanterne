package nmap

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

func fixture(t testing.TB, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func findPort(res *model.NmapResult, number int, proto string) *model.Port {
	for i := range res.Ports {
		if res.Ports[i].Number == number && res.Ports[i].Proto == proto {
			return &res.Ports[i]
		}
	}
	return nil
}

func TestParseFull(t *testing.T) {
	t.Parallel()
	res, err := parseXML(fixture(t, "full.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "7.95" {
		t.Errorf("version %q", res.Version)
	}
	if res.OSName != "MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3)" || res.OSAccuracy != 96 {
		t.Errorf("système : %q %d", res.OSName, res.OSAccuracy)
	}
	if res.OSFamily != "RouterOS" || res.DeviceType != "router" {
		t.Errorf("famille %q, type %q", res.OSFamily, res.DeviceType)
	}
	wantMatches := []string{
		"MikroTik RouterOS 7.2 - 7.5 (Linux 5.6.3) (96%)",
		"Linux 5.0 - 5.14 (93%)",
		"OpenWrt 21.02 (Linux 5.4) (91%)",
		"Linux 4.15 - 5.19 (90%)",
		"Linux 2.6.32 - 3.13 (89%)",
	}
	if !slices.Equal(res.OSMatches, wantMatches) {
		t.Errorf("correspondances : %q", res.OSMatches)
	}

	// Ports ouverts seulement, triés ; ni fermés, ni filtrés, ni « open|filtered ».
	var numbers []int
	for _, p := range res.Ports {
		numbers = append(numbers, p.Number)
	}
	if !slices.Equal(numbers, []int{22, 53, 80, 161, 443, 445, 993, 8291}) {
		t.Errorf("ports : %v", numbers)
	}

	ssh := findPort(res, 22, "tcp")
	if ssh == nil || ssh.Service != "ssh" || ssh.Product != "OpenSSH" || ssh.Version != "9.6p1 Ubuntu 3ubuntu13.5" || ssh.TLS {
		t.Fatalf("ssh : %+v", ssh)
	}
	if ssh.Extra[ExtraInfo] != "Ubuntu Linux; protocol 2.0" || ssh.Extra[ExtraOSType] != "Linux" ||
		ssh.Extra[ExtraCPE] != "cpe:/a:openbsd:openssh:9.6p1 cpe:/o:linux:linux_kernel" {
		t.Errorf("ssh, compléments : %v", ssh.Extra)
	}
	if p := findPort(res, 53, "tcp"); p == nil || p.Service != "dns" || p.Product != "dnsmasq" {
		t.Errorf("dns : %+v", p)
	}
	if p := findPort(res, 80, "tcp"); p == nil || p.Service != "http" || p.TLS || p.Extra != nil {
		t.Errorf("http : %+v", p)
	}
	if p := findPort(res, 443, "tcp"); p == nil || p.Service != "https" || !p.TLS || p.Product != "nginx" || p.Version != "1.24.0" {
		t.Errorf("https : %+v", p)
	}
	if p := findPort(res, 993, "tcp"); p == nil || p.Service != "imaps" || !p.TLS {
		t.Errorf("imaps : %+v", p)
	}
	smb := findPort(res, 445, "tcp")
	if smb == nil || smb.Service != "smb" || smb.Product != "Samba smbd" || smb.Extra[ExtraHostname] != "ROUTER" || smb.Extra[ExtraInfo] != "workgroup: WORKGROUP" {
		t.Errorf("smb : %+v", smb)
	}
	if p := findPort(res, 161, "udp"); p == nil || p.Service != "snmp" || p.Extra[ExtraInfo] != "public" {
		t.Errorf("snmp : %+v", p)
	}
	if p := findPort(res, 8291, "tcp"); p == nil || p.Service != "unknown" || p.Product != "" {
		t.Errorf("port inconnu : %+v", p)
	}
}

func TestParseServicesOnly(t *testing.T) {
	t.Parallel()
	res, err := parseXML(fixture(t, "services.xml"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Version != "7.94SVN" || res.OSName != "" || res.OSAccuracy != 0 || len(res.OSMatches) != 0 {
		t.Errorf("résultat : %+v", res)
	}
	// Sans empreinte, la famille vient des services (Windows ×4, Linux ×1).
	if res.OSFamily != "Windows" || res.DeviceType != "printer" {
		t.Errorf("famille %q, type %q", res.OSFamily, res.DeviceType)
	}
	if len(res.Ports) != 6 {
		t.Fatalf("ports : %+v", res.Ports)
	}
	if p := findPort(res, 3389, "tcp"); p == nil || p.Service != "rdp" || p.Product != "Microsoft Terminal Services" {
		t.Errorf("rdp : %+v", p)
	}
	if p := findPort(res, 445, "tcp"); p == nil || p.Service != "smb" || p.Extra != nil {
		t.Errorf("smb : %+v", p)
	}
	if p := findPort(res, 139, "tcp"); p == nil || p.Service != "netbios-ssn" {
		t.Errorf("netbios : %+v", p)
	}
}

func TestParseErrors(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"vide":       "",
		"pas du XML": "Starting Nmap 7.95 ( https://nmap.org )\nNmap done",
		"tronqué":    `<?xml version="1.0"?><nmaprun version="7.95"><host><ports><port protocol="tcp" portid="22"><state state="open"/>`,
		"sans hôte":  `<nmaprun version="7.95"><runstats><finished exit="success"/><hosts up="0" down="0" total="0"/></runstats></nmaprun>`,
		"en échec":   `<nmaprun version="7.95"><host><ports/></host><runstats><finished exit="error" errormsg="Error resolving name"/></runstats></nmaprun>`,
	}
	for name, input := range cases {
		res, err := parseXML([]byte(input))
		if err == nil || res != nil {
			t.Errorf("%s : erreur attendue, obtenu %+v", name, res)
		}
	}
	if _, err := parseXML([]byte(cases["en échec"])); err == nil || !strings.Contains(err.Error(), "Error resolving name") {
		t.Errorf("message d'échec : %v", err)
	}
}

func TestParseSanitizes(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("A", 5000)
	input := `<nmaprun version="7.95"><host><ports>
<port protocol="tcp" portid="0"><state state="open"/></port>
<port protocol="tcp" portid="70000"><state state="open"/></port>
<port protocol="tcp" portid="abc"><state state="open"/></port>
<port protocol="tcp"><state state="open"/></port>
<port protocol="TCP" portid="22"><state state="open"/><service name="SSH" product="x&#10;y&#9;z" version="` + long + `"/></port>
<port portid="23"><state state="open"/></port>
<port protocol="tcp" portid="8443"><state state="open"/><service name="ssl" tunnel="ssl"/></port>
<port protocol="tcp" portid="9443"><state state="open"/><service tunnel="ssl"/></port>
</ports><os><osmatch name="" accuracy="100"/><osmatch name="BSD" accuracy="beaucoup"/><osmatch name="Linux" accuracy="250"/></os></host></nmaprun>`
	res, err := parseXML([]byte(input))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Ports) != 4 {
		t.Fatalf("ports : %+v", res.Ports)
	}
	ssh := findPort(res, 22, "tcp")
	if ssh == nil || ssh.Service != "ssh" || ssh.Product != "x y z" || len(ssh.Version) != 200 {
		t.Errorf("ssh : %+v", ssh)
	}
	if p := findPort(res, 23, "tcp"); p == nil || p.Service != "" {
		t.Errorf("protocole par défaut : %+v", res.Ports)
	}
	for _, n := range []int{8443, 9443} {
		if p := findPort(res, n, "tcp"); p == nil || p.Service != "tls" || !p.TLS {
			t.Errorf("port %d : %+v", n, p)
		}
	}
	if res.OSName != "Linux" || res.OSAccuracy != 100 || !slices.Equal(res.OSMatches, []string{"Linux (100%)", "BSD (0%)"}) {
		t.Errorf("système : %q %d %q", res.OSName, res.OSAccuracy, res.OSMatches)
	}
}

func TestServiceName(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name   string
		tunnel bool
		want   string
	}{
		{"http", false, "http"}, {"http", true, "https"}, {"https", false, "https"},
		{"HTTP-Alt", false, "http"}, {"microsoft-ds", false, "smb"}, {"ms-wbt-server", true, "rdp"},
		{"domain", false, "dns"}, {"ldap", true, "ldaps"}, {"smtp", true, "smtps"},
		{"wsman", false, "winrm"}, {"postgresql", false, "postgresql"}, {"", false, ""}, {"", true, "tls"},
		{"mysql", true, "mysql"},
	}
	for _, c := range cases {
		if got := serviceName(c.name, c.tunnel); got != c.want {
			t.Errorf("serviceName(%q, %v) = %q, attendu %q", c.name, c.tunnel, got, c.want)
		}
	}
}

func TestPortSpec(t *testing.T) {
	t.Parallel()
	cases := []struct {
		ports []int
		want  string
	}{
		{nil, ""},
		{[]int{80}, "80"},
		{[]int{443, 22, 80, 22}, "22,80,443"},
		{[]int{1, 2, 3, 5, 7, 8, 100}, "1-3,5,7-8,100"},
		{[]int{0, -5, 70000, 65535, 65534}, "65534-65535"},
		{[]int{0, 99999}, ""},
	}
	for _, c := range cases {
		if got := portSpec(c.ports); got != c.want {
			t.Errorf("portSpec(%v) = %q, attendu %q", c.ports, got, c.want)
		}
	}
}

func TestBuildArgs(t *testing.T) {
	t.Parallel()
	cases := []struct {
		ip   string
		opts Options
		want string
	}{
		{"192.168.1.1", Options{}, "-oX - -Pn -n -T4 192.168.1.1"},
		{"192.168.1.1", Options{OSDetect: true}, "-oX - -Pn -n -T4 -O --osscan-guess --max-os-tries 2 192.168.1.1"},
		{"192.168.1.1", Options{ServiceDetect: true, Ports: []int{80, 22, 23}}, "-oX - -Pn -n -T4 -sV -p 22-23,80 192.168.1.1"},
		{"fe80::1", Options{OSDetect: true, ServiceDetect: true}, "-oX - -Pn -n -T4 -6 -O --osscan-guess --max-os-tries 2 -sV fe80::1"},
		{"::ffff:192.168.1.9", Options{}, "-oX - -Pn -n -T4 192.168.1.9"},
	}
	for _, c := range cases {
		addr, err := parseAddr(c.ip)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(buildArgs(addr, c.opts), " "); got != c.want {
			t.Errorf("%s %+v :\n  %s\nattendu :\n  %s", c.ip, c.opts, got, c.want)
		}
	}
}

func TestRunRejectsBadInput(t *testing.T) {
	for _, ip := range []string{"", "-iL /etc/passwd", "--script=x", "192.168.1.0/24", "exemple.lan", "192.168.1.1 10.0.0.1", "1.2.3.4;id"} {
		res, err := Run(context.Background(), "/bin/true", ip, Options{})
		if res != nil || err == nil || !strings.Contains(err.Error(), "adresse invalide") {
			t.Errorf("%q : résultat %+v, erreur %v", ip, res, err)
		}
	}
	if res, err := Run(context.Background(), "  ", "192.168.1.1", Options{}); res != nil || err == nil {
		t.Errorf("chemin vide : %+v %v", res, err)
	}
	if res, err := Run(context.Background(), filepath.Join(t.TempDir(), "absent"), "192.168.1.1", Options{}); res != nil || err == nil {
		t.Errorf("exécutable absent : %+v %v", res, err)
	}
}

// ---- faux Nmap --------------------------------------------------------------

// fakeNmap écrit un script shell qui se fait passer pour Nmap : il consigne
// ses arguments dans un journal puis exécute le corps donné.
//
// Les tests qui s'en servent ne sont pas parallèles : sous Linux, un script
// tout juste écrit ne peut pas être exécuté tant qu'un processus lancé au
// même moment par un autre test en a hérité le descripteur (ETXTBSY).
func fakeNmap(t *testing.T, body string) (path, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("le faux Nmap est un script shell")
	}
	dir := t.TempDir()
	path = filepath.Join(dir, "nmap")
	log = filepath.Join(dir, "args.log")
	script := "#!/bin/sh\necho \"$*\" >> '" + log + "'\n" +
		"case \"$*\" in *--version*) echo 'Nmap version 7.95 ( https://nmap.org )'; echo 'Platform: x86_64-pc-linux-gnu'; exit 0;; esac\n" +
		body + "\n"
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path, log
}

func readLog(t *testing.T, log string) []string {
	t.Helper()
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(data)), "\n")
}

func abs(t *testing.T, name string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRun(t *testing.T) {
	path, log := fakeNmap(t, "cat '"+abs(t, "full.xml")+"'")
	before := time.Now()
	res, err := Run(context.Background(), path, "192.168.1.1", Options{OSDetect: true, ServiceDetect: true, Ports: []int{443, 22}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Error != "" || res.OSName == "" || len(res.Ports) != 8 || res.Version != "7.95" {
		t.Errorf("résultat : %+v", res)
	}
	if res.RanAt.Before(before) || res.RanAt.After(time.Now()) {
		t.Errorf("RanAt = %v", res.RanAt)
	}
	lines := readLog(t, log)
	if len(lines) != 1 || lines[0] != "-oX - -Pn -n -T4 -O --osscan-guess --max-os-tries 2 -sV -p 22,443 192.168.1.1" {
		t.Errorf("arguments : %q", lines)
	}
}

func TestRunOSDetectionFallback(t *testing.T) {
	reasons := map[string]string{
		"linux":   "TCP/IP fingerprinting (for OS scan) requires root privileges.",
		"windows": "WARNING: Could not import all necessary Npcap functions. You may need to upgrade to the latest version from https://npcap.com. Resorting to connect() mode -- Nmap may not function completely\nTCP/IP fingerprinting (for OS scan) requires raw socket access.",
	}
	for name, stderr := range reasons {
		t.Run(name, func(t *testing.T) {
			body := "for a in \"$@\"; do if [ \"$a\" = \"-O\" ]; then cat >&2 <<'EOT'\n" + stderr + "\nQUITTING!\nEOT\nexit 1; fi; done\n" +
				"cat '" + abs(t, "services.xml") + "'"
			path, log := fakeNmap(t, body)
			// Le repli active la détection de services même si elle n'était
			// pas demandée.
			res, err := Run(context.Background(), path, "192.168.1.50", Options{OSDetect: true, Ports: []int{135, 445}})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.HasPrefix(res.Error, ErrOSDetection+": ") {
				t.Errorf("Error = %q", res.Error)
			}
			if name == "linux" && res.Error != ErrOSDetection+": "+stderr {
				t.Errorf("Error = %q", res.Error)
			}
			if name == "windows" && !strings.Contains(strings.ToLower(res.Error), "npcap") {
				t.Errorf("Error = %q", res.Error)
			}
			if res.OSName != "" || res.OSFamily != "Windows" || len(res.Ports) != 6 || res.RanAt.IsZero() {
				t.Errorf("résultat : %+v", res)
			}
			lines := readLog(t, log)
			want := []string{
				"-oX - -Pn -n -T4 -O --osscan-guess --max-os-tries 2 -p 135,445 192.168.1.50",
				"-oX - -Pn -n -T4 -sV -p 135,445 192.168.1.50",
			}
			if !slices.Equal(lines, want) {
				t.Errorf("arguments : %q", lines)
			}
		})
	}
}

func TestRunFailure(t *testing.T) {
	// Échec sans rapport avec -O : pas de second essai.
	path, log := fakeNmap(t, "echo 'Failed to open device eth9' >&2; echo 'QUITTING!' >&2; exit 1")
	res, err := Run(context.Background(), path, "192.168.1.1", Options{ServiceDetect: true})
	if res != nil || err == nil || !strings.Contains(err.Error(), "Failed to open device eth9") {
		t.Errorf("résultat %+v, erreur %v", res, err)
	}
	if lines := readLog(t, log); len(lines) != 1 {
		t.Errorf("arguments : %q", lines)
	}

	// Avec -O : second essai, qui échoue aussi ; l'erreur d'origine est rendue.
	path, log = fakeNmap(t, "echo 'Failed to open device eth9' >&2; exit 1")
	res, err = Run(context.Background(), path, "192.168.1.1", Options{OSDetect: true})
	if res != nil || err == nil || !strings.Contains(err.Error(), "Failed to open device eth9") {
		t.Errorf("résultat %+v, erreur %v", res, err)
	}
	if lines := readLog(t, log); len(lines) != 2 {
		t.Errorf("arguments : %q", lines)
	}

	// Sortie illisible malgré un code de retour nul.
	path, _ = fakeNmap(t, "echo 'pas du XML'")
	if res, err := Run(context.Background(), path, "192.168.1.1", Options{}); res != nil || err == nil {
		t.Errorf("résultat %+v, erreur %v", res, err)
	}

	// Erreur signalée seulement dans le XML.
	path, _ = fakeNmap(t, `echo '<nmaprun version="7.95"><runstats><finished exit="error" errormsg="Something went wrong"/></runstats></nmaprun>'; exit 1`)
	if _, err := Run(context.Background(), path, "192.168.1.1", Options{}); err == nil || !strings.Contains(err.Error(), "Something went wrong") {
		t.Errorf("erreur %v", err)
	}
}

func TestRunTimeoutAndCancel(t *testing.T) {
	path, log := fakeNmap(t, "exec sleep 30")

	start := time.Now()
	res, err := Run(context.Background(), path, "192.168.1.1", Options{OSDetect: true, Timeout: 300 * time.Millisecond})
	if res != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("résultat %+v, erreur %v", res, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("le délai n'a pas interrompu Nmap : %v", d)
	}
	// Un délai dépassé ne déclenche pas le repli sans -O.
	if lines := readLog(t, log); len(lines) != 1 {
		t.Errorf("arguments : %q", lines)
	}

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(200*time.Millisecond, cancel)
	start = time.Now()
	res, err = Run(ctx, path, "192.168.1.1", Options{})
	if res != nil || !errors.Is(err, context.Canceled) {
		t.Errorf("résultat %+v, erreur %v", res, err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("l'annulation n'a pas interrompu Nmap : %v", d)
	}
}

func TestRunHugeOutput(t *testing.T) {
	// Sortie sans fin : la lecture est bornée, le délai fait le reste.
	path, _ := fakeNmap(t, "exec yes '<x>'")
	start := time.Now()
	res, err := Run(context.Background(), path, "192.168.1.1", Options{Timeout: time.Second})
	if res != nil || err == nil {
		t.Errorf("résultat %+v, erreur %v", res, err)
	}
	if d := time.Since(start); d > 8*time.Second {
		t.Errorf("trop long : %v", d)
	}
}

func TestLimitedBuffer(t *testing.T) {
	t.Parallel()
	b := limitedBuffer{max: 10}
	for _, chunk := range []string{"abcdef", "ghijkl", "mnop"} {
		if n, err := b.Write([]byte(chunk)); n != len(chunk) || err != nil {
			t.Errorf("Write(%q) = %d, %v", chunk, n, err)
		}
	}
	if got := b.buf.String(); got != "abcdefghij" {
		t.Errorf("contenu %q", got)
	}
}

func TestFind(t *testing.T) {
	path, _ := fakeNmap(t, "exit 0")

	// Chemin fourni.
	got, version, ok := Find(path)
	if !ok || got != path || version != "7.95" {
		t.Errorf("Find(%q) = %q, %q, %v", path, got, version, ok)
	}
	// Dossier d'installation fourni, guillemets compris.
	got, version, ok = Find(`"` + filepath.Dir(path) + `"`)
	if !ok || got != path || version != "7.95" {
		t.Errorf("Find(dossier) = %q, %q, %v", got, version, ok)
	}

	// Recherche dans le PATH quand le chemin fourni ne convient pas.
	t.Setenv("PATH", filepath.Dir(path))
	got, version, ok = Find(filepath.Join(t.TempDir(), "absent"))
	if !ok || got != path || version != "7.95" {
		t.Errorf("Find(PATH) = %q, %q, %v", got, version, ok)
	}

	// Un programme qui n'est pas Nmap est écarté.
	other := filepath.Join(t.TempDir(), "nmap")
	if err := os.WriteFile(other, []byte("#!/bin/sh\necho 'GNU bash, version 5.2'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := probeVersion(other); err == nil {
		t.Error("un programme quelconque a été pris pour Nmap")
	}
	if _, err := probeVersion(filepath.Dir(other)); err == nil {
		t.Error("un dossier a été pris pour Nmap")
	}
	if _, err := probeVersion(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Error("un fichier absent a été pris pour Nmap")
	}

	// Rien d'installé : pas de panique, résultat cohérent.
	t.Setenv("PATH", t.TempDir())
	if got, version, ok := Find(""); ok != (got != "") || ok != (version != "") {
		t.Errorf("Find(\"\") = %q, %q, %v", got, version, ok)
	}
}

func TestVersionRegexp(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		"Nmap version 7.95 ( https://nmap.org )":                     "7.95",
		"\nNmap version 7.94SVN ( https://nmap.org )\nPlatform: x86": "7.94SVN",
		"nmap version 6.47":     "6.47",
		"Zenmap 7.95":           "",
		"GNU bash, version 5.2": "",
	}
	for input, want := range cases {
		got := ""
		if m := versionRe.FindStringSubmatch(input); m != nil {
			got = m[1]
		}
		if got != want {
			t.Errorf("%q : %q, attendu %q", input, got, want)
		}
	}
}
