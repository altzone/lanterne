//go:build unix

package shares

// Essais SMB contre un vrai serveur Samba local : smbd est lancé au premier
// plan sur un port haut de la boucle locale, avec une configuration et des
// répertoires temporaires. Les essais sont sautés si smbd est absent, s'il ne
// démarre pas (droits insuffisants) ou en mode court.

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

const sambaPassword = "Lanterne-Essai-7391"

// samba décrit une instance de smbd lancée pour un essai.
type samba struct {
	port int
	user string
}

// startSamba lance smbd avec les réglages globaux supplémentaires donnés et
// dirige le paquet vers lui pour la durée de l'essai.
func startSamba(t *testing.T, global string) *samba {
	t.Helper()
	if testing.Short() {
		t.Skip("mode court : pas de serveur Samba")
	}
	smbd := lookTool("smbd")
	smbpasswd := lookTool("smbpasswd")
	if smbd == "" || smbpasswd == "" {
		t.Skip("smbd ou smbpasswd absent : essais Samba sautés")
	}
	me, err := user.Current()
	if err != nil {
		t.Skipf("utilisateur courant inconnu : %v", err)
	}

	// Chemins courts : Samba y place des sockets Unix.
	dir, err := os.MkdirTemp("", "lsmb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	for _, sub := range []string{"public", "prive", "cache", "vide", "private", "lock", "state", "cachedir", "pid", "rpc"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "public", "lisez-moi.txt"), []byte("bonjour\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "prive", "secret.txt"), []byte("secret\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	port := freePort(t)
	conf := filepath.Join(dir, "smb.conf")
	config := fmt.Sprintf(`[global]
   workgroup = ESSAI
   netbios name = LANTERNE-TEST
   server string = Serveur d'essai
   security = user
   guest account = %[2]s
   smb ports = %[3]d
   interfaces = 127.0.0.1/8
   bind interfaces only = yes
   passdb backend = tdbsam:%[1]s/private/passdb.tdb
   private dir = %[1]s/private
   lock directory = %[1]s/lock
   state directory = %[1]s/state
   cache directory = %[1]s/cachedir
   pid directory = %[1]s/pid
   ncalrpc dir = %[1]s/rpc
   log file = %[1]s/log.smbd
   log level = 1
   load printers = no
   printing = bsd
   printcap name = /dev/null
   disable spoolss = yes
   server min protocol = SMB2
%[4]s

[public]
   path = %[1]s/public
   comment = Dossier public
   guest ok = yes
   read only = yes
   force user = %[2]s

[prive]
   path = %[1]s/prive
   comment = Réservé au compte
   guest ok = no
   valid users = %[2]s
   read only = yes
   force user = %[2]s

[vide]
   path = %[1]s/vide
   guest ok = yes
   read only = yes
   force user = %[2]s

[cache$]
   path = %[1]s/cache
   comment = Partage masqué
   guest ok = yes
   read only = yes
   force user = %[2]s
`, dir, me.Username, port, global)
	if err := os.WriteFile(conf, []byte(config), 0o644); err != nil {
		t.Fatal(err)
	}

	// Compte SMB adossé à l'utilisateur Unix courant.
	add := exec.Command(smbpasswd, "-c", conf, "-a", "-s", me.Username)
	add.Stdin = strings.NewReader(sambaPassword + "\n" + sambaPassword + "\n")
	if out, err := add.CombinedOutput(); err != nil {
		t.Skipf("smbpasswd a échoué (%v) : %s", err, bytes.TrimSpace(out))
	}

	var logs bytes.Buffer
	cmd := exec.Command(smbd, "--foreground", "--no-process-group", "--debug-stdout",
		"--configfile="+conf, "--port="+strconv.Itoa(port))
	cmd.Stdout, cmd.Stderr = &logs, &logs
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Skipf("smbd ne démarre pas : %v", err)
	}
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		// Arrêt propre du groupe entier (smbd crée un processus par
		// connexion), puis de force ; les services RPC lancés à la demande
		// quittent le groupe et sont retrouvés par leur fichier de configuration.
		syscall.Kill(-cmd.Process.Pid, syscall.SIGTERM)
		select {
		case <-exited:
		case <-time.After(3 * time.Second):
		}
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-exited
		killByCommandLine(conf)
		if t.Failed() {
			t.Logf("journal de smbd :\n%s", tail(logs.String(), 4000))
		}
	})

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	deadline := time.Now().Add(15 * time.Second)
	for {
		if c, err := net.DialTimeout("tcp", address, 200*time.Millisecond); err == nil {
			c.Close()
			break
		}
		select {
		case <-exited:
			t.Skipf("smbd s'est arrêté au démarrage :\n%s", tail(logs.String(), 2000))
		default:
		}
		if time.Now().After(deadline) {
			t.Skipf("smbd n'écoute pas sur %s", address)
		}
		time.Sleep(50 * time.Millisecond)
	}

	usePort(t, &smbPort, port)
	return &samba{port: port, user: me.Username}
}

// killByCommandLine arrête les processus dont la ligne de commande cite marker
// (le chemin, unique, de la configuration temporaire). Le balayage est répété
// jusqu'au calme : un service en cours de lancement peut apparaître après coup.
func killByCommandLine(marker string) {
	for round, quiet := 0, 0; round < 60 && quiet < 4; round++ {
		if killMatching(marker) == 0 {
			quiet++
		} else {
			quiet = 0
		}
		time.Sleep(25 * time.Millisecond)
	}
}

func killMatching(marker string) int {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return 0
	}
	killed := 0
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == os.Getpid() {
			continue
		}
		cmdline, err := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		if err == nil && bytes.Contains(cmdline, []byte(marker)) {
			if syscall.Kill(pid, syscall.SIGKILL) == nil {
				killed++
			}
		}
	}
	return killed
}

func lookTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/usr/bin", "/usr/local/sbin", "/usr/local/samba/sbin", "/opt/homebrew/sbin"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}

// sambaOpts : délais confortables pour un serveur qui démarre ses services à
// la demande.
func sambaOpts(o Options) Options {
	o.Timeout = 5 * time.Second
	o.Budget = 20 * time.Second
	return o
}

func findShare(scan *model.ShareScan, name string) *model.Share {
	if scan == nil {
		return nil
	}
	for i := range scan.Shares {
		if scan.Shares[i].Name == name {
			return &scan.Shares[i]
		}
	}
	return nil
}

// wantShare vérifie un partage attendu.
func wantShare(t *testing.T, scan *model.ShareScan, name, kind, comment, access string, hidden bool) {
	t.Helper()
	s := findShare(scan, name)
	if s == nil {
		t.Fatalf("partage %q absent de %+v", name, scan.Shares)
	}
	if s.Protocol != model.ShareSMB || s.Kind != kind || s.Comment != comment || s.Access != access || s.Hidden != hidden {
		t.Errorf("partage %q = %+v ; attendu genre %q, commentaire %q, accès %q, masqué %v", name, *s, kind, comment, access, hidden)
	}
}

// Invité admis (« map to guest = bad user ») : liste typée, commentaires,
// accès lu sur le partage public et refusé sur le partage protégé.
func TestSambaGuest(t *testing.T) {
	startSamba(t, "   map to guest = Bad User")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{TryGuest: true, TestAccess: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != model.ShareAuthGuest || scan.User != "" || len(scan.Errors) != 0 {
		t.Fatalf("auth = %q, user = %q, erreurs = %v", scan.Auth, scan.User, scan.Errors)
	}
	if scan.Server != "LANTERNE-TEST" {
		t.Errorf("serveur = %q", scan.Server)
	}
	if scan.CollectedAt.IsZero() {
		t.Error("date de collecte absente")
	}
	wantShare(t, scan, "public", model.ShareKindDisk, "Dossier public", model.ShareAccessRead, false)
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessDenied, false)
	wantShare(t, scan, "vide", model.ShareKindDisk, "", model.ShareAccessRead, false)
	wantShare(t, scan, "cache$", model.ShareKindDisk, "Partage masqué", model.ShareAccessRead, true)
	ipc := findShare(scan, "IPC$")
	if ipc == nil || ipc.Kind != model.ShareKindIPC || !ipc.Hidden || ipc.Access != "" {
		t.Errorf("IPC$ = %+v", ipc)
	}
	// Visibles d'abord, puis par nom.
	var names []string
	for _, s := range scan.Shares {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, ","); got != "prive,public,vide,cache$,IPC$" {
		t.Errorf("ordre = %s", got)
	}
}

// Sans test d'accès, aucun partage n'est monté : Access reste vide.
func TestSambaNoAccessTest(t *testing.T) {
	startSamba(t, "   map to guest = Bad User")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{TryGuest: true}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthGuest {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	for _, s := range scan.Shares {
		if s.Access != "" {
			t.Errorf("accès testé sans demande : %+v", s)
		}
	}
}

// Compte valide : le partage protégé se laisse lire.
func TestSambaAccount(t *testing.T) {
	srv := startSamba(t, "   map to guest = Bad User")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{
		User: srv.user, Password: sambaPassword, TryGuest: true, TestAccess: true,
	}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != model.ShareAuthAccount || scan.User != srv.user || len(scan.Errors) != 0 {
		t.Fatalf("auth = %q, user = %q, erreurs = %v", scan.Auth, scan.User, scan.Errors)
	}
	wantShare(t, scan, "public", model.ShareKindDisk, "Dossier public", model.ShareAccessRead, false)
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessRead, false)
	noSecret(t, scan, sambaPassword)

	// Domaine donné à part ou dans le nom : même compte, affiché « DOMAINE\nom ».
	for _, o := range []Options{
		{Domain: "ESSAI", User: srv.user, Password: sambaPassword},
		{User: `ESSAI\` + srv.user, Password: sambaPassword},
	} {
		scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(o))
		if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount || scan.User != `ESSAI\`+srv.user {
			t.Fatalf("avec domaine : %+v, %v", scan, err)
		}
		noSecret(t, scan, sambaPassword)
	}
}

// Mauvais mot de passe : « logon_failure », sans partage, et le mot de passe
// essayé n'apparaît nulle part. Avec l'invité autorisé, la méthode suivante
// prend le relais.
func TestSambaWrongPassword(t *testing.T) {
	srv := startSamba(t, "   map to guest = Bad User")
	const wrong = "Mauvais-Mot-De-Passe-5521"
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: wrong, TestAccess: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != "" || scan.User != "" || len(scan.Shares) != 0 {
		t.Fatalf("résultat inattendu : %+v", scan)
	}
	if len(scan.Errors) != 1 || scan.Errors[0] != "smb: logon_failure" {
		t.Fatalf("erreurs = %v", scan.Errors)
	}
	noSecret(t, scan, wrong)

	scan, err = SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: wrong, TryGuest: true, TestAccess: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != model.ShareAuthGuest || scan.User != "" || len(scan.Errors) != 0 {
		t.Fatalf("la méthode suivante n'a pas pris le relais : %+v", scan)
	}
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessDenied, false)
	noSecret(t, scan, wrong)
}

// Invité refusé (réglage par défaut de Samba) : la session anonyme liste les
// partages, avec types, commentaires et test d'accès.
func TestSambaAnonymous(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{TryGuest: true, TestAccess: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != model.ShareAuthAnonymous || scan.User != "" || len(scan.Errors) != 0 {
		t.Fatalf("auth = %q, user = %q, erreurs = %v", scan.Auth, scan.User, scan.Errors)
	}
	if scan.Server != "LANTERNE-TEST" {
		t.Errorf("serveur = %q", scan.Server)
	}
	wantShare(t, scan, "public", model.ShareKindDisk, "Dossier public", model.ShareAccessRead, false)
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessDenied, false)
	wantShare(t, scan, "vide", model.ShareKindDisk, "", model.ShareAccessRead, false)
	wantShare(t, scan, "cache$", model.ShareKindDisk, "Partage masqué", model.ShareAccessRead, true)
	if ipc := findShare(scan, "IPC$"); ipc == nil || ipc.Kind != model.ShareKindIPC || !ipc.Hidden {
		t.Errorf("IPC$ = %+v", ipc)
	}

	// Compte refusé, invité refusé, anonyme admis : trois méthodes à la suite.
	const wrong = "Mauvais-Mot-De-Passe-5521"
	scan, err = SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: wrong, TryGuest: true}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAnonymous || len(scan.Errors) != 0 {
		t.Fatalf("enchaînement des méthodes : %+v, %v", scan, err)
	}
	noSecret(t, scan, wrong)
}

// Ni invité ni anonyme : seul l'échec de la dernière méthode est gardé.
func TestSambaAllRefused(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never\n   restrict anonymous = 2")
	const wrong = "Mauvais-Mot-De-Passe-5521"
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: wrong, TryGuest: true, TestAccess: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != "" || len(scan.Shares) != 0 {
		t.Fatalf("résultat inattendu : %+v", scan)
	}
	if len(scan.Errors) != 1 || scan.Errors[0] != "smb: access_denied" {
		t.Fatalf("erreurs = %v", scan.Errors)
	}
	if scan.Server != "LANTERNE-TEST" {
		t.Errorf("serveur = %q", scan.Server)
	}
	noSecret(t, scan, wrong)

	// Le bon compte, lui, passe.
	scan, err = SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: sambaPassword, TryGuest: true}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount {
		t.Fatalf("compte valide : %+v, %v", scan, err)
	}
}

// Adresse publique : le compte n'est pas présenté, même valide. Le serveur
// refuse invité et anonyme : si le compte était envoyé, il aboutirait.
func TestSambaPublicAddressGuard(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never\n   restrict anonymous = 2")
	redirectTo(t, "127.0.0.1")
	valid := Options{User: srv.user, Password: sambaPassword}

	scan, err := SMB(context.Background(), "8.8.8.8", sambaOpts(valid))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 || scan.Errors[0] != "smb: public_address" {
		t.Fatalf("compte présenté à une adresse publique ? %+v", scan)
	}

	withGuest := valid
	withGuest.TryGuest = true
	scan, err = SMB(context.Background(), "8.8.8.8", sambaOpts(withGuest))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != "" || len(scan.Shares) != 0 {
		t.Fatalf("compte présenté à une adresse publique ? %+v", scan)
	}
	if got := strings.Join(scan.Errors, " | "); got != "smb: public_address | smb: access_denied" {
		t.Fatalf("erreurs = %q", got)
	}

	allowed := valid
	allowed.AllowPublic = true
	scan, err = SMB(context.Background(), "8.8.8.8", sambaOpts(allowed))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount || len(scan.Errors) != 0 {
		t.Fatalf("AllowPublic : %+v, %v", scan, err)
	}

	// Adresse privée : le même compte est présenté sans autorisation spéciale.
	scan, err = SMB(context.Background(), "192.168.1.20", sambaOpts(valid))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount {
		t.Fatalf("adresse privée : %+v, %v", scan, err)
	}
}

// Adresse publique, invité admis : seules les méthodes sans secret servent.
func TestSambaPublicAddressGuest(t *testing.T) {
	srv := startSamba(t, "   map to guest = Bad User")
	redirectTo(t, "127.0.0.1")
	scan, err := SMB(context.Background(), "8.8.8.8", sambaOpts(Options{User: srv.user, Password: sambaPassword, TryGuest: true, TestAccess: true}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != model.ShareAuthGuest || scan.User != "" || len(scan.Errors) != 0 {
		t.Fatalf("résultat = %+v", scan)
	}
	// Session invité : le partage réservé au compte reste fermé.
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessDenied, false)
}

// guestMarks donne les partages marqués lisibles sans identité.
func guestMarks(scan *model.ShareScan) string {
	var names []string
	for _, s := range scan.Shares {
		if s.Guest {
			names = append(names, s.Name)
		}
	}
	return strings.Join(names, ",")
}

// Liste obtenue avec le compte sur un serveur qui admet l'invité : les
// partages ouverts à tous sont marqués, celui réservé au compte ne l'est pas.
func TestSambaGuestViewWithAccount(t *testing.T) {
	srv := startSamba(t, "   map to guest = Bad User")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{
		User: srv.user, Password: sambaPassword, TryGuest: true, TestAccess: true,
	}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessRead, false)
	if got := guestMarks(scan); got != "public,vide,cache$" {
		t.Errorf("partages marqués : %q", got)
	}

	// Liste obtenue sans identité : mêmes marques.
	scan, err = SMB(context.Background(), "127.0.0.1", sambaOpts(Options{TryGuest: true, TestAccess: true}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthGuest {
		t.Fatalf("invité : %+v, %v", scan, err)
	}
	if got := guestMarks(scan); got != "public,vide,cache$" {
		t.Errorf("invité, partages marqués : %q", got)
	}

	// L'invité n'est pas demandé, ou l'accès n'est pas testé : rien n'est affirmé.
	for _, o := range []Options{
		{User: srv.user, Password: sambaPassword, TestAccess: true},
		{User: srv.user, Password: sambaPassword, TryGuest: true},
	} {
		scan, err = SMB(context.Background(), "127.0.0.1", sambaOpts(o))
		if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount {
			t.Fatalf("SMB = %+v, %v", scan, err)
		}
		if got := guestMarks(scan); got != "" {
			t.Errorf("partages marqués sans vérification : %q", got)
		}
	}
}

// Serveur qui refuse l'invité mais admet la session anonyme : c'est elle qui
// montre ce qui se lit sans identité.
func TestSambaGuestViewAnonymous(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{
		User: srv.user, Password: sambaPassword, TryGuest: true, TestAccess: true,
	}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if got := guestMarks(scan); got != "public,vide,cache$" {
		t.Errorf("partages marqués : %q", got)
	}
}

// Serveur fermé aux inconnus : rien n'est marqué.
func TestSambaGuestViewClosed(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never\n   restrict anonymous = 2")
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{
		User: srv.user, Password: sambaPassword, TryGuest: true, TestAccess: true,
	}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount || len(scan.Errors) != 0 {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if got := guestMarks(scan); got != "" {
		t.Errorf("partages marqués : %q", got)
	}
}

// Compte que le serveur ne connaît pas et qu'il rabat en « invité » : la
// session est annoncée pour ce qu'elle est, sans le nom du compte, et la
// garde n'en tire ni acceptation ni refus.
func TestSambaAccountMappedToGuest(t *testing.T) {
	startSamba(t, "   map to guest = Bad User")
	gate := newAccountGate()
	const password = "Sans-Importance-8842"
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{
		Domain: "SOCIETE", User: "inconnu-de-ce-serveur", Password: password, TestAccess: true, Gate: gate,
	}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != model.ShareAuthGuest || scan.User != "" || len(scan.Errors) != 0 {
		t.Fatalf("auth = %q, user = %q, erreurs = %v", scan.Auth, scan.User, scan.Errors)
	}
	wantShare(t, scan, "prive", model.ShareKindDisk, "Réservé au compte", model.ShareAccessDenied, false)
	if got := guestMarks(scan); got != "public,vide,cache$" {
		t.Errorf("partages marqués : %q", got)
	}
	noSecret(t, scan, password)
	if accepted, closed := gate.state(); accepted || closed || gate.refused != 0 {
		t.Errorf("garde : accepté=%v, fermée=%v, refus=%d", accepted, closed, gate.refused)
	}
}

// Mot de passe refusé : après trois hôtes, le compte n'est plus présenté —
// même le bon mot de passe n'aboutirait plus, preuve que rien n'est envoyé.
func TestSambaGateStopsAfterRefusals(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never\n   restrict anonymous = 2")
	gate := newAccountGate()
	const wrong = "Mauvais-Mot-De-Passe-5521"
	for i := 0; i < accountRefusals; i++ {
		scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: wrong, Gate: gate}))
		if err != nil || scan == nil || len(scan.Errors) != 1 || scan.Errors[0] != "smb: logon_failure" {
			t.Fatalf("hôte %d : %+v, %v", i+1, scan, err)
		}
	}
	if !gate.Closed() {
		t.Fatal("la garde est restée ouverte")
	}
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: sambaPassword, Gate: gate}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if scan.Auth != "" || len(scan.Shares) != 0 || len(scan.Errors) != 1 || scan.Errors[0] != smbErrAccountSkipped {
		t.Fatalf("le compte a été présenté malgré la garde : %+v", scan)
	}

	// Les méthodes sans compte restent essayées, et l'hôte dit que le compte
	// ne lui a pas été présenté.
	scan, err = SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: sambaPassword, TryGuest: true, Gate: gate}))
	if err != nil || scan == nil {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if got := strings.Join(scan.Errors, " | "); got != "smb: account_skipped | smb: access_denied" {
		t.Errorf("erreurs = %q", got)
	}
}

// Compte accepté par un hôte : plus aucune limite, les refus d'autres hôtes
// ne ferment rien.
func TestSambaGateOpensOnAcceptance(t *testing.T) {
	srv := startSamba(t, "   map to guest = Never\n   restrict anonymous = 2")
	gate := newAccountGate()
	scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: sambaPassword, Gate: gate}))
	if err != nil || scan == nil || scan.Auth != model.ShareAuthAccount {
		t.Fatalf("SMB = %+v, %v", scan, err)
	}
	if accepted, _ := gate.state(); !accepted {
		t.Fatal("l'acceptation n'a pas été relevée")
	}
	const wrong = "Mauvais-Mot-De-Passe-5521"
	for i := 0; i < 2*accountRefusals; i++ {
		scan, err := SMB(context.Background(), "127.0.0.1", sambaOpts(Options{User: srv.user, Password: wrong, Gate: gate}))
		if err != nil || scan == nil || len(scan.Errors) != 1 || scan.Errors[0] != "smb: logon_failure" {
			t.Fatalf("hôte %d : %+v, %v", i+1, scan, err)
		}
	}
	if gate.Closed() {
		t.Error("la garde s'est fermée après une acceptation")
	}
}
