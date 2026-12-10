package snmp

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// startNetSNMP lance un vrai agent net-snmp (snmpd) sur un port local, avec
// une communauté v2c et plusieurs utilisateurs v3. Le test est ignoré si
// snmpd n'est pas installé.
func startNetSNMP(t *testing.T) int {
	t.Helper()
	if testing.Short() {
		t.Skip("test d'intégration ignoré en mode court")
	}
	// Le snmpd livré avec macOS (net-snmp 5.6) ignore une partie de la
	// configuration de l'essai et ne connaît ni SHA-256 ni SHA-512 : ses
	// réponses ne disent rien de Lanterne.
	if runtime.GOOS == "darwin" {
		t.Skip("snmpd de macOS trop ancien pour cet essai")
	}
	bin, err := exec.LookPath("snmpd")
	if err != nil {
		t.Skip("snmpd (net-snmp) absent : test SNMPv3 réel ignoré")
	}
	dir := t.TempDir()
	port := closedPort(t)
	conf := fmt.Sprintf(`agentAddress udp:127.0.0.1:%d
rocommunity lanterne 127.0.0.1
sysLocation Salle de test
sysContact test@example.net
createUser noauthuser
createUser md5user MD5 "authpass-md5"
createUser shadesuser SHA "authpass-sha" DES "privpass-des"
createUser shaaesuser SHA "authpass-sha" AES "privpass-aes"
createUser sha256user SHA-256 "authpass-256" AES "privpass-aes"
createUser sha512user SHA-512 "authpass-512" AES-256 "privpass-256"
rouser noauthuser noauth
rouser md5user auth
rouser shadesuser priv
rouser shaaesuser priv
rouser sha256user priv
rouser sha512user priv
`, port)
	confPath := filepath.Join(dir, "snmpd.conf")
	if err := os.WriteFile(confPath, []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-f", "-Lf", filepath.Join(dir, "snmpd.log"), "-C", "-c", confPath, "-p", filepath.Join(dir, "snmpd.pid"))
	cmd.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+filepath.Join(dir, "persist"), "MIBS=")
	if err := cmd.Start(); err != nil {
		t.Skipf("impossible de lancer snmpd: %v", err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_, _ = cmd.Process.Wait()
	})

	// Attente du démarrage.
	cfg := Config{Port: port, Communities: []string{"lanterne"}, Timeout: 300 * time.Millisecond}
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		if info, _ := Probe(context.Background(), "127.0.0.1", cfg, DepthIdentity); info != nil {
			return port
		}
		time.Sleep(100 * time.Millisecond)
	}
	log, _ := os.ReadFile(filepath.Join(dir, "snmpd.log"))
	t.Skipf("snmpd ne répond pas sur le port %d:\n%s", port, log)
	return 0
}

// TestNetSNMPv2c confronte la collecte complète à un agent réel.
func TestNetSNMPv2c(t *testing.T) {
	port := startNetSNMP(t)
	cfg := Config{Port: port, Communities: []string{"public", "lanterne"}, Timeout: time.Second}
	info, err := Probe(context.Background(), "127.0.0.1", cfg, DepthFull)
	if err != nil || info == nil {
		t.Fatalf("Probe: info=%v err=%v", info, err)
	}
	eq(t, "Version", info.Version, "2c")
	eq(t, "Community", info.Community, "lanterne")
	eq(t, "EnterpriseID", info.EnterpriseID, 8072)
	eq(t, "EnterpriseName", info.EnterpriseName, "Net-SNMP")
	eq(t, "SysLocation", info.SysLocation, "Salle de test")
	eq(t, "SysContact", info.SysContact, "test@example.net")
	if info.SysDescr == "" || info.SysName == "" || info.UptimeSeconds <= 0 {
		t.Errorf("groupe system incomplet: %+v", info)
	}
	if len(info.Errors) > 0 {
		t.Errorf("Errors = %v", info.Errors)
	}
	if len(info.Interfaces) == 0 {
		t.Fatal("aucune interface lue sur l'agent réel")
	}
	lo := false
	for _, itf := range info.Interfaces {
		if itf.Type == 24 {
			lo = true
			if itf.TypeName != "loopback" || !itf.OperUp {
				t.Errorf("interface de bouclage: %+v", itf)
			}
			found := false
			for _, ip := range itf.IPs {
				if ip == "127.0.0.1/8" {
					found = true
				}
			}
			if !found {
				t.Errorf("127.0.0.1/8 absent de l'interface de bouclage: %v", itf.IPs)
			}
		}
	}
	if !lo {
		t.Errorf("interface de bouclage absente: %+v", info.Interfaces)
	}
	if info.Host == nil || info.Host.MemoryMB <= 0 || len(info.Host.Storage) == 0 {
		t.Errorf("HOST-RESOURCES incomplet: %+v", info.Host)
	}
	if info.Printer != nil || info.UPS != nil {
		t.Errorf("imprimante/onduleur détectés à tort")
	}

	topo, err := Topology(context.Background(), "127.0.0.1", cfg, info)
	if err != nil || topo == nil {
		t.Fatalf("Topology: %v", err)
	}
	if len(topo.Errors) > 0 {
		t.Errorf("Topology.Errors = %v", topo.Errors)
	}
	t.Logf("agent réel : %q, %d interfaces, %d volumes, %d entrées ARP, uptime %d s",
		info.SysDescr, len(info.Interfaces), len(info.Host.Storage), len(topo.ARP), info.UptimeSeconds)
}

// TestNetSNMPv3 vérifie l'authentification et le chiffrement SNMPv3 face à
// un agent réel, pour chaque combinaison de protocoles créée ci-dessus.
func TestNetSNMPv3(t *testing.T) {
	port := startNetSNMP(t)
	ctx := context.Background()
	base := Config{Port: port, Timeout: time.Second}

	good := []model.SNMPv3Cred{
		{User: "noauthuser"},
		{User: "md5user", AuthProto: "MD5", AuthPass: "authpass-md5"},
		{User: "shadesuser", AuthProto: "SHA", AuthPass: "authpass-sha", PrivProto: "DES", PrivPass: "privpass-des"},
		{User: "shaaesuser", AuthProto: "SHA", AuthPass: "authpass-sha", PrivProto: "AES", PrivPass: "privpass-aes"},
		{User: "sha256user", AuthProto: "SHA256", AuthPass: "authpass-256", PrivProto: "AES", PrivPass: "privpass-aes"},
		{User: "sha512user", AuthProto: "SHA512", AuthPass: "authpass-512", PrivProto: "AES256", PrivPass: "privpass-256"},
	}
	for _, cred := range good {
		cred := cred
		t.Run(cred.User, func(t *testing.T) {
			cfg := base
			cfg.V3 = []model.SNMPv3Cred{cred}
			info, err := Probe(ctx, "127.0.0.1", cfg, DepthFull)
			if err != nil || info == nil {
				t.Fatalf("Probe v3: info=%v err=%v", info, err)
			}
			eq(t, "Version", info.Version, "3")
			eq(t, "V3User", info.V3User, cred.User)
			eq(t, "Community", info.Community, "")
			eq(t, "SysLocation", info.SysLocation, "Salle de test")
			if len(info.Interfaces) == 0 {
				t.Error("aucune interface lue en v3")
			}
			if len(info.Errors) > 0 {
				t.Errorf("Errors = %v", info.Errors)
			}
			topo, err := Topology(ctx, "127.0.0.1", cfg, info)
			if err != nil || topo == nil || len(topo.Errors) > 0 {
				t.Errorf("Topology v3: topo=%+v err=%v", topo, err)
			}
		})
	}

	bad := map[string]model.SNMPv3Cred{
		"utilisateur inconnu":       {User: "personne", AuthProto: "SHA", AuthPass: "authpass-sha"},
		"mauvais mot de passe":      {User: "shaaesuser", AuthProto: "SHA", AuthPass: "mauvais-mot-de-passe", PrivProto: "AES", PrivPass: "privpass-aes"},
		"mauvaise clé de chiffrage": {User: "shaaesuser", AuthProto: "SHA", AuthPass: "authpass-sha", PrivProto: "AES", PrivPass: "mauvaise-cle-priv"},
		"mauvais protocole":         {User: "shaaesuser", AuthProto: "MD5", AuthPass: "authpass-sha", PrivProto: "AES", PrivPass: "privpass-aes"},
		"niveau insuffisant":        {User: "shaaesuser", AuthProto: "SHA", AuthPass: "authpass-sha"},
	}
	for name, cred := range bad {
		cred := cred
		t.Run(name, func(t *testing.T) {
			cfg := base
			cfg.V3 = []model.SNMPv3Cred{cred}
			start := time.Now()
			info, err := Probe(ctx, "127.0.0.1", cfg, DepthIdentity)
			if info != nil || err != nil {
				t.Errorf("identifiant invalide accepté: info=%+v err=%v", info, err)
			}
			if d := time.Since(start); d > 2*time.Second {
				t.Errorf("rejet en %v", d)
			}
		})
	}

	// Ordre de préférence : le premier identifiant v3 valide de la liste ;
	// une communauté valide passe avant tout identifiant v3.
	cfg := base
	cfg.V3 = []model.SNMPv3Cred{bad["mauvais mot de passe"], good[3], good[1]}
	info, err := Probe(ctx, "127.0.0.1", cfg, DepthIdentity)
	if err != nil || info == nil || info.V3User != "shaaesuser" {
		t.Errorf("préférence v3: info=%+v err=%v", info, err)
	}
	cfg.Communities = []string{"lanterne"}
	info, err = Probe(ctx, "127.0.0.1", cfg, DepthIdentity)
	if err != nil || info == nil || info.Version != "2c" {
		t.Errorf("préférence communauté: info=%+v err=%v", info, err)
	}
	cfg.Communities = []string{"inconnue"}
	start := time.Now()
	info, err = Probe(ctx, "127.0.0.1", cfg, DepthIdentity)
	if err != nil || info == nil || info.Version != "3" {
		t.Errorf("repli v3: info=%+v err=%v", info, err)
	}
	if d := time.Since(start); d > 700*time.Millisecond {
		t.Errorf("repli v3 en %v : le délai de grâce n'a pas joué", d)
	}
}
