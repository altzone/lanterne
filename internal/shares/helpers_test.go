package shares

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

// freePort réserve puis libère un port TCP de la boucle locale.
func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

// usePort remplace un port du paquet pour la durée de l'essai.
func usePort(t *testing.T, target *int, port int) {
	t.Helper()
	old := *target
	*target = port
	t.Cleanup(func() { *target = old })
}

// redirectTo détourne vers host toutes les connexions du paquet, port
// inchangé : un essai peut ainsi viser une adresse quelconque sans sortir de
// la machine.
func redirectTo(t *testing.T, host string) {
	t.Helper()
	old := dialContext
	dialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		return old(ctx, network, net.JoinHostPort(host, port))
	}
	t.Cleanup(func() { dialContext = old })
}

// serve lance un faux serveur TCP local : handle est appelé pour chaque
// connexion, qui est fermée à son retour. Retourne le port d'écoute.
func serve(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				handle(c)
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

// noSecret vérifie que le mot de passe n'apparaît nulle part dans le résultat.
func noSecret(t *testing.T, scan *model.ShareScan, secrets ...string) {
	t.Helper()
	raw, err := json.Marshal(scan)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range secrets {
		if s != "" && bytes.Contains(raw, []byte(s)) {
			t.Fatalf("le mot de passe figure dans le résultat : %s", raw)
		}
	}
}
