package portscan

import (
	"context"
	"net"
	"reflect"
	"sort"
	"sync"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	got, err := ParsePorts(" 80, 22,8000-8003;443 22")
	if err != nil {
		t.Fatal(err)
	}
	want := []int{22, 80, 443, 8000, 8001, 8002, 8003}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	if got, err := ParsePorts(""); err != nil || len(got) != 0 {
		t.Fatalf("spécification vide : %v %v", got, err)
	}
	for _, bad := range []string{"0", "65536", "abc", "10-5", "80-", "-80", "1-70000"} {
		if _, err := ParsePorts(bad); err == nil {
			t.Errorf("%q aurait dû être refusé", bad)
		}
	}
}

func TestProfiles(t *testing.T) {
	quick, _ := Ports("quick", "")
	standard, _ := Ports("standard", "")
	deep, _ := Ports("deep", "")
	def, _ := Ports("", "")
	t.Logf("quick=%d standard=%d deep=%d", len(quick), len(standard), len(deep))

	if len(quick) < 25 || len(quick) > 45 {
		t.Errorf("profil quick : %d ports", len(quick))
	}
	if len(standard) < 180 || len(standard) > 280 {
		t.Errorf("profil standard : %d ports", len(standard))
	}
	if len(deep) < 900 || len(deep) > 1300 {
		t.Errorf("profil deep : %d ports", len(deep))
	}
	if !reflect.DeepEqual(def, standard) {
		t.Error("le profil vide doit valoir standard")
	}
	// Chaque profil contient le précédent et reste trié sans doublon.
	if !subset(quick, standard) || !subset(standard, deep) {
		t.Error("les profils doivent être emboîtés")
	}
	for _, list := range [][]int{quick, standard, deep} {
		if !sort.IntsAreSorted(list) {
			t.Error("liste non triée")
		}
		for i := 1; i < len(list); i++ {
			if list[i] == list[i-1] {
				t.Errorf("doublon %d", list[i])
			}
		}
	}
	for _, p := range []int{22, 80, 443, 445, 3389, 8291, 9100, 62078} {
		if !contains(quick, p) {
			t.Errorf("le profil quick doit contenir %d", p)
		}
	}

	custom, err := Ports("custom", "22,8000-8002")
	if err != nil || !reflect.DeepEqual(custom, []int{22, 8000, 8001, 8002}) {
		t.Errorf("custom : %v %v", custom, err)
	}
	if _, err := Ports("custom", ""); err == nil {
		t.Error("custom vide aurait dû échouer")
	}
	if _, err := Ports("nimporte", ""); err == nil {
		t.Error("profil inconnu aurait dû échouer")
	}

	// La liste retournée est une copie : la modifier ne touche pas le profil.
	quick[0] = 65535
	again, _ := Ports("quick", "")
	if again[0] == 65535 {
		t.Error("Ports doit retourner une copie")
	}
}

func subset(a, b []int) bool {
	for _, p := range a {
		if !contains(b, p) {
			return false
		}
	}
	return true
}

func contains(list []int, p int) bool {
	i := sort.SearchInts(list, p)
	return i < len(list) && list[i] == p
}

// listen ouvre n écouteurs locaux et retourne leurs ports.
func listen(t *testing.T, n int) []int {
	t.Helper()
	var ports []int
	for i := 0; i < n; i++ {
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
				c.Close()
			}
		}()
		ports = append(ports, l.Addr().(*net.TCPAddr).Port)
	}
	sort.Ints(ports)
	return ports
}

// closedPort retourne un port local sur lequel rien n'écoute.
func closedPort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	l.Close()
	return p
}

func TestScan(t *testing.T) {
	open := listen(t, 5)
	targets := append([]int{}, open...)
	for i := 0; i < 20; i++ {
		targets = append(targets, closedPort(t))
	}

	var mu sync.Mutex
	var seen []int
	inCallback := 0
	got := Scan(context.Background(), "127.0.0.1", targets, Options{Timeout: time.Second, Concurrency: 8}, func(p int) {
		mu.Lock()
		inCallback++
		if inCallback != 1 {
			t.Error("onOpen appelé en parallèle")
		}
		seen = append(seen, p)
		inCallback--
		mu.Unlock()
	})
	// Un port « fermé » a pu être réattribué entre-temps : on vérifie que tous
	// les ports ouverts connus sont trouvés et que le résultat est trié.
	for _, p := range open {
		if !contains(got, p) {
			t.Errorf("port ouvert %d non détecté (résultat %v)", p, got)
		}
	}
	if !sort.IntsAreSorted(got) {
		t.Errorf("résultat non trié : %v", got)
	}
	sort.Ints(seen)
	if !reflect.DeepEqual(seen, got) {
		t.Errorf("onOpen a vu %v, Scan a retourné %v", seen, got)
	}
}

func TestScanDefaultsAndEmpty(t *testing.T) {
	if got := Scan(context.Background(), "127.0.0.1", nil, Options{}, nil); got != nil {
		t.Errorf("liste vide : %v", got)
	}
	open := listen(t, 1)
	got := Scan(context.Background(), "127.0.0.1", open, Options{}, nil)
	if !reflect.DeepEqual(got, open) {
		t.Errorf("got %v, want %v", got, open)
	}
}

func TestScanCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ports, _ := Ports("deep", "")
	start := time.Now()
	// 192.0.2.0/24 (TEST-NET-1) n'est pas routé : sans annulation, chaque port
	// attendrait le délai complet.
	got := Scan(ctx, "192.0.2.1", ports, Options{Timeout: 5 * time.Second}, nil)
	if len(got) != 0 {
		t.Errorf("aucun port attendu, obtenu %v", got)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("l'annulation n'a pas interrompu le scan (%v)", d)
	}
}

func TestGlobalLimit(t *testing.T) {
	defer SetGlobalLimit(0)
	SetGlobalLimit(2)
	if GlobalLimit() != 2 {
		t.Fatalf("limite = %d", GlobalLimit())
	}
	// Avec une limite de 2, le scan doit tout de même aboutir.
	open := listen(t, 6)
	got := Scan(context.Background(), "127.0.0.1", open, Options{Timeout: time.Second, Concurrency: 6}, nil)
	if !reflect.DeepEqual(got, open) {
		t.Errorf("got %v, want %v", got, open)
	}

	// Jetons tous pris : acquire doit rendre la main à l'annulation.
	r1, r2 := acquire(context.Background()), acquire(context.Background())
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if acquire(ctx) != nil {
		t.Error("acquire aurait dû échouer une fois la limite atteinte")
	}
	r1()
	r2()

	SetGlobalLimit(0)
	if GlobalLimit() != DefaultGlobalLimit {
		t.Errorf("limite par défaut non rétablie : %d", GlobalLimit())
	}
}
