// Package portscan réalise un scan de ports TCP par connexion.
package portscan

import (
	"context"
	"errors"
	"fmt"
	"github.com/altzone/lanterne/internal/crashlog"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Valeurs par défaut.
const (
	DefaultTimeout     = 1500 * time.Millisecond
	DefaultConcurrency = 64
	// DefaultGlobalLimit plafonne le nombre total de connexions en cours
	// d'établissement, tous hôtes confondus. Sous Windows, des milliers de
	// tentatives simultanées épuisent les tampons de sockets (WSAENOBUFS) et la
	// plage de ports éphémères.
	DefaultGlobalLimit = 512
)

// Options règle le scan d'un hôte.
type Options struct {
	Timeout     time.Duration // délai de connexion par port
	Concurrency int           // connexions simultanées vers l'hôte
}

// globalSem est le sémaphore global du paquet. Il est remplacé d'un bloc par
// SetGlobalLimit : les connexions en cours rendent leur jeton à l'ancien canal.
var globalSem atomic.Pointer[chan struct{}]

func init() { SetGlobalLimit(DefaultGlobalLimit) }

// SetGlobalLimit fixe le plafond total de connexions simultanées du paquet
// (tous appels à Scan confondus). Une valeur <= 0 rétablit la valeur par défaut.
func SetGlobalLimit(n int) {
	if n <= 0 {
		n = DefaultGlobalLimit
	}
	ch := make(chan struct{}, n)
	globalSem.Store(&ch)
}

// GlobalLimit retourne le plafond global courant.
func GlobalLimit() int { return cap(*globalSem.Load()) }

// acquire prend un jeton global ; retourne la fonction de restitution, ou nil
// si ctx est annulé avant.
func acquire(ctx context.Context) func() {
	ch := *globalSem.Load()
	select {
	case ch <- struct{}{}:
		return func() { <-ch }
	case <-ctx.Done():
		return nil
	}
}

// ParsePorts analyse une liste "22,80,8000-8100". Les séparateurs acceptés
// sont la virgule, le point-virgule et l'espace. Le résultat est trié et
// dédoublonné.
func ParsePorts(spec string) ([]int, error) {
	fields := strings.FieldsFunc(spec, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	seen := make(map[int]struct{})
	for _, f := range fields {
		lo, hi, err := parseRange(f)
		if err != nil {
			return nil, err
		}
		for p := lo; p <= hi; p++ {
			seen[p] = struct{}{}
		}
	}
	out := make([]int, 0, len(seen))
	for p := range seen {
		out = append(out, p)
	}
	sort.Ints(out)
	return out, nil
}

func parseRange(f string) (lo, hi int, err error) {
	a, b, isRange := strings.Cut(f, "-")
	lo, err = parsePort(a)
	if err != nil {
		return 0, 0, fmt.Errorf("port invalide %q", f)
	}
	hi = lo
	if isRange {
		hi, err = parsePort(b)
		if err != nil {
			return 0, 0, fmt.Errorf("plage de ports invalide %q", f)
		}
		if hi < lo {
			return 0, 0, fmt.Errorf("plage de ports inversée %q", f)
		}
	}
	return lo, hi, nil
}

func parsePort(s string) (int, error) {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("hors limites")
	}
	return n, nil
}

// Ports retourne la liste de ports d'un profil : "quick", "standard", "deep"
// ou "custom" (custom est alors analysé, ex. "22,80,443,8000-8100"). Un profil
// vide vaut "standard".
func Ports(profile, custom string) ([]int, error) {
	switch strings.ToLower(strings.TrimSpace(profile)) {
	case "quick":
		return clone(quickPorts), nil
	case "", "standard":
		return clone(standardPorts), nil
	case "deep":
		return clone(deepPorts), nil
	case "custom":
		ports, err := ParsePorts(custom)
		if err != nil {
			return nil, err
		}
		if len(ports) == 0 {
			return nil, errors.New("liste de ports personnalisée vide")
		}
		return ports, nil
	}
	return nil, fmt.Errorf("profil de ports inconnu %q", profile)
}

func clone(in []int) []int {
	out := make([]int, len(in))
	copy(out, in)
	return out
}

// Scan teste les ports et retourne ceux qui sont ouverts, triés. onOpen, si
// non nil, est appelé dès qu'un port est trouvé ouvert (les appels sont
// sérialisés : jamais deux en même temps pour un même Scan).
func Scan(ctx context.Context, ip string, ports []int, opts Options, onOpen func(port int)) []int {
	if len(ports) == 0 {
		return nil
	}
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	workers := opts.Concurrency
	if workers <= 0 {
		workers = DefaultConcurrency
	}
	if workers > len(ports) {
		workers = len(ports)
	}

	var (
		mu   sync.Mutex
		open []int
		wg   sync.WaitGroup
	)
	jobs := make(chan int)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer crashlog.Recover("portscan.Scan")
			defer wg.Done()
			for port := range jobs {
				if !probe(ctx, ip, port, timeout) {
					continue
				}
				mu.Lock()
				open = append(open, port)
				if onOpen != nil {
					onOpen(port)
				}
				mu.Unlock()
			}
		}()
	}
feed:
	for _, port := range ports {
		select {
		case jobs <- port:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()

	sort.Ints(open)
	return open
}

// probe tente une connexion TCP. En cas de pénurie de ressources locales
// (descripteurs, tampons, ports éphémères), la tentative est rejouée après une
// courte pause plutôt que de conclure à tort que le port est fermé.
func probe(ctx context.Context, ip string, port int, timeout time.Duration) bool {
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}
	for attempt := 0; attempt < 3; attempt++ {
		release := acquire(ctx)
		if release == nil {
			return false
		}
		conn, err := dialer.DialContext(ctx, "tcp", addr)
		release()
		if err == nil {
			// Fermeture par RST : évite de laisser la connexion en TIME_WAIT et
			// d'immobiliser un port éphémère.
			if tc, ok := conn.(*net.TCPConn); ok {
				_ = tc.SetLinger(0)
			}
			_ = conn.Close()
			return true
		}
		if !localExhaustion(err) {
			return false
		}
		select {
		case <-time.After(time.Duration(attempt+1) * 150 * time.Millisecond):
		case <-ctx.Done():
			return false
		}
	}
	return false
}

// localExhaustion reconnaît les erreurs dues à la machine locale et non à la
// cible.
func localExhaustion(err error) bool {
	if errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.EADDRNOTAVAIL) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, s := range []string{
		"too many open files",
		"no buffer space",
		"buffer space",
		"cannot assign requested address",
		"only one usage of each socket address",
	} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
