// Package crashlog garde la trace de ce qui se passe mal : arrêts brutaux du
// programme (crash.log, écrit par le moteur d'exécution Go lui-même) et
// erreurs internes rattrapées (errors.log). Au lancement suivant, la trace
// du dernier arrêt brutal est proposée à l'utilisateur.
//
// Les traces ne contiennent que des noms de fonctions, des numéros de ligne
// et le message de l'erreur.
package crashlog

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

const (
	crashFile    = "crash.log"
	previousFile = "crash-precedent.log"
	errorsFile   = "errors.log"

	maxRead      = 256 << 10 // trace relue au lancement
	maxErrorsLog = 1 << 20   // au-delà, errors.log repart de zéro
	maxRecent    = 30        // erreurs rattrapées gardées en mémoire
	maxEntry     = 16 << 10  // taille d'une erreur rattrapée
)

var (
	mu       sync.Mutex
	dir      string
	previous string   // trace de l'arrêt brutal précédent
	recent   []string // erreurs rattrapées depuis le lancement
	crashOut *os.File // gardé ouvert : le moteur d'exécution y écrit en mourant
)

// Init prépare les journaux dans dir. À appeler une fois, au tout début du
// programme. Retourne la trace laissée par un arrêt brutal précédent, ou "".
func Init(dataDir string) string {
	mu.Lock()
	defer mu.Unlock()
	dir = dataDir
	if dir == "" {
		return ""
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	path := filepath.Join(dir, crashFile)
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) > 0 {
		if len(data) > maxRead {
			data = data[:maxRead]
		}
		previous = strings.ToValidUTF8(string(data), "?")
		// La trace est gardée à part : crash.log repart vide.
		_ = os.WriteFile(filepath.Join(dir, previousFile), data, 0o644)
	}
	f, err := os.Create(path)
	if err != nil {
		return previous
	}
	// Toute fin brutale (panique non rattrapée, erreur fatale, exception
	// venue d'un appel au système) laisse désormais sa trace dans crash.log.
	if err := debug.SetCrashOutput(f, debug.CrashOptions{}); err != nil {
		f.Close()
		return previous
	}
	crashOut = f
	return previous
}

// Previous retourne la trace de l'arrêt brutal précédent, ou "".
func Previous() string {
	mu.Lock()
	defer mu.Unlock()
	return previous
}

// ClearPrevious oublie la trace de l'arrêt brutal précédent (l'utilisateur
// l'a vue).
func ClearPrevious() {
	mu.Lock()
	defer mu.Unlock()
	previous = ""
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, previousFile))
	}
}

// Recent retourne les erreurs internes rattrapées depuis le lancement, de la
// plus ancienne à la plus récente.
func Recent() []string {
	mu.Lock()
	defer mu.Unlock()
	return append([]string(nil), recent...)
}

// Recover, appelée par defer en tête d'une goroutine, rattrape une panique :
// elle est consignée avec sa pile d'appels et le programme continue.
//
//	go func() {
//		defer crashlog.Recover("analyse d'un hôte")
//		...
//	}()
func Recover(where string) {
	if r := recover(); r != nil {
		Report(where, fmt.Sprintf("panique : %v", r), string(debug.Stack()))
	}
}

// Report consigne une erreur interne (côté moteur ou côté interface).
func Report(where, message, stack string) {
	entry := fmt.Sprintf("%s — %s\n%s\n%s", time.Now().Format("2006-01-02 15:04:05"), where, message, strings.TrimSpace(stack))
	if len(entry) > maxEntry {
		entry = entry[:maxEntry] + "\n[tronqué]"
	}
	entry = strings.ToValidUTF8(entry, "?")

	mu.Lock()
	defer mu.Unlock()
	// La même erreur répétée (un paquet reçu chaque seconde...) n'est gardée
	// qu'une fois en mémoire.
	key := where + "\n" + message
	for _, e := range recent {
		if strings.Contains(e, key) {
			return
		}
	}
	recent = append(recent, entry)
	if len(recent) > maxRecent {
		recent = recent[len(recent)-maxRecent:]
	}
	if dir == "" {
		return
	}
	path := filepath.Join(dir, errorsFile)
	flag := os.O_CREATE | os.O_WRONLY | os.O_APPEND
	if st, err := os.Stat(path); err == nil && st.Size() > maxErrorsLog {
		flag = os.O_CREATE | os.O_WRONLY | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flag, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(entry + "\n\n")
}

// Summary rend, en texte, tout ce qui est connu : l'arrêt brutal précédent
// et les erreurs rattrapées. "" s'il n'y a rien.
func Summary() string {
	prev, errs := Previous(), Recent()
	if prev == "" && len(errs) == 0 {
		return ""
	}
	var b strings.Builder
	if prev != "" {
		b.WriteString("=== Dernier arrêt brutal ===\n")
		b.WriteString(clip(prev, 200))
		b.WriteString("\n")
	}
	if len(errs) > 0 {
		b.WriteString("=== Erreurs internes rattrapées ===\n")
		for _, e := range errs {
			b.WriteString(clip(e, 60))
			b.WriteString("\n\n")
		}
	}
	return b.String()
}

// clip garde les premières lignes d'un texte.
func clip(s string, maxLines int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) <= maxLines {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[:maxLines], "\n") + fmt.Sprintf("\n[… %d lignes de plus]", len(lines)-maxLines)
}
