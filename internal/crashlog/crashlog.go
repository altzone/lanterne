// Package crashlog garde la trace de ce qui se passe mal : arrêts brutaux du
// programme (crash.log, écrit par le moteur d'exécution Go lui-même) et
// erreurs internes rattrapées (errors.log). Au lancement suivant, la trace
// du dernier arrêt brutal est proposée à l'utilisateur.
//
// Les traces ne contiennent que des noms de fonctions, des numéros de ligne
// et le message de l'erreur.
package crashlog

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"
	"sync"
	"time"
)

const (
	crashFile    = "crash.log"
	previousFile = "crash-precedent.log"
	errorsFile   = "errors.log"

	maxRead      = 4 << 20  // trace relue au lancement
	bannerMark   = "# "     // première ligne de crash.log : qui l'a écrit
	maxErrorsLog = 1 << 20  // au-delà, errors.log repart de zéro
	maxRecent    = 30       // erreurs rattrapées gardées en mémoire
	maxEntry     = 16 << 10 // taille d'une erreur rattrapée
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
//
// banner décrit le programme qui tourne (« Lanterne 1.0.0 — windows/amd64 —
// go1.26.11 ») : il est écrit en tête de crash.log, pour qu'une trace dise
// toujours quelle version l'a laissée, même relue après une mise à jour.
func Init(dataDir, banner string) string {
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
	if data, err := os.ReadFile(path); err == nil && crashed(string(data)) {
		if len(data) > maxRead {
			data = data[:maxRead]
		}
		previous = strings.ToValidUTF8(string(data), "?")
		// La trace est gardée à part : crash.log repart vide.
		_ = os.WriteFile(filepath.Join(dir, previousFile), data, 0o644)
	}
	// En ajout : ce que le moteur d'exécution écrira en mourant suit l'en-tête.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC|os.O_APPEND, 0o644)
	if err != nil {
		return previous
	}
	if banner = strings.Join(strings.Fields(banner), " "); banner != "" {
		_, _ = fmt.Fprintf(f, "%s%s — lancé le %s\n", bannerMark, banner, time.Now().Format("2006-01-02 15:04:05"))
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

// crashed dit si crash.log contient autre chose que son en-tête : le
// programme qui l'a ouvert est mort brutalement.
func crashed(content string) bool {
	if strings.HasPrefix(content, bannerMark) {
		_, content, _ = strings.Cut(content, "\n")
	}
	return strings.TrimSpace(content) != ""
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

// Reset oublie tout ce qui a été consigné : la trace de l'arrêt brutal
// précédent et les erreurs rattrapées, en mémoire comme sur le disque.
// crash.log reste en place : il ne contient que son en-tête, et le moteur
// d'exécution doit pouvoir y écrire si le programme tombe.
func Reset() error {
	mu.Lock()
	defer mu.Unlock()
	previous, recent = "", nil
	if dir == "" {
		return nil
	}
	var first error
	for _, name := range []string{previousFile, errorsFile} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, fs.ErrNotExist) && first == nil {
			first = err
		}
	}
	return first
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

// maxSummaryErrors : erreurs rattrapées montrées dans le résumé.
const maxSummaryErrors = 5

// Summary rend, en quelques dizaines de lignes, ce qu'il faut pour comprendre
// ce qui s'est mal passé : la cause du dernier arrêt brutal et la pile
// d'appels fautive, puis les dernières erreurs rattrapées. Fait pour être
// copié dans un message ; Full donne tout. "" s'il n'y a rien.
func Summary() string {
	prev, errs := Previous(), Recent()
	if prev == "" && len(errs) == 0 {
		return ""
	}
	var b strings.Builder
	if prev != "" {
		b.WriteString("=== Dernier arrêt brutal ===\n")
		b.WriteString(Digest(prev))
		b.WriteString("\n")
	}
	if len(errs) > 0 {
		if prev != "" {
			b.WriteString("\n")
		}
		b.WriteString("=== Erreurs internes rattrapées ===\n")
		if extra := len(errs) - maxSummaryErrors; extra > 0 {
			fmt.Fprintf(&b, "(%d plus anciennes dans le rapport complet)\n", extra)
			errs = errs[extra:]
		}
		for _, e := range errs {
			b.WriteString(digestEntry(e))
			b.WriteString("\n")
		}
	}
	return b.String()
}

// Full rend tout ce qui est connu, sans rien couper : la trace entière du
// dernier arrêt brutal (toutes les goroutines) et chaque erreur rattrapée
// avec sa pile. Fait pour être enregistré dans un fichier. "" s'il n'y a rien.
func Full() string {
	prev, errs := Previous(), Recent()
	if prev == "" && len(errs) == 0 {
		return ""
	}
	var b strings.Builder
	if prev != "" {
		b.WriteString("=== Dernier arrêt brutal ===\n")
		b.WriteString(strings.TrimSpace(prev))
		b.WriteString("\n\n")
	}
	if len(errs) > 0 {
		b.WriteString("=== Erreurs internes rattrapées ===\n")
		for _, e := range errs {
			b.WriteString(strings.TrimSpace(e))
			b.WriteString("\n\n")
		}
	}
	return b.String()
}

const (
	maxDigestFrames = 40 // appels gardés de la pile fautive
	maxDigestHead   = 12 // lignes gardées avant la pile
)

var goroutineLine = regexp.MustCompile(`^goroutine (\d+)\b.*?\[([^\]]*)\]:?\s*$`)

// Digest réduit la trace d'un arrêt brutal à l'essentiel : ce que le moteur
// d'exécution a dit de la cause, puis la pile de la goroutine fautive (la
// première de la trace), un appel par ligne, sans adresses mémoire ni chemins
// de la machine de compilation. Les autres goroutines sont seulement comptées.
func Digest(trace string) string {
	lines := strings.Split(strings.ReplaceAll(strings.TrimSpace(trace), "\r\n", "\n"), "\n")
	start := -1
	for i, l := range lines {
		if goroutineLine.MatchString(l) {
			start = i
			break
		}
	}
	if start < 0 {
		// Pas une trace Go : on en garde le début tel quel.
		return clip(trace, maxDigestHead+maxDigestFrames)
	}
	var out []string
	for _, l := range lines[:start] {
		if l = strings.TrimSpace(l); l != "" && len(out) < maxDigestHead {
			out = append(out, l)
		}
	}
	m := goroutineLine.FindStringSubmatch(lines[start])
	out = append(out, fmt.Sprintf("goroutine %s [%s] :", m[1], m[2]))
	end := start + 1
	for end < len(lines) && strings.TrimSpace(lines[end]) != "" {
		end++
	}
	out = append(out, frames(lines[start+1:end], maxDigestFrames)...)
	others := 0
	for _, l := range lines[end:] {
		if goroutineLine.MatchString(l) {
			others++
		}
	}
	if others > 0 {
		out = append(out, fmt.Sprintf("(%d autres goroutines dans le rapport complet)", others))
	}
	return strings.Join(out, "\n")
}

// frames met une pile d'appels au format « fonction (fichier:ligne) ».
func frames(lines []string, max int) []string {
	var out []string
	for i := 0; i < len(lines); i++ {
		l := lines[i]
		if strings.HasPrefix(l, "\t") || strings.TrimSpace(l) == "" {
			continue // emplacement sans fonction : déjà pris, ou ligne perdue
		}
		fn := strings.TrimSpace(l)
		if strings.HasPrefix(fn, "created by ") {
			fn, _, _ = strings.Cut(strings.TrimPrefix(fn, "created by "), " in goroutine ")
			fn = "créée par " + shortFunc(fn)
		} else {
			if j := strings.LastIndex(fn, "("); j > 0 {
				fn = fn[:j] // sans les arguments, des adresses mémoire
			}
			fn = shortFunc(fn)
		}
		if i+1 < len(lines) && strings.HasPrefix(lines[i+1], "\t") {
			if loc := strings.Fields(lines[i+1]); len(loc) > 0 {
				fn += " (" + shortPath(loc[0]) + ")"
			}
			i++
		}
		if len(out) == max {
			out = append(out, "  …")
			break
		}
		out = append(out, "  "+fn)
	}
	return out
}

func shortFunc(fn string) string {
	return strings.TrimPrefix(fn, "github.com/altzone/lanterne/")
}

// shortPath retire d'un chemin de fichier source ce qui tient à la machine
// qui a compilé le programme.
func shortPath(p string) string {
	p = filepath.ToSlash(p)
	if i := strings.Index(p, "/pkg/mod/golang.org/toolchain@"); i >= 0 {
		if j := strings.Index(p[i:], "/src/"); j >= 0 {
			return p[i+j+len("/src/"):]
		}
	}
	if i := strings.Index(p, "/pkg/mod/"); i >= 0 {
		return p[i+len("/pkg/mod/"):]
	}
	if i := strings.LastIndex(p, "/lanterne/"); i >= 0 {
		return p[i+len("/lanterne/"):]
	}
	if i := strings.LastIndex(p, "/src/"); i >= 0 {
		return p[i+len("/src/"):]
	}
	return p
}

// digestEntry réduit une erreur rattrapée : son titre, son message, puis sa
// pile d'appels au même format que Digest.
func digestEntry(entry string) string {
	lines := strings.Split(strings.TrimSpace(entry), "\n")
	for i, l := range lines {
		if goroutineLine.MatchString(l) {
			head := lines[:i]
			if len(head) > 4 {
				head = head[:4]
			}
			return strings.Join(append(append([]string(nil), head...), frames(lines[i+1:], 20)...), "\n")
		}
	}
	return clip(entry, 12)
}

// clip garde les premières lignes d'un texte.
func clip(s string, maxLines int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) <= maxLines {
		return strings.Join(lines, "\n")
	}
	return strings.Join(lines[:maxLines], "\n") + fmt.Sprintf("\n[… %d lignes de plus dans le rapport complet]", len(lines)-maxLines)
}
