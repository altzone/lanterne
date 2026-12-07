package app

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/diag"
)

// notifyTester est mis en œuvre par les hôtes capables d'envoyer une
// notification et de dire si l'envoi a réussi.
type notifyTester interface {
	TestNotify(title, body string) error
}

// DiagnosticOptions prépare un diagnostic pour ce poste ; il sert aussi au
// mode « --diag », sans fenêtre.
func DiagnosticOptions(a *App) diag.Options {
	opts := diag.Options{
		Version:  Version,
		DataDir:  a.store.Dir(),
		NmapPath: a.store.Settings().Nmap.Path,
	}
	opts.Notes = crashlog.Summary()
	if nt, ok := a.platform.(notifyTester); ok {
		opts.Notify = func() error {
			return nt.TestNotify("Lanterne", "Notification de test du diagnostic.")
		}
	}
	return opts
}

// RunDiagnostics vérifie un à un les mécanismes dont le scan dépend sur ce
// poste (ARP, ICMP, TCP, UDP, capture, chiffrement, session Windows...).
// L'avancement est publié par « diag:start » et « diag:check ».
func (a *App) RunDiagnostics() (diag.Report, error) {
	a.mu.Lock()
	if a.diagRunning {
		a.mu.Unlock()
		return diag.Report{}, errors.New("un diagnostic est déjà en cours")
	}
	a.diagRunning = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.diagRunning = false
		a.mu.Unlock()
	}()

	opts := DiagnosticOptions(a)
	opts.OnStart = func(id string) { a.platform.Emit("diag:start", id) }
	opts.OnCheck = func(c diag.Check) { a.platform.Emit("diag:check", c) }
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	rep := diag.Run(ctx, opts)

	a.mu.Lock()
	a.lastDiag = rep.Text
	a.mu.Unlock()
	return rep, nil
}

// GetDiagnosticChecks liste les vérifications du diagnostic, dans l'ordre.
func (a *App) GetDiagnosticChecks() []string { return diag.IDs() }

// SaveDiagnostics enregistre le dernier rapport de diagnostic dans un fichier
// texte. Retourne le chemin, ou "" si l'utilisateur a annulé.
func (a *App) SaveDiagnostics() (string, error) {
	a.mu.Lock()
	text := a.lastDiag
	a.mu.Unlock()
	if text == "" {
		return "", errors.New("aucun diagnostic à enregistrer")
	}
	name := fmt.Sprintf("lanterne-diagnostic-%s.txt", time.Now().Format("2006-01-02-1504"))
	// Marque d'ordre des octets : le Bloc-notes lit ainsi les accents.
	return a.platform.SaveFile(name, []byte("\ufeff"+text))
}

// CrashReport regroupe la trace d'un arrêt brutal précédent et les erreurs
// internes rattrapées depuis le lancement.
type CrashReport struct {
	Previous string   `json:"previous"`
	Errors   []string `json:"errors"`
	Text     string   `json:"text"` // l'ensemble, prêt à transmettre
}

// GetCrashReport indique si Lanterne s'est arrêté brutalement la fois
// précédente, et ce qui a été rattrapé depuis le lancement.
func (a *App) GetCrashReport() CrashReport {
	text := crashlog.Summary()
	if text != "" {
		text = fmt.Sprintf("Lanterne %s — %s/%s\n\n%s", Version, runtime.GOOS, runtime.GOARCH, text)
	}
	return CrashReport{Previous: crashlog.Previous(), Errors: crashlog.Recent(), Text: text}
}

// DismissCrashReport oublie la trace de l'arrêt brutal précédent.
func (a *App) DismissCrashReport() { crashlog.ClearPrevious() }

// ReportClientError consigne une erreur survenue dans l'interface.
func (a *App) ReportClientError(message, stack string) {
	crashlog.Report("interface", message, stack)
}
