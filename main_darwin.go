//go:build darwin

// Partie propre à macOS du programme de bureau.
package main

import (
	"bytes"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/altzone/lanterne/app"
)

//go:embed build/appicon.png
var appIcon []byte

// Launch ne démarre qu'un programme sous macOS : « open », qui confie une
// adresse (rdp://, smb://, ssh://) à l'application que le Mac lui associe.
// Le reste (PuTTY, l'Explorateur...) n'existe pas ici.
func (d *desktop) Launch(name string, args ...string) error {
	if name != "open" {
		return app.ErrNotInstalled
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/open", args...)
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return openError(args, stderr.String(), err)
	}
	return nil
}

// openError explique un refus d'« open », le plus souvent l'absence
// d'application pour ce type d'adresse.
func openError(args []string, stderr string, err error) error {
	target := ""
	if len(args) > 0 {
		target = args[len(args)-1]
	}
	scheme, _, _ := strings.Cut(target, ":")
	if strings.Contains(stderr, "-10814") || strings.Contains(strings.ToLower(stderr), "no application") {
		switch scheme {
		case "rdp":
			return errors.New("aucune application de bureau à distance : installez « Windows App » de Microsoft (Mac App Store)")
		case "ssh":
			return errors.New("aucune application ne sait ouvrir une adresse ssh:// sur ce Mac")
		}
		return fmt.Errorf("aucune application ne sait ouvrir les adresses %s:// sur ce Mac", scheme)
	}
	if msg := strings.TrimSpace(stderr); msg != "" {
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return errors.New(msg)
	}
	return err
}

// nativeNotify : le centre de notifications de macOS est disponible
// (application empaquetée, avec son identifiant de bundle).
var nativeNotify atomic.Bool

// started prépare les notifications une fois la fenêtre ouverte.
func (d *desktop) started() {
	if d.ctx == nil {
		return
	}
	if err := runtime.InitializeNotifications(d.ctx); err == nil {
		nativeNotify.Store(true)
	}
}

func (d *desktop) Notify(title, body string) {
	// L'interface affiche toujours la notification dans la fenêtre ; celle
	// de macOS s'y ajoute quand elle est permise.
	d.Emit("notify", map[string]string{"title": title, "body": body})
	go func() { _ = d.notify(title, body) }()
}

// TestNotify envoie une notification et dit pourquoi elle ne part pas.
func (d *desktop) TestNotify(title, body string) error {
	return d.notify(title, body)
}

func (d *desktop) notify(title, body string) error {
	if d.ctx != nil && nativeNotify.Load() {
		ok, err := runtime.CheckNotificationAuthorization(d.ctx)
		if err == nil && !ok {
			// Première fois : macOS demande l'accord de l'utilisateur.
			ok, err = runtime.RequestNotificationAuthorization(d.ctx)
		}
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("les notifications de Lanterne sont désactivées (Réglages Système → Notifications)")
		}
		return runtime.SendNotification(d.ctx, runtime.NotificationOptions{
			ID: fmt.Sprintf("lanterne-%d", time.Now().UnixNano()), Title: title, Body: body,
		})
	}
	// Hors d'une application empaquetée (développement) : AppleScript. Le
	// titre et le texte sont passés en arguments, jamais dans le script.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/osascript",
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run", title, body).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// registerAppID : rien à déclarer sous macOS, le bundle suffit.
func registerAppID() {}

// systemUsesLightTheme lit l'apparence de macOS pour éviter un éclair de la
// mauvaise couleur au démarrage.
func systemUsesLightTheme() bool {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/defaults", "read", "-g", "AppleInterfaceStyle").Output()
	return err != nil || !strings.Contains(string(out), "Dark")
}

// startState : macOS ramène lui-même une fenêtre trop grande à la taille de
// l'écran.
func startState(int, int) options.WindowStartState { return options.Normal }

// reportBOM : TextEdit lit l'UTF-8 sans marque.
const reportBOM = ""

// reportDirs : le rapport va dans le dossier temporaire (l'exécutable est à
// l'intérieur du bundle, qu'il ne faut pas modifier).
func reportDirs() []string { return nil }

// openReport ouvre le rapport dans l'éditeur de texte par défaut.
func openReport(path string) {
	_ = exec.Command("/usr/bin/open", "-t", path).Start()
}

// platformOptions complète les options de la fenêtre pour macOS : barre de
// titre et apparence du système, fenêtre « À propos », et les menus sans
// lesquels Cmd+C / Cmd+V ne fonctionnent pas dans la fenêtre.
func platformOptions(o *options.App) {
	o.Mac = &mac.Options{
		TitleBar:   mac.TitleBarDefault(),
		Appearance: mac.DefaultAppearance,
		About: &mac.AboutInfo{
			Title:   "Lanterne " + app.Version,
			Message: "Scanner et inventaire du réseau local.\nLicence MIT — github.com/altzone/lanterne",
			Icon:    appIcon,
		},
	}
	o.Menu = menu.NewMenuFromItems(menu.AppMenu(), menu.EditMenu(), menu.WindowMenu())
}
