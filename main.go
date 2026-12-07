//go:build windows

// Lanterne — scanner et inventaire du réseau local pour Windows.
package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wailswin "github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows/registry"

	"github.com/altzone/lanterne/app"
	"github.com/altzone/lanterne/frontend"
	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/diag"
	"github.com/altzone/lanterne/internal/store"
	"github.com/altzone/lanterne/internal/winpkg"
)

// Identifiant d'application Windows de l'exécutable distribué seul
// (notifications). Installé depuis le Microsoft Store, Lanterne porte
// l'identité de son paquet : voir toastAppID.
const appID = "Lanterne.NetworkScanner"

// toastAppID rend l'identité sous laquelle émettre une notification : celle
// du paquet quand il y en a un (Windows n'en accepte pas d'autre), sinon
// celle que registerAppID déclare.
func toastAppID() string {
	if id := winpkg.AppID(); id != "" {
		return id
	}
	return appID
}

// desktop relie l'application à la fenêtre Wails et à Windows.
type desktop struct {
	ctx context.Context
}

func (d *desktop) Emit(event string, data any) {
	if d.ctx != nil {
		runtime.EventsEmit(d.ctx, event, data)
	}
}

func (d *desktop) OpenURL(url string) error {
	if d.ctx != nil {
		runtime.BrowserOpenURL(d.ctx, url)
	}
	return nil
}

func (d *desktop) SaveFile(defaultName string, data []byte) (string, error) {
	ext := filepath.Ext(defaultName)
	path, err := runtime.SaveFileDialog(d.ctx, runtime.SaveDialogOptions{
		DefaultFilename: defaultName,
		Filters:         []runtime.FileFilter{{DisplayName: "*" + ext, Pattern: "*" + ext}},
	})
	if err != nil || path == "" {
		return "", err
	}
	return path, os.WriteFile(path, data, 0o644)
}

func (d *desktop) Launch(name string, args ...string) error {
	var cmd *exec.Cmd
	if name == "ssh" {
		// Une session interactive a besoin de sa propre console.
		cmd = exec.Command("cmd.exe", append([]string{"/c", "start", "Lanterne SSH", "ssh"}, args...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	} else {
		cmd = exec.Command(name, args...)
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

// Script constant : le titre et le texte passent par des variables
// d'environnement et sont insérés comme nœuds de texte, jamais interprétés.
const toastScript = `$ErrorActionPreference='Stop'
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
[void]$t.Item(0).AppendChild($x.CreateTextNode($env:LANTERNE_TITLE))
[void]$t.Item(1).AppendChild($x.CreateTextNode($env:LANTERNE_BODY))
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:LANTERNE_APPID).Show([Windows.UI.Notifications.ToastNotification]::new($x))`

func toastCommand(ctx context.Context, title, body string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
		"-ExecutionPolicy", "Bypass", "-Command", toastScript)
	cmd.Env = append(os.Environ(), "LANTERNE_TITLE="+title, "LANTERNE_BODY="+body, "LANTERNE_APPID="+toastAppID())
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	return cmd
}

func (d *desktop) Notify(title, body string) {
	// L'interface affiche toujours la notification dans la fenêtre ; le
	// toast Windows s'y ajoute quand il est disponible.
	d.Emit("notify", map[string]string{"title": title, "body": body})
	cmd := toastCommand(context.Background(), title, body)
	if err := cmd.Start(); err == nil {
		go cmd.Wait()
	}
}

// TestNotify envoie une notification et attend le verdict de Windows : le
// diagnostic s'en sert pour dire pourquoi un toast ne part pas.
func (d *desktop) TestNotify(title, body string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	out, err := toastCommand(ctx, title, body).CombinedOutput()
	if ctx.Err() != nil {
		return errors.New("PowerShell n'a pas répondu en 12 s")
	}
	if err != nil {
		msg := strings.Join(strings.Fields(string(out)), " ")
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%v : %s", err, msg)
	}
	return nil
}

// registerAppID déclare l'application auprès de Windows pour que ses
// notifications portent son nom (clé utilisateur, aucun droit requis). Un
// paquet est déjà déclaré par son manifeste.
func registerAppID() {
	if winpkg.FamilyName() != "" {
		return
	}
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\AppUserModelId\`+appID, registry.SET_VALUE)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetStringValue("DisplayName", "Lanterne")
}

// systemUsesLightTheme lit le thème d'application de Windows pour éviter un
// éclair de la mauvaise couleur au démarrage.
func systemUsesLightTheme() bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Themes\Personalize`, registry.QUERY_VALUE)
	if err != nil {
		return true
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("AppsUseLightTheme")
	return err != nil || v != 0
}

// runDiag exécute le diagnostic sans ouvrir la fenêtre et écrit le rapport
// dans un fichier texte, ouvert ensuite dans le Bloc-notes. Chaque
// vérification est notée dès qu'elle commence : si l'une d'elles bloque ou
// fait tomber le programme, le fichier dit laquelle.
func runDiag(args []string) int {
	name := "lanterne-diagnostic-" + time.Now().Format("2006-01-02-150405") + ".txt"
	var candidates []string
	if len(args) > 0 && args[0] != "" {
		candidates = append(candidates, args[0])
	}
	if exe, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Join(filepath.Dir(exe), name))
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), name))
	var (
		f    *os.File
		path string
	)
	for _, c := range candidates {
		if file, err := os.Create(c); err == nil {
			f, path = file, c
			break
		}
	}
	if f == nil {
		return 2
	}
	const bom = "\ufeff" // pour que le Bloc-notes lise les accents
	write := func(s string) {
		_, _ = f.WriteString(s)
		_ = f.Sync()
	}
	write(bom + "Lanterne " + app.Version + " — diagnostic en cours…\n\n")

	code := 0
	application, err := app.New(&desktop{}, "")
	if err != nil {
		write("Ouverture du dossier de données impossible : " + err.Error() + "\n")
		code = 1
	} else {
		registerAppID()
		opts := app.DiagnosticOptions(application)
		// Hors de son propre réseau (machine d'intégration continue), on
		// écarte ce qui sonde le voisinage : LANTERNE_DIAG_SKIP=sweep,gateway
		if skip := os.Getenv("LANTERNE_DIAG_SKIP"); skip != "" {
			opts.Skip = strings.Split(skip, ",")
		}
		opts.OnStart = func(id string) { write(diag.Label(id) + " … ") }
		opts.OnCheck = func(c diag.Check) { write(c.Line() + "\n") }
		rep := diag.Run(context.Background(), opts)
		app.Close(application)
		// Le rapport complet remplace la trace écrite au fil de l'eau.
		if err := f.Truncate(0); err == nil {
			if _, err := f.Seek(0, 0); err == nil {
				write(bom + rep.Text)
			}
		}
		for _, c := range rep.Checks {
			if c.Status == diag.Fail {
				code = 1
			}
		}
	}
	f.Close()
	// Un chemin donné en argument : l'appelant est un script, il lira le
	// rapport lui-même.
	if len(args) == 0 || args[0] == "" {
		// Le Bloc-notes peut être extérieur au paquet : on lui donne
		// l'emplacement réel du fichier.
		_ = exec.Command("notepad.exe", winpkg.RealPath(path)).Start()
	}
	return code
}

func main() {
	// Avant tout le reste : une fin brutale laisse sa trace dans le dossier
	// de données, et le lancement suivant la propose.
	crashlog.Init(store.DefaultDir())
	if len(os.Args) > 1 {
		switch strings.ToLower(os.Args[1]) {
		case "--diag", "-diag", "/diag":
			os.Exit(runDiag(os.Args[2:]))
		}
	}
	platform := &desktop{}
	application, err := app.New(platform, "")
	if err != nil {
		log.Fatal(err)
	}
	registerAppID()
	dist, err := fs.Sub(frontend.Dist, "dist")
	if err != nil {
		log.Fatal(err)
	}
	bg := &options.RGBA{R: 16, G: 19, B: 24, A: 255}
	if systemUsesLightTheme() {
		bg = &options.RGBA{R: 246, G: 247, B: 249, A: 255}
	}
	err = wails.Run(&options.App{
		Title:            "Lanterne",
		Width:            1440,
		Height:           900,
		MinWidth:         1040,
		MinHeight:        640,
		BackgroundColour: bg,
		AssetServer:      &assetserver.Options{Assets: dist},
		Bind:             []interface{}{application},
		OnStartup: func(ctx context.Context) {
			platform.ctx = ctx
			app.Resume(application)
		},
		OnShutdown: func(context.Context) { app.Close(application) },
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "b1f0c7d2-lanterne-network-scanner",
			OnSecondInstanceLaunch: func(options.SecondInstanceData) {
				if platform.ctx != nil {
					runtime.WindowUnminimise(platform.ctx)
					runtime.Show(platform.ctx)
				}
			},
		},
		Windows: &wailswin.Options{
			Theme:               wailswin.SystemDefault,
			WebviewUserDataPath: filepath.Join(store.DefaultDir(), "webview"),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}
