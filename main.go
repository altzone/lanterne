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
	"unsafe"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	wailswin "github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/sys/windows"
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

// PickFile ouvre le sélecteur de fichiers de Windows.
func (d *desktop) PickFile(title string) (string, error) {
	return runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: title, ShowHiddenFiles: true})
}

func (d *desktop) Launch(name string, args ...string) error {
	var cmd *exec.Cmd
	if name == "putty" {
		putty, err := puttyPath()
		if err != nil {
			return err
		}
		cmd = exec.Command(putty, args...)
	} else if name == "ssh" {
		ssh, err := sshPath()
		if err != nil {
			return err
		}
		// Une session interactive a besoin de sa propre console. « start »
		// reçoit le chemin complet du client : sans lui, il lancerait le
		// premier « ssh » venu, à commencer par celui du dossier courant.
		cmd = exec.Command(systemProgram("cmd.exe"), append([]string{"/d", "/c", "start", "Lanterne SSH", ssh}, args...)...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	} else if name == "explorer.exe" {
		exe := systemProgram(name)
		line, err := explorerLine(exe, args)
		if err != nil {
			return err
		}
		cmd = exec.Command(exe)
		cmd.SysProcAttr = &syscall.SysProcAttr{CmdLine: line}
	} else {
		cmd = exec.Command(systemProgram(name), args...)
	}
	if home, err := os.UserHomeDir(); err == nil {
		cmd.Dir = home
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go cmd.Wait()
	return nil
}

// explorerLine compose la ligne de commande de l'Explorateur. Il découpe la
// sienne aux virgules, qu'un nom de partage peut contenir (« \\nas\a,/select »
// serait lu comme deux arguments) : chaque chemin est donc mis entre
// guillemets, ce que Go ne fait de lui-même que s'il contient une espace.
func explorerLine(exe string, paths []string) (string, error) {
	line := `"` + exe + `"`
	for _, p := range paths {
		// Un guillemet fermerait ceux-ci ; une barre oblique inversée finale
		// l'échapperait.
		if p == "" || strings.Contains(p, `"`) || strings.HasSuffix(p, `\`) {
			return "", errors.New("chemin invalide")
		}
		line += ` "` + p + `"`
	}
	return line, nil
}

// systemProgram rend le chemin complet d'un programme de Windows (cmd.exe,
// explorer.exe, mstsc.exe...) : un programme du même nom posé ailleurs n'est
// jamais lancé à sa place. Le nom est rendu tel quel s'il n'y est pas.
func systemProgram(name string) string {
	var dirs []string
	if d, err := windows.GetSystemDirectory(); err == nil {
		dirs = append(dirs, d)
	}
	if d, err := windows.GetWindowsDirectory(); err == nil {
		dirs = append(dirs, d)
	}
	return findProgram(name, dirs)
}

func findProgram(name string, dirs []string) string {
	if name != filepath.Base(name) {
		return name
	}
	for _, d := range dirs {
		p := filepath.Join(d, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return name
}

// puttyPath rend le chemin complet de PuTTY : son dossier d'installation
// habituel, sinon le PATH (jamais le dossier courant, que LookPath refuse).
func puttyPath() (string, error) {
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"} {
		if dir := os.Getenv(env); dir != "" {
			p := filepath.Join(dir, "PuTTY", "putty.exe")
			if _, err := os.Stat(p); err == nil {
				return p, nil
			}
		}
	}
	if p, err := exec.LookPath("putty.exe"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs, nil
		}
	}
	return "", app.ErrNotInstalled
}

// sshPath rend le chemin complet du client SSH : celui de Windows, sinon
// celui du PATH (jamais celui du dossier courant, que LookPath refuse).
func sshPath() (string, error) {
	if d, err := windows.GetSystemDirectory(); err == nil {
		p := filepath.Join(d, "OpenSSH", "ssh.exe")
		if _, err := os.Stat(p); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath("ssh.exe"); err == nil {
		if abs, err := filepath.Abs(p); err == nil {
			return abs, nil
		}
	}
	return "", errors.New("client SSH introuvable : installez le « Client OpenSSH » (Paramètres de Windows → Fonctionnalités facultatives)")
}

// Script constant : le titre et le texte passent par des variables
// d'environnement et sont insérés comme nœuds de texte, jamais interprétés.
// Une erreur est écrite en clair sur la sortie standard (« error=... ») : sur
// la sortie d'erreur, PowerShell l'emballerait dans du XML illisible.
const toastScript = `$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
try {
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]
$x = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$t = $x.GetElementsByTagName('text')
[void]$t.Item(0).AppendChild($x.CreateTextNode($env:LANTERNE_TITLE))
[void]$t.Item(1).AppendChild($x.CreateTextNode($env:LANTERNE_BODY))
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:LANTERNE_APPID).Show([Windows.UI.Notifications.ToastNotification]::new($x))
} catch {
[Console]::Out.WriteLine('error=' + $_.Exception.Message)
exit 1
}`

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
	out, err := toastCommand(ctx, title, body).Output()
	if ctx.Err() != nil {
		return errors.New("PowerShell n'a pas répondu en 12 s")
	}
	if err := toastVerdict(string(out), err); err != nil {
		return err
	}
	// Windows accepte sans rien dire une notification qu'il n'affichera pas.
	if why := notificationsOff(toastAppID()); why != "" {
		return errors.New(why)
	}
	return nil
}

// toastVerdict lit ce que le script de notification a répondu.
func toastVerdict(out string, runErr error) error {
	for _, line := range strings.Split(out, "\n") {
		if msg, ok := strings.CutPrefix(strings.TrimSpace(line), "error="); ok {
			if len(msg) > 300 {
				msg = msg[:300]
			}
			return errors.New(msg)
		}
	}
	if runErr != nil {
		msg := strings.Join(strings.Fields(out), " ")
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return fmt.Errorf("%v %s", runErr, msg)
	}
	return nil
}

// notificationsOff dit pourquoi Windows n'affichera pas les notifications de
// cette application ("" si rien ne s'y oppose) : elles sont coupées pour tout
// le compte, ou pour Lanterne seulement (Paramètres → Système →
// Notifications).
func notificationsOff(id string) string {
	const base = `Software\Microsoft\Windows\CurrentVersion\`
	if disabled(base+"PushNotifications", "ToastEnabled") {
		return "Windows a accepté la notification mais ne l'affichera pas : les notifications sont désactivées (Paramètres → Système → Notifications)"
	}
	if disabled(base+`Notifications\Settings\`+id, "Enabled") {
		return "Windows a accepté la notification mais ne l'affichera pas : celles de Lanterne sont désactivées (Paramètres → Système → Notifications)"
	}
	return ""
}

// disabled : la valeur existe dans le registre de l'utilisateur et vaut 0.
func disabled(key, value string) bool {
	k, err := registry.OpenKey(registry.CURRENT_USER, key, registry.QUERY_VALUE)
	if err != nil {
		return false
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue(value)
	return err == nil && v == 0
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
		_ = exec.Command(systemProgram("notepad.exe"), winpkg.RealPath(path)).Start()
	}
	return code
}

// closeWithin arrête proprement l'application sans retenir la fermeture : un
// scan qui tarde à s'interrompre (une sonde en attente de son délai) ne laisse
// pas un processus sans fenêtre derrière lui. Les fichiers sont écrits d'un
// bloc, l'arrêt en cours d'écriture ne les abîme pas.
func closeWithin(a *app.App, limit time.Duration) {
	done := make(chan struct{})
	go func() {
		defer crashlog.Recover("fermeture")
		defer close(done)
		app.Close(a)
	}()
	select {
	case <-done:
	case <-time.After(limit):
	}
}

// startState ouvre la fenêtre agrandie quand l'écran principal ne peut pas la
// contenir (portable 1366 × 768, ou 1920 × 1080 mis à l'échelle à 125 %) : à
// sa taille prévue, elle déborderait sous la barre des tâches.
func startState(width, height int) options.WindowStartState {
	if w, h, ok := workArea(); ok && !fits(width, height, w, h) {
		return options.Maximised
	}
	return options.Normal
}

func fits(width, height, areaW, areaH int) bool { return width <= areaW && height <= areaH }

// workArea rend la taille utile de l'écran principal, barre des tâches
// déduite, dans l'unité des dimensions données à Wails (pixels à 96 ppp).
func workArea() (w, h int, ok bool) {
	user32 := windows.NewLazySystemDLL("user32.dll")
	spi := user32.NewProc("SystemParametersInfoW")
	if spi.Find() != nil {
		return 0, 0, false
	}
	var rc struct{ Left, Top, Right, Bottom int32 }
	const spiGetWorkArea = 0x0030
	if r, _, _ := spi.Call(spiGetWorkArea, 0, uintptr(unsafe.Pointer(&rc)), 0); r == 0 {
		return 0, 0, false
	}
	dpi := 96
	if p := user32.NewProc("GetDpiForSystem"); p.Find() == nil {
		if v, _, _ := p.Call(); v >= 96 && v <= 960 {
			dpi = int(v)
		}
	}
	w = int(rc.Right-rc.Left) * 96 / dpi
	h = int(rc.Bottom-rc.Top) * 96 / dpi
	return w, h, w > 0 && h > 0
}

func main() {
	// Avant tout le reste : une fin brutale laisse sa trace dans le dossier
	// de données, et le lancement suivant la propose.
	crashlog.Init(store.DefaultDir(), app.Banner())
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
		WindowStartState: startState(1440, 900),
		OnShutdown:       func(context.Context) { closeWithin(application, 3*time.Second) },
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
