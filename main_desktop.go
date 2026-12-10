//go:build windows || darwin

// Lanterne — scanner et inventaire du réseau local pour Windows et macOS.
// Ce fichier réunit ce que les deux systèmes partagent ; main_windows.go et
// main_darwin.go portent le reste.
package main

import (
	"context"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/altzone/lanterne/app"
	"github.com/altzone/lanterne/frontend"
	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/diag"
	"github.com/altzone/lanterne/internal/store"
)

// desktop relie l'application à la fenêtre Wails et au système.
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

// PickFile ouvre le sélecteur de fichiers du système.
func (d *desktop) PickFile(title string) (string, error) {
	return runtime.OpenFileDialog(d.ctx, runtime.OpenDialogOptions{Title: title, ShowHiddenFiles: true})
}

// runDiag exécute le diagnostic sans ouvrir la fenêtre et écrit le rapport
// dans un fichier texte, ouvert ensuite dans l'éditeur du système. Chaque
// vérification est notée dès qu'elle commence : si l'une d'elles bloque ou
// fait tomber le programme, le fichier dit laquelle.
func runDiag(args []string) int {
	name := "lanterne-diagnostic-" + time.Now().Format("2006-01-02-150405") + ".txt"
	var candidates []string
	if len(args) > 0 && args[0] != "" {
		candidates = append(candidates, args[0])
	}
	for _, dir := range reportDirs() {
		candidates = append(candidates, filepath.Join(dir, name))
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
	const bom = reportBOM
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
		openReport(path)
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
	opts := &options.App{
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
			platform.started()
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
	}
	platformOptions(opts)
	err = wails.Run(opts)
	if err != nil {
		log.Fatal(err)
	}
}
