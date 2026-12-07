//go:build windows

package main

import (
	"io/fs"
	"log"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"

	"github.com/altzone/lanterne/frontend"
)

func main() {
	dist, _ := fs.Sub(frontend.Dist, "dist")
	if err := wails.Run(&options.App{
		Title:       "Lanterne",
		Width:       1360,
		Height:      860,
		AssetServer: &assetserver.Options{Assets: dist},
	}); err != nil {
		log.Fatal(err)
	}
}
