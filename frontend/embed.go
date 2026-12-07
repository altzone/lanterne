// Package frontend embarque l'interface web compilée (frontend/dist).
package frontend

import "embed"

//go:embed all:dist
var Dist embed.FS
