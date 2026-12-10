//go:build !windows

package discovery

import (
	"context"
	"errors"
	"net"
)

// captureUnavailable dit pourquoi : sous macOS et Linux, lire les trames
// brutes demande les droits administrateur, que Lanterne ne prend pas.
const captureUnavailable = "l'écoute de niveau 2 demande les droits administrateur sur ce système ; LLDP et CDP sont lus en SNMP sur les switches"

// captureAvailable : pas de capture hors de Windows.
func captureAvailable() (bool, string) {
	return false, captureUnavailable
}

func captureState() string { return CaptureMissing }

// captureFrames n'est jamais appelé quand captureAvailable retourne false.
func captureFrames(ctx context.Context, local net.IP, filter string, handle func(frame []byte)) error {
	return errors.New("capture de niveau 2 non prise en charge sur cette plateforme")
}
