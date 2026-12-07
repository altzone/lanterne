//go:build !windows

package discovery

import (
	"context"
	"errors"
)

// captureAvailable : pas de capture hors de Windows.
func captureAvailable() (bool, string) {
	return false, "l'écoute de niveau 2 n'est disponible que sous Windows avec Npcap"
}

// captureFrames n'est jamais appelé quand captureAvailable retourne false.
func captureFrames(ctx context.Context, s *session, filter string, handle func(frame []byte)) error {
	return errors.New("capture de niveau 2 non prise en charge sur cette plateforme")
}
