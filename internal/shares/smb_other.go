//go:build !windows

package shares

import (
	"context"
	"errors"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// sessionSupported : la session de l'utilisateur n'est exploitable que sous
// Windows.
const sessionSupported = false

// domainJoined : l'appartenance à un domaine n'est connue que sous Windows.
func domainJoined() bool { return false }

// sessionShares n'existe que sous Windows ; ailleurs la méthode n'est jamais
// planifiée.
func sessionShares(ctx context.Context, host string, testAccess bool, timeout time.Duration) ([]model.Share, string, error) {
	return nil, "", errors.New("windows session unavailable")
}
