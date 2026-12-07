//go:build windows

package shares

import "testing"

// L'appartenance à un domaine se lit sans erreur, et la réponse ne change pas
// d'un appel à l'autre.
func TestDomainJoined(t *testing.T) {
	first := domainJoined()
	if domainJoined() != first {
		t.Error("réponse instable")
	}
	t.Logf("poste membre d'un domaine : %v", first)
}
