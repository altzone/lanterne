package secret

import (
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	for _, in := range []string{"", "public", "mot de passe é€ long " + string(make([]byte, 300))} {
		sealed, err := Seal(in)
		if err != nil {
			t.Fatalf("chiffrement de %q : %v", in, err)
		}
		got, err := Open(sealed)
		if err != nil || got != in {
			t.Fatalf("aller-retour : %q devient %q (%v)", in, got, err)
		}
		if Supported() && in != "" && (sealed == in || !Sealed(sealed)) {
			t.Fatalf("le secret %q n'a pas été chiffré", in)
		}
	}
	// Sur un système qui chiffre, l'essai réel doit réussir ; ailleurs il
	// doit dire pourquoi il n'y a pas de chiffrement.
	if Supported() != Available() {
		t.Errorf("Supported %v, Available %v (%v)", Supported(), Available(), Check())
	}
}

func TestOpen(t *testing.T) {
	// Une forme chiffrée illisible est signalée, jamais confondue avec un
	// secret vide : l'appelant doit pouvoir la conserver.
	for _, stored := range []string{"dpapi:pas-du-base64!", "dpapi:AAAA", "dpapi:"} {
		got, err := Open(stored)
		if !errors.Is(err, ErrUnreadable) || got != "" {
			t.Errorf("%q : %q, %v ; attendu ErrUnreadable", stored, got, err)
		}
	}
	if got, err := Open("en clair"); err != nil || got != "en clair" {
		t.Errorf("un secret non chiffré doit être rendu tel quel, pas %q (%v)", got, err)
	}
	if got, err := Open(""); err != nil || got != "" {
		t.Errorf("secret vide : %q, %v", got, err)
	}
}
