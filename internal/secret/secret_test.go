package secret

import "testing"

func TestRoundTrip(t *testing.T) {
	for _, in := range []string{"", "public", "mot de passe é€ long " + string(make([]byte, 300))} {
		sealed := Seal(in)
		if got := Open(sealed); got != in {
			t.Fatalf("aller-retour : %q devient %q", in, got)
		}
		if Available() && in != "" && sealed == in {
			t.Fatalf("le secret %q n'a pas été chiffré", in)
		}
	}
	if got := Open("dpapi:pas-du-base64!"); got != "" {
		t.Fatalf("un secret illisible doit donner une chaîne vide, pas %q", got)
	}
	if got := Open("en clair"); got != "en clair" {
		t.Fatalf("un secret non chiffré doit être rendu tel quel, pas %q", got)
	}
}
