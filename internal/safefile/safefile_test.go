package safefile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// accept comprend tout sauf « illisible ».
func accept(into *string) func([]byte) error {
	return func(b []byte) error {
		if string(b) == "illisible" || len(b) == 0 {
			return errors.New("contenu incompris")
		}
		*into = string(b)
		return nil
	}
}

func TestWriteKeepsPreviousVersion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "donnees.json")
	for _, v := range []string{"un", "deux", "trois"} {
		if err := Write(path, []byte(v), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if got := read(t, path); got != "trois" {
		t.Errorf("contenu %q", got)
	}
	if got := read(t, path+BackupSuffix); got != "deux" {
		t.Errorf("version précédente %q", got)
	}
	if exists(path + tmpSuffix) {
		t.Error("le fichier temporaire est resté")
	}
}

// Une écriture qui échoue laisse l'ancienne version intacte.
func TestFailedWriteLeavesFileIntact(t *testing.T) {
	path := filepath.Join(t.TempDir(), "donnees.json")
	if err := Write(path, []byte("bon"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := WriteFunc(path, 0o600, func(w io.Writer) error {
		_, _ = w.Write([]byte("à moiti"))
		return errors.New("disque plein")
	})
	if err == nil {
		t.Fatal("l'échec de l'écriture n'est pas rapporté")
	}
	if got := read(t, path); got != "bon" {
		t.Errorf("contenu %q après une écriture ratée", got)
	}
	if exists(path + tmpSuffix) {
		t.Error("le fichier temporaire est resté")
	}
}

// Un fichier tenu un instant par un autre programme : le renommage est retenté.
func TestWriteRetriesRename(t *testing.T) {
	prevRename, prevDelays := rename, retryDelays
	t.Cleanup(func() { rename, retryDelays = prevRename, prevDelays })
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond, time.Millisecond}
	path := filepath.Join(t.TempDir(), "donnees.json")

	failures := 2
	rename = func(from, to string) error {
		if to == path && failures > 0 {
			failures--
			return errors.New("fichier utilisé par un autre processus")
		}
		return os.Rename(from, to)
	}
	if err := Write(path, []byte("ok"), 0o600); err != nil {
		t.Fatalf("écriture abandonnée malgré les nouvelles tentatives : %v", err)
	}
	if got := read(t, path); got != "ok" {
		t.Errorf("contenu %q", got)
	}

	// Tenu durablement : l'erreur remonte, l'ancienne version reste.
	failures = 100
	if err := Write(path, []byte("jamais"), 0o600); err == nil {
		t.Error("l'échec du renommage n'est pas rapporté")
	}
	if got := read(t, path); got != "ok" {
		t.Errorf("contenu %q après un renommage impossible", got)
	}
	if exists(path + tmpSuffix) {
		t.Error("le fichier temporaire est resté")
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "donnees.json")
	var got string

	if out := Read(path, accept(&got)); out != Missing || got != "" {
		t.Errorf("fichier absent : %v, %q", out, got)
	}

	if err := Write(path, []byte("un"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := Read(path, accept(&got)); out != Loaded || got != "un" {
		t.Errorf("fichier sain : %v, %q", out, got)
	}

	// Abîmé, avec une version précédente : elle est reprise, l'abîmé est gardé.
	if err := Write(path, []byte("deux"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("illisible"), 0o600); err != nil {
		t.Fatal(err)
	}
	got = ""
	if out := Read(path, accept(&got)); out != Restored || got != "un" {
		t.Errorf("fichier abîmé : %v, %q", out, got)
	}
	if exists(path) {
		t.Error("le fichier abîmé est resté en place : la prochaine écriture l'écraserait")
	}
	if c := read(t, path+CorruptSuffix); c != "illisible" {
		t.Errorf("copie de l'abîmé : %q", c)
	}

	// Abîmé sans version précédente utilisable.
	alone := filepath.Join(dir, "seul.json")
	if err := os.WriteFile(alone, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	got = ""
	if out := Read(alone, accept(&got)); out != Lost || got != "" {
		t.Errorf("fichier vide sans copie : %v, %q", out, got)
	}
	if !exists(alone + CorruptSuffix) {
		t.Error("le fichier illisible n'a pas été mis de côté")
	}

	// Supprimé par l'utilisateur pour repartir de zéro : la copie de secours
	// ne revient pas d'elle-même.
	reset := filepath.Join(dir, "reset.json")
	if err := Write(reset, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Write(reset, []byte("b"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(reset); err != nil {
		t.Fatal(err)
	}
	got = ""
	if out := Read(reset, accept(&got)); out != Missing || got != "" {
		t.Errorf("fichier supprimé : %v, %q", out, got)
	}
}
