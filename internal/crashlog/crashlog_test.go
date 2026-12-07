package crashlog

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func reset() {
	mu.Lock()
	defer mu.Unlock()
	dir, previous, recent = "", "", nil
}

func TestRecoverKeepsGoing(t *testing.T) {
	reset()
	dir := t.TempDir()
	Init(dir)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer Recover("essai")
		var m map[string]int
		m["x"] = 1 // panique
	}()
	<-done
	errs := Recent()
	if len(errs) != 1 || !strings.Contains(errs[0], "essai") || !strings.Contains(errs[0], "nil map") {
		t.Fatalf("erreurs = %q", errs)
	}
	if !strings.Contains(errs[0], "crashlog_test.go") {
		t.Errorf("pile d'appels absente : %q", errs[0])
	}
	data, err := os.ReadFile(filepath.Join(dir, errorsFile))
	if err != nil || !strings.Contains(string(data), "nil map") {
		t.Errorf("errors.log = %q, %v", data, err)
	}
	// La même erreur répétée n'est gardée qu'une fois.
	Report("essai", "panique : assignment to entry in nil map", "")
	if n := len(Recent()); n != 1 {
		t.Errorf("%d erreurs après un doublon", n)
	}
	if s := Summary(); !strings.Contains(s, "Erreurs internes rattrapées") {
		t.Errorf("résumé = %q", s)
	}
}

func TestPreviousCrashIsOffered(t *testing.T) {
	reset()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, crashFile), []byte("panic: boum\n\ngoroutine 1 [running]:\nmain.main()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := Init(dir); !strings.Contains(got, "panic: boum") {
		t.Fatalf("Init = %q", got)
	}
	if !strings.Contains(Summary(), "Dernier arrêt brutal") {
		t.Errorf("résumé = %q", Summary())
	}
	// crash.log repart vide ; la trace est gardée à part jusqu'à ce qu'on l'écarte.
	if data, _ := os.ReadFile(filepath.Join(dir, crashFile)); len(data) != 0 {
		t.Errorf("crash.log non vidé : %q", data)
	}
	if _, err := os.Stat(filepath.Join(dir, previousFile)); err != nil {
		t.Errorf("trace précédente absente : %v", err)
	}
	ClearPrevious()
	if Previous() != "" || Summary() != "" {
		t.Errorf("trace encore présente après ClearPrevious")
	}
	// Un lancement sans arrêt brutal ne propose rien.
	reset()
	if got := Init(dir); got != "" {
		t.Errorf("Init après un arrêt normal = %q", got)
	}
}

// Un vrai arrêt brutal : le programme meurt d'une panique non rattrapée et
// sa trace se retrouve dans crash.log.
func TestRealCrashLeavesATrace(t *testing.T) {
	if os.Getenv("CRASHLOG_CHILD") != "" {
		Init(os.Getenv("CRASHLOG_CHILD"))
		go func() { panic("arrêt brutal d'essai") }()
		select {}
	}
	dir := t.TempDir()
	cmd := exec.Command(os.Args[0], "-test.run", "TestRealCrashLeavesATrace")
	cmd.Env = append(os.Environ(), "CRASHLOG_CHILD="+dir)
	if err := cmd.Run(); err == nil {
		t.Fatal("le processus enfant aurait dû mourir")
	}
	data, err := os.ReadFile(filepath.Join(dir, crashFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "arrêt brutal d'essai") || !strings.Contains(string(data), "goroutine") {
		t.Errorf("crash.log = %q", data)
	}
}
