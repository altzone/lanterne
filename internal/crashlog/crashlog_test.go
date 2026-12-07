package crashlog

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"
)

const testBanner = "Lanterne 9.9.9 — essai/essai — go0.0"

func reset() {
	mu.Lock()
	defer mu.Unlock()
	if crashOut != nil {
		_ = debug.SetCrashOutput(nil, debug.CrashOptions{})
		crashOut.Close()
		crashOut = nil
	}
	dir, previous, recent = "", "", nil
}

// start remet le paquet à zéro et rend un dossier vide. crash.log est refermé
// à la fin de l'essai : Windows refuse de supprimer un fichier ouvert.
func start(t *testing.T) string {
	t.Helper()
	reset()
	dir := t.TempDir()
	t.Cleanup(reset)
	return dir
}

func TestRecoverKeepsGoing(t *testing.T) {
	dir := start(t)
	Init(dir, testBanner)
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
	dir := start(t)
	if err := os.WriteFile(filepath.Join(dir, crashFile), []byte("panic: boum\n\ngoroutine 1 [running]:\nmain.main()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := Init(dir, testBanner); !strings.Contains(got, "panic: boum") {
		t.Fatalf("Init = %q", got)
	}
	if !strings.Contains(Summary(), "Dernier arrêt brutal") {
		t.Errorf("résumé = %q", Summary())
	}
	// crash.log repart avec son seul en-tête ; la trace est gardée à part
	// jusqu'à ce qu'on l'écarte.
	if data, _ := os.ReadFile(filepath.Join(dir, crashFile)); !strings.HasPrefix(string(data), "# "+testBanner+" — lancé le ") || strings.Count(string(data), "\n") != 1 {
		t.Errorf("crash.log après un lancement : %q", data)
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
	if got := Init(dir, testBanner); got != "" {
		t.Errorf("Init après un arrêt normal = %q", got)
	}
}

// Un vrai arrêt brutal : le programme meurt d'une panique non rattrapée et
// sa trace se retrouve dans crash.log.
func TestRealCrashLeavesATrace(t *testing.T) {
	if os.Getenv("CRASHLOG_CHILD") != "" {
		Init(os.Getenv("CRASHLOG_CHILD"), testBanner)
		go func() { panic("arrêt brutal d'essai") }()
		select {}
	}
	dir := start(t)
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
	// L'en-tête dit quelle version est morte, et la trace le suit.
	if !strings.HasPrefix(string(data), "# "+testBanner) || strings.Index(string(data), "arrêt brutal d'essai") < len(testBanner) {
		t.Errorf("en-tête absent ou écrasé : %q", string(data[:min(len(data), 200)]))
	}

	// Au lancement suivant, le résumé tient en peu de lignes et nomme la
	// fonction fautive ; le rapport complet garde tout.
	reset()
	if Init(dir, testBanner) == "" {
		t.Fatal("la trace n'est pas proposée au lancement suivant")
	}
	sum := Summary()
	if n := strings.Count(sum, "\n"); n > 40 {
		t.Errorf("résumé de %d lignes :\n%s", n, sum)
	}
	for _, want := range []string{"# " + testBanner, "arrêt brutal d'essai", "TestRealCrashLeavesATrace", "internal/crashlog/crashlog_test.go:"} {
		if !strings.Contains(sum, want) {
			t.Errorf("le résumé ne contient pas %q :\n%s", want, sum)
		}
	}
	if !strings.Contains(Full(), strings.TrimSpace(string(data))) {
		t.Error("le rapport complet ne contient pas toute la trace")
	}
}

// Trace réelle d'un arrêt brutal sous Windows (début), telle que le moteur
// d'exécution l'écrit : toutes les goroutines, adresses mémoire et chemins de
// la machine de compilation compris.
const realTrace = `# Lanterne 0.1.0 — windows/amd64 — go1.26.0 — lancé le 2026-12-07 19:55:02
[signal 0xc0000005 code=0x1 addr=0x101e7535c0 pc=0x7ff6bf8ec584]

goroutine 110 gp=0x10fd1d2cb2c0 m=198 mp=0x10fd1e82a008 [running]:
runtime.throw({0x7ff6bffce310?, 0x7ff6bf877a85?})
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/runtime/panic.go:1229 +0x4d fp=0x10fd1da35590 sp=0x10fd1da35560 pc=0x7ff6bf8641ed
runtime.sigpanic()
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/runtime/signal_windows.go:398 +0xd0 fp=0x10fd1da355d8 sp=0x10fd1da35590 pc=0x7ff6bf846570
internal/poll.(*FD).execIO(0x10fd1e81e000, 0x77, 0x10fd1da35748)
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/internal/poll/fd_windows.go:267 +0x1e4 fp=0x10fd1da356d8 sp=0x10fd1da355d8 pc=0x7ff6bf8ec584
net.(*UDPConn).WriteToUDP(0x10fd1cd80080, {0x10fd1fa21c80?, 0x7ff6bf802c65?, 0x18?}, 0x7ff6c0796400)
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/net/udpsock.go:212 +0x38 fp=0x10fd1da35970 sp=0x10fd1da35910 pc=0x7ff6bf9bea18
github.com/altzone/lanterne/internal/discovery.mdnsDiscover.func1(0xc?)
	/home/user/lanterne/internal/discovery/mdns.go:74 +0x45 fp=0x10fd1da359b0 sp=0x10fd1da35970 pc=0x7ff6bfced7a5
github.com/altzone/lanterne/internal/discovery.(*mdnsBrowser).sendQuestion(0x10fd1d5c9ea0, {0x10fd1dd81dd0, 0x13}, 0xc, 0x1)
	/home/user/lanterne/internal/discovery/mdns.go:240 +0x102 fp=0x10fd1da359d8 sp=0x10fd1da359b0 pc=0x7ff6bfcee302
runtime.goexit({})
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/runtime/asm_amd64.s:1771 +0x1 fp=0x10fd1da35fe8 sp=0x10fd1da35fe0 pc=0x7ff6bf86b941
created by github.com/altzone/lanterne/internal/discovery.runAll in goroutine 109
	/home/user/lanterne/internal/discovery/discovery.go:179 +0x44d

goroutine 1 gp=0x10fd1c594000 m=0 mp=0x7ff6c07c3a00 [syscall, locked to thread]:
runtime.cgocall(0x7ff6bf7f5be0, 0x7ff6c07c3d50)
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/runtime/cgocall.go:167 +0x3e fp=0x10fd1ca63cc8 sp=0x10fd1ca63c60 pc=0x7ff6bf86131e
github.com/wailsapp/wails/v2/internal/frontend/desktop/windows/winc/w32.GetMessage(...)
	/root/go/pkg/mod/github.com/wailsapp/wails/v2@v2.17.1/internal/frontend/desktop/windows/winc/w32/user32.go:346
main.main()
	/home/user/lanterne/main.go:455 +0x517 fp=0x10fd1ca63f48 sp=0x10fd1ca63e98 pc=0x7ff6bfdfd537

goroutine 2 gp=0x10fd1c594780 m=nil [force gc (idle)]:
runtime.gopark(0x0?, 0x0?, 0x0?, 0x0?, 0x0?)
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/runtime/proc.go:462 +0xce fp=0x10fd1c597fa8 sp=0x10fd1c597f88 pc=0x7ff6bf86430e
created by runtime.init.7 in goroutine 1
	/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/src/runtime/proc.go:363 +0x1a
`

func TestDigest(t *testing.T) {
	want := `# Lanterne 0.1.0 — windows/amd64 — go1.26.0 — lancé le 2026-12-07 19:55:02
[signal 0xc0000005 code=0x1 addr=0x101e7535c0 pc=0x7ff6bf8ec584]
goroutine 110 [running] :
  runtime.throw (runtime/panic.go:1229)
  runtime.sigpanic (runtime/signal_windows.go:398)
  internal/poll.(*FD).execIO (internal/poll/fd_windows.go:267)
  net.(*UDPConn).WriteToUDP (net/udpsock.go:212)
  internal/discovery.mdnsDiscover.func1 (internal/discovery/mdns.go:74)
  internal/discovery.(*mdnsBrowser).sendQuestion (internal/discovery/mdns.go:240)
  runtime.goexit (runtime/asm_amd64.s:1771)
  créée par internal/discovery.runAll (internal/discovery/discovery.go:179)
(2 autres goroutines dans le rapport complet)`
	if got := Digest(realTrace); got != want {
		t.Errorf("résumé :\n%s\n\nattendu :\n%s", got, want)
	}
	// Fins de ligne de Windows : même résultat.
	if got := Digest(strings.ReplaceAll(realTrace, "\n", "\r\n")); got != want {
		t.Errorf("fins de ligne de Windows :\n%s", got)
	}
	// Une trace de milliers de lignes reste un résumé de quelques dizaines.
	long := realTrace + strings.Repeat("\ngoroutine 7 gp=0x1 m=nil [GC worker (idle)]:\nruntime.gopark(0x0?)\n\t/x/src/runtime/proc.go:462 +0xce\n", 800)
	got := Digest(long)
	if n := strings.Count(got, "\n"); n > 15 {
		t.Errorf("%d lignes pour une trace de %d", n, strings.Count(long, "\n"))
	}
	if !strings.Contains(got, "(802 autres goroutines dans le rapport complet)") {
		t.Errorf("goroutines non comptées :\n%s", got)
	}
	// Une pile sans fin (récursion) est coupée.
	deep := "fatal error: stack overflow\n\ngoroutine 5 [running]:\n" + strings.Repeat("main.f(0x1)\n\t/home/user/lanterne/main.go:10 +0x1\n", 500)
	if n := strings.Count(Digest(deep), "\n"); n != maxDigestFrames+2 {
		t.Errorf("pile sans fin : %d lignes", n)
	}
	// Ce qui n'est pas une trace Go est gardé tel quel, en plus court.
	if got := Digest("erreur sans pile\nseconde ligne"); got != "erreur sans pile\nseconde ligne" {
		t.Errorf("texte libre : %q", got)
	}
}

func TestShortPath(t *testing.T) {
	for in, want := range map[string]string{
		"/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.11.linux-amd64/src/net/udpsock.go:212":       "net/udpsock.go:212",
		"/root/go/pkg/mod/github.com/wailsapp/wails/v2@v2.17.1/internal/frontend/desktop/windows/x.go:19": "github.com/wailsapp/wails/v2@v2.17.1/internal/frontend/desktop/windows/x.go:19",
		"/home/user/lanterne/internal/discovery/mdns.go:74":                                               "internal/discovery/mdns.go:74",
		"D:/a/lanterne/lanterne/app/app.go:12":                                                            "app/app.go:12",
		"C:/hostedtoolcache/windows/go/1.26.11/x64/src/runtime/panic.go:1229":                             "runtime/panic.go:1229",
		"ailleurs.go:3": "ailleurs.go:3",
	} {
		if got := shortPath(in); got != want {
			t.Errorf("%s : %q, attendu %q", in, got, want)
		}
	}
}

// Un lancement qui s'est bien terminé ne laisse que l'en-tête : rien n'est
// proposé au suivant.
func TestBannerAloneIsNotACrash(t *testing.T) {
	dir := start(t)
	if got := Init(dir, testBanner); got != "" {
		t.Fatalf("premier lancement : %q", got)
	}
	reset()
	if got := Init(dir, testBanner); got != "" {
		t.Errorf("lancement après un arrêt normal : %q", got)
	}
	if Summary() != "" || Full() != "" {
		t.Error("un rapport est proposé sans arrêt brutal")
	}
	for content, want := range map[string]bool{"": false, "# en-tête seul\n": false, "# en-tête\n\n \n": false, "# en-tête\npanic: boum\n": true, "panic: boum": true} {
		if got := crashed(content); got != want {
			t.Errorf("crashed(%q) = %v", content, got)
		}
	}
}

// Le résumé ne montre que les dernières erreurs rattrapées, réduites ; le
// rapport complet les garde toutes, avec leur pile.
func TestSummaryAndFullErrors(t *testing.T) {
	Init(start(t), testBanner)
	stack := "goroutine 12 [running]:\nruntime/debug.Stack()\n\t/root/go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.11.linux-amd64/src/runtime/debug/stack.go:26 +0x5e\ngithub.com/altzone/lanterne/internal/engine.(*Engine).enrich(0xc000123456)\n\t/home/user/lanterne/internal/engine/enrich.go:262 +0x1f\n"
	for i := 0; i < maxSummaryErrors+3; i++ {
		Report("analyse d'un hôte", "panique : cas "+string(rune('A'+i)), stack)
	}
	sum, full := Summary(), Full()
	if !strings.Contains(sum, "(3 plus anciennes dans le rapport complet)") || strings.Contains(sum, "cas A") || !strings.Contains(sum, "cas H") {
		t.Errorf("résumé :\n%s", sum)
	}
	if !strings.Contains(sum, "  internal/engine.(*Engine).enrich (internal/engine/enrich.go:262)") || strings.Contains(sum, "0xc000123456") {
		t.Errorf("pile non réduite :\n%s", sum)
	}
	for _, want := range []string{"cas A", "cas H", "0xc000123456", "/home/user/lanterne/internal/engine/enrich.go:262"} {
		if !strings.Contains(full, want) {
			t.Errorf("le rapport complet ne contient pas %q", want)
		}
	}
}

func TestReset(t *testing.T) {
	dir := start(t)
	// Un lancement précédent est tombé.
	if err := os.WriteFile(filepath.Join(dir, crashFile), []byte(bannerMark+testBanner+"\npanic: boum\n\ngoroutine 1 [running]:\nmain.main()\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if Init(dir, testBanner) == "" {
		t.Fatal("la trace précédente n'a pas été relue")
	}
	Report("analyse d'un hôte", "panique : boum", "pile")
	for _, name := range []string{previousFile, errorsFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Fatalf("préparation : %v", err)
		}
	}

	if err := Reset(); err != nil {
		t.Fatal(err)
	}
	if Previous() != "" || len(Recent()) != 0 || Summary() != "" || Full() != "" {
		t.Errorf("il reste quelque chose : %q / %v", Previous(), Recent())
	}
	for _, name := range []string{previousFile, errorsFile} {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			t.Errorf("%s est resté", name)
		}
	}
	// crash.log garde son en-tête : une chute à venir y sera consignée.
	data, err := os.ReadFile(filepath.Join(dir, crashFile))
	if err != nil || !strings.HasPrefix(string(data), bannerMark+testBanner) || crashed(string(data)) {
		t.Errorf("crash.log : %q, %v", data, err)
	}
	// Une seconde remise à zéro, sans rien à effacer, n'est pas une erreur,
	// et les erreurs suivantes sont consignées comme avant.
	if err := Reset(); err != nil {
		t.Errorf("seconde remise à zéro : %v", err)
	}
	Report("analyse d'un hôte", "panique : boum", "pile")
	if len(Recent()) != 1 {
		t.Errorf("erreur non consignée après la remise à zéro : %v", Recent())
	}
	if _, err := os.Stat(filepath.Join(dir, errorsFile)); err != nil {
		t.Errorf("errors.log n'est pas recréé : %v", err)
	}
}
