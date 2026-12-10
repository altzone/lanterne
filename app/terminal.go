package app

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/safefile"
	"github.com/altzone/lanterne/internal/term"
)

// Terminal intégré : sessions SSH et Telnet ouvertes à la demande. Lanterne
// n'y tape rien d'elle-même et ne garde aucun mot de passe ; seules les clés
// d'hôte approuvées et la liste des connexions récentes sont enregistrées.

const (
	termBookFile = "terminal.json"
	// maxTerms borne le nombre de sessions ouvertes en même temps.
	maxTerms = 12
	// termFlushDelay regroupe la sortie d'un appareil bavard : l'interface
	// reçoit au plus un événement par intervalle et par session.
	termFlushDelay = 8 * time.Millisecond
	termFlushSize  = 128 << 10
	// termOpenTimeout borne l'ouverture d'une session.
	termOpenTimeout = 45 * time.Second
)

// ErrNotInstalled : le programme externe demandé n'est pas installé.
var ErrNotInstalled = errors.New("programme introuvable")

// TermRequest décrit la session à ouvrir.
type TermRequest struct {
	// ID est choisi par l'interface, qui écoute déjà les événements de la
	// session quand elle la demande.
	ID       string `json:"id"`
	Protocol string `json:"protocol"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	KeyPath  string `json:"keyPath"`
	KeyPass  string `json:"keyPass"`
	Cols     int    `json:"cols"`
	Rows     int    `json:"rows"`
	Legacy   bool   `json:"legacy"`
	// Name : nom de l'appareil, pour le titre de l'onglet et la liste des
	// connexions récentes.
	Name    string `json:"name"`
	English bool   `json:"english"`
}

// TermResult dit comment l'ouverture s'est passée. Les statuts autres que
// « ok » ne sont pas des pannes : l'interface y répond par une question.
type TermResult struct {
	// Status : ok, hostkey (clé d'hôte à approuver), auth (identification
	// refusée), legacy (algorithmes anciens), passphrase (clé chiffrée).
	Status  string             `json:"status"`
	HostKey *term.HostKeyError `json:"hostKey,omitempty"`
	Demo    bool               `json:"demo,omitempty"`
}

// termRun est une session ouverte et sa sortie en attente d'envoi.
type termRun struct {
	id     string
	emit   func(event string, data any)
	cancel context.CancelFunc

	mu    sync.Mutex
	sess  term.Session
	buf   []byte
	timer *time.Timer
}

// data reçoit la sortie de l'appareil.
func (r *termRun) data(p []byte) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.buf = append(r.buf, p...)
	switch {
	case len(r.buf) >= termFlushSize:
		r.flushLocked()
	case r.timer == nil:
		r.timer = time.AfterFunc(termFlushDelay, r.flush)
	}
}

func (r *termRun) flush() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.flushLocked()
}

// flushLocked envoie la sortie en attente ; l'envoi se fait sous le verrou
// pour que les morceaux arrivent dans l'ordre.
func (r *termRun) flushLocked() {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	if len(r.buf) == 0 {
		return
	}
	r.emit("term:data", map[string]string{"id": r.id, "data": base64.StdEncoding.EncodeToString(r.buf)})
	r.buf = r.buf[:0]
}

// openTermBook lit le carnet du terminal.
func openTermBook(dataDir string) (*term.Book, []model.DataProblem) {
	book, outcome := term.OpenBook(filepath.Join(dataDir, termBookFile))
	switch outcome {
	case safefile.Restored:
		return book, []model.DataProblem{{File: termBookFile, Restored: true}}
	case safefile.Lost:
		return book, []model.DataProblem{{File: termBookFile}}
	}
	return book, nil
}

func validTermID(id string) bool {
	if id == "" || len(id) > 32 {
		return false
	}
	for _, r := range id {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
			return false
		}
	}
	return true
}

// TermOpen ouvre une session de terminal. La sortie arrive par l'événement
// « term:data » (octets en base64), la fin par « term:closed ».
func (a *App) TermOpen(req TermRequest) (TermResult, error) {
	if !validTermID(req.ID) {
		return TermResult{}, errors.New("identifiant de session invalide")
	}
	req.Host, req.User = strings.TrimSpace(req.Host), strings.TrimSpace(req.User)
	if !term.ValidHost(req.Host) {
		return TermResult{}, errors.New("adresse invalide")
	}
	if req.Protocol == term.SSH && req.User == "" {
		return TermResult{}, errors.New("indiquez un nom d'utilisateur")
	}
	if len(req.User) > 64 || strings.ContainsAny(req.User, "\r\n\x00") {
		return TermResult{}, errors.New("nom d'utilisateur invalide")
	}

	ctx, cancel := context.WithTimeout(context.Background(), termOpenTimeout)
	defer cancel()
	run := &termRun{id: req.ID, emit: a.platform.Emit, cancel: cancel}
	a.mu.Lock()
	if _, busy := a.terms[req.ID]; busy {
		a.mu.Unlock()
		return TermResult{}, errors.New("session déjà ouverte")
	}
	if len(a.terms) >= maxTerms {
		a.mu.Unlock()
		return TermResult{}, errors.New("trop de sessions ouvertes : fermez-en une")
	}
	a.terms[req.ID] = run
	a.mu.Unlock()
	drop := func() {
		a.mu.Lock()
		if a.terms[req.ID] == run {
			delete(a.terms, req.ID)
		}
		a.mu.Unlock()
	}
	sink := term.Sink{
		Data: run.data,
		Closed: func(err error) {
			run.flush()
			drop()
			msg := map[string]any{"id": run.id}
			if err != nil {
				msg["error"] = err.Error()
				msg["lost"] = errors.Is(err, term.ErrLost)
			}
			a.platform.Emit("term:closed", msg)
		},
	}

	if a.demo.Load() {
		host := term.DemoHost{Name: req.Name, IP: req.Host, User: req.User, English: req.English}
		if d, ok := a.device(req.Host); ok {
			host.MAC = d.MAC
			if host.Name == "" {
				host.Name = d.Name
			}
		}
		sess := term.OpenDemo(host, sink)
		run.mu.Lock()
		run.sess = sess
		run.mu.Unlock()
		return TermResult{Status: "ok", Demo: true}, nil
	}

	o := term.Options{
		Protocol: req.Protocol, Host: req.Host, Port: req.Port, User: req.User,
		Password: req.Password, KeyPass: req.KeyPass, Cols: req.Cols, Rows: req.Rows, Legacy: req.Legacy,
	}
	if path := strings.TrimSpace(req.KeyPath); path != "" && req.Protocol == term.SSH {
		key, err := term.ReadKey(path)
		if err != nil {
			drop()
			return TermResult{}, err
		}
		o.Key = key
	}
	sess, err := term.Open(ctx, o, a.termBook, sink)
	if err != nil {
		drop()
		var hostKey *term.HostKeyError
		switch {
		case errors.As(err, &hostKey):
			return TermResult{Status: "hostkey", HostKey: hostKey}, nil
		case errors.Is(err, term.ErrAuth):
			return TermResult{Status: "auth"}, nil
		case errors.Is(err, term.ErrLegacy):
			return TermResult{Status: "legacy"}, nil
		case errors.Is(err, term.ErrPassphrase):
			return TermResult{Status: "passphrase"}, nil
		}
		return TermResult{}, err
	}
	run.mu.Lock()
	run.sess = sess
	run.mu.Unlock()

	port := req.Port
	if port == 0 {
		port = map[string]int{term.SSH: 22, term.Telnet: 23}[req.Protocol]
	}
	_ = a.termBook.Remember(term.Recent{
		Protocol: req.Protocol, Host: req.Host, Port: port, User: req.User,
		Name: strings.TrimSpace(req.Name), KeyPath: strings.TrimSpace(req.KeyPath), Legacy: req.Legacy,
	})
	return TermResult{Status: "ok"}, nil
}

// termSession retourne la session ouverte sous cet identifiant.
func (a *App) termSession(id string) (term.Session, bool) {
	a.mu.Lock()
	run := a.terms[id]
	a.mu.Unlock()
	if run == nil {
		return nil, false
	}
	run.mu.Lock()
	defer run.mu.Unlock()
	return run.sess, run.sess != nil
}

// TermWrite envoie à l'appareil ce que l'utilisateur a tapé ou collé.
func (a *App) TermWrite(id, data string) error {
	if len(data) > 1<<20 {
		return errors.New("texte trop long")
	}
	sess, ok := a.termSession(id)
	if !ok {
		return errors.New("session fermée")
	}
	return sess.Write([]byte(data))
}

// TermResize annonce à l'appareil la nouvelle taille de la fenêtre.
func (a *App) TermResize(id string, cols, rows int) error {
	if cols < 2 || rows < 1 || cols > 1000 || rows > 1000 {
		return nil
	}
	sess, ok := a.termSession(id)
	if !ok {
		return nil
	}
	return sess.Resize(cols, rows)
}

// TermClose ferme une session, ou abandonne son ouverture en cours.
func (a *App) TermClose(id string) {
	a.mu.Lock()
	run := a.terms[id]
	a.mu.Unlock()
	if run == nil {
		return
	}
	run.cancel()
	run.mu.Lock()
	sess := run.sess
	run.mu.Unlock()
	if sess != nil {
		_ = sess.Close()
	}
}

// TermCloseAll ferme toutes les sessions. L'interface l'appelle à son
// lancement : après un rechargement, elle ne connaît plus les sessions
// restées ouvertes et ne pourrait ni les afficher ni les fermer.
func (a *App) TermCloseAll() { a.closeTerms() }

// closeTerms ferme toutes les sessions.
func (a *App) closeTerms() {
	a.mu.Lock()
	ids := make([]string, 0, len(a.terms))
	for id := range a.terms {
		ids = append(ids, id)
	}
	a.mu.Unlock()
	for _, id := range ids {
		a.TermClose(id)
	}
}

// TermTrust approuve la clé d'un hôte SSH (« hôte:port »). replace remplace
// les clés déjà connues : c'est la réponse, explicite, à une clé qui a changé.
func (a *App) TermTrust(host, key string, replace bool) error {
	if _, _, err := net.SplitHostPort(host); err != nil {
		return errors.New("hôte invalide")
	}
	return a.termBook.Trust(host, key, replace)
}

// TermRecent liste les connexions récentes, sans aucun secret.
func (a *App) TermRecent() []term.Recent {
	if list := a.termBook.Recent(); list != nil {
		return list
	}
	return []term.Recent{}
}

// TermForgetRecent retire une connexion de la liste des récentes.
func (a *App) TermForgetRecent(protocol, host string, port int, user string) error {
	return a.termBook.Forget(protocol, host, port, user)
}

// TermKeys propose les clés privées trouvées dans le dossier .ssh de
// l'utilisateur. Rien n'en est lu : seuls les chemins sont retournés.
func (a *App) TermKeys() []string {
	keys := []string{}
	home, err := os.UserHomeDir()
	if err != nil {
		return keys
	}
	for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
		path := filepath.Join(home, ".ssh", name)
		if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() {
			keys = append(keys, path)
		}
	}
	return keys
}

// PickKeyFile laisse l'utilisateur choisir un fichier de clé privée ;
// retourne "" s'il annule.
func (a *App) PickKeyFile() (string, error) {
	return a.platform.PickFile("Clé privée SSH")
}

// SaveTerminalLog enregistre le texte d'une session dans un fichier choisi
// par l'utilisateur ; retourne le chemin ("" s'il annule).
func (a *App) SaveTerminalLog(host, text string) (string, error) {
	if len(text) > 16<<20 {
		return "", errors.New("texte trop long")
	}
	var b strings.Builder
	for _, r := range host {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteRune('-')
		}
	}
	name := "terminal"
	if b.Len() > 0 && b.Len() <= 80 {
		name += "-" + b.String()
	}
	name += "-" + time.Now().Format("20060102-150405") + ".txt"
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if onMac {
		return a.platform.SaveFile(name, []byte(text))
	}
	// Pour le Bloc-notes : fins de ligne de Windows et marque UTF-8.
	text = strings.ReplaceAll(text, "\n", "\r\n")
	return a.platform.SaveFile(name, []byte("\ufeff"+text))
}

// OpenExternalTerminal ouvre la session dans un programme externe : PuTTY
// s'il est installé, sinon le client OpenSSH de Windows pour SSH ; sous
// macOS, le Terminal.
func (a *App) OpenExternalTerminal(protocol, host string, port int, user string) error {
	host, user = strings.TrimSpace(host), strings.TrimSpace(user)
	// « % » (zone IPv6) est exclu ici : le nom passe par une ligne de
	// commande, où il désignerait une variable.
	if !term.ValidHost(host) || strings.Contains(host, "%") {
		return errors.New("adresse invalide")
	}
	if user != "" && !validSSHUser(user) {
		return errors.New("nom d'utilisateur invalide")
	}
	if port < 0 || port > 65535 {
		return errors.New("port invalide")
	}
	target := host
	if user != "" {
		target = user + "@" + host
	}
	if onMac {
		// Le Terminal du Mac ouvre les adresses ssh:// ; Telnet n'existe plus
		// dans macOS depuis 10.13.
		if protocol == term.SSH {
			return a.platform.Launch("open", sshURL(user, host, port))
		}
		if protocol == term.Telnet {
			return errors.New("macOS ne fournit plus de client Telnet : utilisez le terminal de Lanterne")
		}
		return errors.New("protocole inconnu")
	}
	switch protocol {
	case term.SSH:
		if port == 0 {
			port = 22
		}
		err := a.platform.Launch("putty", "-ssh", target, "-P", strconv.Itoa(port))
		if !errors.Is(err, ErrNotInstalled) {
			return err
		}
		if port != 22 {
			return a.platform.Launch("ssh", "-p", strconv.Itoa(port), target)
		}
		return a.platform.Launch("ssh", target)
	case term.Telnet:
		if port == 0 {
			port = 23
		}
		err := a.platform.Launch("putty", "-telnet", host, "-P", strconv.Itoa(port))
		if errors.Is(err, ErrNotInstalled) {
			return errors.New("PuTTY est introuvable : installez-le pour ouvrir une session Telnet hors de Lanterne")
		}
		return err
	}
	return errors.New("protocole inconnu")
}
