// Commande lanterne-dev : sert l'interface dans un navigateur, avec un pont
// HTTP à la place de la liaison Wails. Sert au développement de l'interface
// et aux tests de bout en bout hors Windows.
//
//	go run ./cmd/lanterne-dev -demo
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"sync"

	"github.com/altzone/lanterne/app"
	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/store"
)

// browser remplace la fenêtre native : les événements partent en SSE.
type browser struct {
	mu        sync.Mutex
	clients   map[chan []byte]struct{}
	exportDir string
}

func (b *browser) Emit(event string, data any) {
	msg, err := json.Marshal(map[string]any{"event": event, "data": data})
	if err != nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.clients {
		select {
		case c <- msg:
		default: // client trop lent : l'événement est perdu pour lui
		}
	}
}

func (b *browser) OpenURL(url string) error {
	b.Emit("dev:open", map[string]string{"url": url})
	return nil
}

func (b *browser) SaveFile(defaultName string, data []byte) (string, error) {
	if err := os.MkdirAll(b.exportDir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(b.exportDir, filepath.Base(defaultName))
	return path, os.WriteFile(path, data, 0o644)
}

func (b *browser) Launch(name string, args ...string) error {
	log.Printf("launch: %s %v (ignoré hors Windows)", name, args)
	b.Emit("dev:launch", map[string]any{"name": name, "args": args})
	return nil
}

// PickFile : pas de sélecteur de fichiers dans un navigateur.
func (b *browser) PickFile(string) (string, error) { return "", nil }

func (b *browser) Notify(title, body string) {
	b.Emit("notify", map[string]string{"title": title, "body": body})
}

func (b *browser) events(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming non pris en charge", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	ch := make(chan []byte, 256)
	b.mu.Lock()
	b.clients[ch] = struct{}{}
	b.mu.Unlock()
	defer func() {
		b.mu.Lock()
		delete(b.clients, ch)
		b.mu.Unlock()
	}()
	fmt.Fprint(w, ": ok\n\n")
	fl.Flush()
	for {
		select {
		case msg := <-ch:
			fmt.Fprintf(w, "data: %s\n\n", msg)
			fl.Flush()
		case <-r.Context().Done():
			return
		}
	}
}

// invoke appelle une méthode de App par son nom, arguments en JSON.
func invoke(target any, method string, args []json.RawMessage) (any, error) {
	m := reflect.ValueOf(target).MethodByName(method)
	if !m.IsValid() {
		return nil, fmt.Errorf("méthode inconnue : %s", method)
	}
	t := m.Type()
	if len(args) > t.NumIn() {
		return nil, fmt.Errorf("%s : trop d'arguments", method)
	}
	in := make([]reflect.Value, t.NumIn())
	for i := range in {
		v := reflect.New(t.In(i))
		if i < len(args) && len(args[i]) > 0 {
			if err := json.Unmarshal(args[i], v.Interface()); err != nil {
				return nil, fmt.Errorf("%s : argument %d invalide : %w", method, i+1, err)
			}
		}
		in[i] = v.Elem()
	}
	out := m.Call(in)
	var result any
	for _, o := range out {
		if err, ok := o.Interface().(error); ok {
			if err != nil {
				return nil, err
			}
			continue
		}
		if o.Type().Implements(reflect.TypeOf((*error)(nil)).Elem()) {
			continue // erreur nil
		}
		result = o.Interface()
	}
	return result, nil
}

// guard n'accepte que les requêtes faites à ce serveur depuis sa propre
// page. Le pont donne accès à toute l'application (scans, réglages, lancement
// de programmes) : sans cela, n'importe quelle page ouverte dans le même
// navigateur pourrait l'appeler, directement ou par un nom de domaine qu'elle
// fait pointer sur 127.0.0.1.
func guard(addr string, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if why := refuse(addr, r); why != "" {
			http.Error(w, why, http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// refuse dit pourquoi une requête est rejetée ("" : acceptée).
func refuse(addr string, r *http.Request) string {
	if !knownHost(addr, r.Host) {
		return "hôte inattendu"
	}
	// Un navigateur annonce l'origine de la page qui appelle ; un outil en
	// ligne de commande n'en donne pas.
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
		return "origine inattendue"
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
		return "origine inattendue"
	}
	// Un envoi en JSON ne peut pas partir d'un simple formulaire.
	if r.Method == http.MethodPost {
		ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if ct != "application/json" {
			return "JSON attendu"
		}
	}
	return ""
}

// knownHost : l'en-tête Host désigne bien ce serveur, par l'adresse d'écoute
// ou par un nom de la machine locale, et non par un nom de domaine étranger.
func knownHost(addr, host string) bool {
	if host == addr {
		return true
	}
	name, port, err := net.SplitHostPort(host)
	if err != nil {
		return false
	}
	if _, want, err := net.SplitHostPort(addr); err != nil || port != want {
		return false
	}
	if name == "localhost" {
		return true
	}
	ip := net.ParseIP(name)
	return ip != nil && ip.IsLoopback()
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8765", "adresse d'écoute")
	dist := flag.String("dist", "frontend/dist", "dossier de l'interface compilée")
	data := flag.String("data", "", "dossier de données (défaut : dossier utilisateur)")
	demo := flag.Bool("demo", false, "charge un réseau fictif au démarrage")
	flag.Parse()

	b := &browser{clients: map[chan []byte]struct{}{}, exportDir: filepath.Join(os.TempDir(), "lanterne-exports")}
	crashDir := *data
	if crashDir == "" {
		crashDir = store.DefaultDir()
	}
	crashlog.Init(crashDir, app.Banner())
	application, err := app.New(b, *data)
	if err != nil {
		log.Fatal(err)
	}
	defer app.Close(application)
	if *demo {
		if err := application.LoadDemo(); err != nil {
			log.Fatal(err)
		}
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/events", b.events)
	mux.HandleFunc("/api/call", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST attendu", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			Method string            `json:"method"`
			Args   []json.RawMessage `json:"args"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := invoke(application, req.Method, req.Args)
		w.Header().Set("Content-Type", "application/json")
		if err != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": res})
	})
	mux.Handle("/", http.FileServer(http.Dir(*dist)))

	log.Printf("Lanterne (développement) sur http://%s", *addr)
	if err := http.ListenAndServe(*addr, guard(*addr, mux)); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}
