package services

import (
	"bytes"
	"context"
	"encoding/base64"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

const (
	maxHTTPBody   = 192 << 10 // lecture maximale du corps d'une réponse
	maxHTTPHops   = 4         // requêtes au plus pour suivre les redirections internes
	httpUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Lanterne"
)

var (
	titleRe       = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)
	generatorRe   = regexp.MustCompile(`(?is)<meta[^>]+name=["']?generator["']?[^>]+content=["']([^"']+)["']`)
	metaRefreshRe = regexp.MustCompile(`(?is)<meta[^>]+http-equiv=["']?refresh["']?[^>]+content=["']?\s*\d+\s*;\s*url=\s*['"]?([^"'>\s]+)`)
	jsRedirectRe  = regexp.MustCompile(`(?is)location(?:\.href)?\s*=\s*["']([^"']+)["']|location\.replace\(\s*["']([^"']+)["']`)
	realmRe       = regexp.MustCompile(`(?i)realm="?([^",]+)"?`)
	// Réponses en clair d'un serveur qui attendait du TLS.
	httpsHintRe = regexp.MustCompile(`(?i)plain HTTP request was sent to HTTPS|SSL-enabled server port|speaking plain HTTP|HTTP request to an HTTPS server|requires? HTTPS|use HTTPS`)
	apacheOSRe  = regexp.MustCompile(`\((Ubuntu|Debian|CentOS|Red Hat|Fedora|Raspbian|AlmaLinux|Rocky Linux|Unix|FreeBSD|Win32|Win64)\)`)
)

// httpEvidence accumule ce que les réponses HTTP révèlent, pour la table de
// reconnaissance des produits.
type httpEvidence struct {
	server    string
	poweredBy string
	title     string
	realm     string
	generator string
	headers   strings.Builder // "Nom: valeur\n" pour chaque en-tête reçu
	cookies   strings.Builder // noms des cookies posés
	body      strings.Builder
}

func (ev *httpEvidence) absorb(header http.Header, body []byte) {
	if v := header.Get("Server"); v != "" {
		ev.server = v
	}
	if v := header.Get("X-Powered-By"); v != "" {
		ev.poweredBy = v
	}
	for _, v := range header.Values("Www-Authenticate") {
		if m := realmRe.FindStringSubmatch(v); m != nil {
			ev.realm = m[1]
		}
	}
	for name, values := range header {
		for _, v := range values {
			if ev.headers.Len() > 16<<10 {
				break
			}
			ev.headers.WriteString(name + ": " + v + "\n")
			if name == "Set-Cookie" {
				if i := strings.IndexByte(v, '='); i > 0 {
					ev.cookies.WriteString(v[:i] + "\n")
				}
			}
		}
	}
	if m := titleRe.FindSubmatch(body); m != nil {
		if t := clean(html.UnescapeString(string(m[1])), 160); t != "" {
			ev.title = t
		}
	}
	if m := generatorRe.FindSubmatch(body); m != nil {
		ev.generator = html.UnescapeString(string(m[1]))
	}
	if room := 2*maxHTTPBody - ev.body.Len(); room > 0 {
		if len(body) > room {
			body = body[:room]
		}
		ev.body.Write(body)
		ev.body.WriteByte('\n')
	}
}

// field retourne le texte sur lequel porte une règle.
func (ev *httpEvidence) field(name string) string {
	switch name {
	case "server":
		return ev.server
	case "title":
		return ev.title
	case "body":
		return ev.body.String()
	case "realm":
		return ev.realm
	case "header":
		return ev.headers.String()
	case "cookie":
		return ev.cookies.String()
	case "powered":
		return ev.poweredBy
	}
	return ""
}

// newHTTPClient construit un client qui se connecte toujours au port sondé,
// ne suit aucune redirection de lui-même et ne garde aucune connexion.
func (pr *prober) newHTTPClient() *http.Client {
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: pr.opts.Timeout}
			return d.DialContext(ctx, "tcp", pr.dialAddr())
		},
		TLSClientConfig:        pr.tlsConfig(),
		TLSHandshakeTimeout:    pr.opts.Timeout,
		ResponseHeaderTimeout:  pr.opts.Timeout,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// httpDo exécute une requête et lit le corps dans la limite de maxHTTPBody.
func (pr *prober) httpDo(client *http.Client, method, target string, body []byte, headers map[string]string) (*http.Response, []byte, error) {
	ctx, cancel := context.WithTimeout(pr.ctx, 2*pr.opts.Timeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", httpUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	// Un corps tronqué ou mal formé reste exploitable : l'erreur de lecture
	// est ignorée.
	data, _ := io.ReadAll(io.LimitReader(resp.Body, maxHTTPBody))
	return resp, data, nil
}

// http sonde le port en HTTP (ou HTTPS). Retourne false si le port ne répond
// pas en HTTP ; rien n'est alors modifié, hormis Port.TLS si la poignée de
// main TLS a abouti.
func (pr *prober) http(useTLS bool) bool {
	scheme := "http"
	if useTLS {
		scheme = "https"
	}
	base := scheme + "://" + pr.addr()
	client := pr.newHTTPClient()
	defer client.CloseIdleConnections()

	var (
		ev       httpEvidence
		info     model.HTTPInfo
		target   = base + "/"
		lastResp *http.Response
		clientRd bool
	)
	for hop := 0; hop < maxHTTPHops; hop++ {
		resp, body, err := pr.httpDo(client, http.MethodGet, target, nil, nil)
		if err != nil {
			if hop > 0 {
				break
			}
			if !useTLS && tlsMisdirected(err) {
				return pr.http(true)
			}
			return false
		}
		if hop == 0 && !useTLS && resp.StatusCode == http.StatusBadRequest && httpsHintRe.Match(body) {
			if pr.http(true) {
				return true
			}
		}
		if resp.TLS != nil {
			pr.p.TLS = true
			if len(resp.TLS.PeerCertificates) > 0 {
				pr.set("tls.cn", resp.TLS.PeerCertificates[0].Subject.CommonName)
			}
		}
		lastResp = resp
		ev.absorb(resp.Header, body)
		info.Status = resp.StatusCode
		info.Location = ""

		// Redirection HTTP : suivie seulement si elle reste sur ce port.
		if loc := resp.Header.Get("Location"); loc != "" && resp.StatusCode >= 300 && resp.StatusCode < 400 {
			if next, same := resolveSameOrigin(target, loc); same && hop < maxHTTPHops-1 {
				target = next
				continue
			}
			info.Location = loc
			break
		}
		// Redirection côté client (meta refresh, JavaScript) sur les pages
		// d'amorce sans titre.
		if ev.title == "" && !clientRd {
			if ref := clientRedirect(body); ref != "" {
				if next, same := resolveSameOrigin(target, ref); same && hop < maxHTTPHops-1 {
					target = next
					clientRd = true
					continue
				}
				info.Location = ref
			}
		}
		break
	}
	if lastResp == nil {
		return false
	}

	info.Title = ev.title
	info.Server = ev.server
	info.PoweredBy = ev.poweredBy
	info.AuthRealm = ev.realm
	info.Generator = ev.generator
	pr.p.HTTP = &info
	pr.p.Service = httpServiceName(pr.port, useTLS)
	pr.httpProduct(&ev)

	// Authentification intégrée Windows : le défi NTLM donne le nom de la
	// machine sans fournir d'identifiants.
	switch {
	case pr.port == 5985 || pr.port == 5986:
		pr.httpNTLM(client, http.MethodPost, base+"/wsman", "Negotiate")
	case lastResp.StatusCode == http.StatusUnauthorized:
		if scheme := ntlmScheme(lastResp.Header); scheme != "" {
			pr.httpNTLM(client, http.MethodGet, target, scheme)
		}
	}
	return true
}

// httpServiceName nomme un service web. Quelques ports gardent leur nom
// d'usage ; le frontend reconnaît une interface web à la présence de Port.HTTP.
func httpServiceName(port int, useTLS bool) string {
	switch port {
	case 631:
		return "ipp"
	case 5985, 5986:
		return "winrm"
	case 5357:
		return "wsdapi"
	}
	if useTLS {
		return "https"
	}
	return "http"
}

// tlsMisdirected reconnaît l'erreur de net/http quand le serveur répond par
// un enregistrement TLS à une requête en clair.
func tlsMisdirected(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, `\x15\x03`) || strings.Contains(msg, `\x16\x03`)
}

// resolveSameOrigin résout ref par rapport à base et indique si la cible
// reste sur le même schéma, le même hôte et le même port.
func resolveSameOrigin(base, ref string) (string, bool) {
	b, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	r, err := b.Parse(strings.TrimSpace(ref))
	if err != nil || (r.Scheme != "http" && r.Scheme != "https") {
		return "", false
	}
	if r.Scheme != b.Scheme || r.Hostname() != b.Hostname() || effectivePort(r) != effectivePort(b) {
		return "", false
	}
	r.Fragment = ""
	// Même URL : inutile de boucler.
	if r.String() == b.String() {
		return "", false
	}
	return r.String(), true
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

// clientRedirect extrait la cible d'un meta refresh ou, sur une page très
// courte, d'une redirection JavaScript.
func clientRedirect(body []byte) string {
	if m := metaRefreshRe.FindSubmatch(body); m != nil {
		return html.UnescapeString(string(m[1]))
	}
	if len(body) > 4096 {
		return ""
	}
	if m := jsRedirectRe.FindSubmatch(body); m != nil {
		if len(m[1]) > 0 {
			return string(m[1])
		}
		return string(m[2])
	}
	return ""
}

// httpProduct applique la table de reconnaissance, puis retombe sur l'en-tête
// Server.
func (pr *prober) httpProduct(ev *httpEvidence) {
	for i := range httpRules {
		r := &httpRules[i]
		text := ev.field(r.field)
		if text == "" || !r.re.MatchString(text) {
			continue
		}
		if r.service != "" {
			pr.p.Service = r.service
		}
		pr.applyProduct(r.product, r.version, r.re, text)
		pr.hints(r.typ, r.vendor, r.os)
		break
	}
	if pr.p.Product == "" && ev.server != "" {
		name, version, _ := strings.Cut(strings.Fields(ev.server)[0], "/")
		pr.p.Product = name
		pr.p.Version = version
	}
	if m := apacheOSRe.FindStringSubmatch(ev.server); m != nil {
		switch m[1] {
		case "Win32", "Win64":
			pr.hint(HintOS, "Windows")
		case "FreeBSD":
			pr.hint(HintOS, "FreeBSD")
		case "Unix":
		default:
			pr.hint(HintOS, "Linux")
		}
	}
}

// ntlmScheme retourne le schéma d'authentification intégrée proposé par le
// serveur ("NTLM" de préférence, sinon "Negotiate"), ou "".
func ntlmScheme(h http.Header) string {
	found := ""
	for _, v := range h.Values("Www-Authenticate") {
		switch strings.ToLower(strings.TrimSpace(v)) {
		case "ntlm":
			return "NTLM"
		case "negotiate":
			found = "Negotiate"
		}
	}
	return found
}

// httpNTLM envoie un message NTLM de type 1 et lit le défi renvoyé.
func (pr *prober) httpNTLM(client *http.Client, method, target, scheme string) {
	auth := scheme + " " + base64.StdEncoding.EncodeToString(ntlmNegotiate())
	var body []byte
	if method == http.MethodPost {
		body = []byte{}
	}
	resp, _, err := pr.httpDo(client, method, target, body, map[string]string{"Authorization": auth})
	if err != nil {
		return
	}
	for _, v := range resp.Header.Values("Www-Authenticate") {
		name, token, ok := strings.Cut(strings.TrimSpace(v), " ")
		if !ok || !strings.EqualFold(name, scheme) {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(token))
		if err != nil {
			continue
		}
		if info, ok := parseNTLMChallenge(raw); ok {
			pr.applyNTLM(info)
			return
		}
	}
}

// httpFromRaw exploite une réponse HTTP brute quand net/http n'a pas pu la
// lire (serveurs embarqués approximatifs).
func (pr *prober) httpFromRaw(data []byte) {
	head, body, _ := bytes.Cut(data, []byte("\r\n\r\n"))
	if len(body) == 0 {
		head, body, _ = bytes.Cut(data, []byte("\n\n"))
	}
	lines := strings.Split(string(head), "\n")
	info := model.HTTPInfo{}
	if f := strings.Fields(lines[0]); len(f) >= 2 {
		info.Status, _ = strconv.Atoi(f[1])
	}
	header := http.Header{}
	for _, l := range lines[1:] {
		name, value, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		header.Add(http.CanonicalHeaderKey(strings.TrimSpace(name)), strings.TrimSpace(value))
	}
	var ev httpEvidence
	ev.absorb(header, body)
	info.Title = ev.title
	info.Server = ev.server
	info.PoweredBy = ev.poweredBy
	info.AuthRealm = ev.realm
	info.Generator = ev.generator
	info.Location = header.Get("Location")
	pr.p.HTTP = &info
	pr.p.Service = httpServiceName(pr.port, pr.p.TLS)
	pr.httpProduct(&ev)
}
