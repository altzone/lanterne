package igd

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const userAgent = "Lanterne/1.0 UPnP/1.1"

var (
	errForeignHost = errors.New("hôte étranger refusé")
	errTooBig      = errors.New("réponse trop volumineuse")
	errTimeout     = errors.New("délai dépassé")
)

// client ne parle qu'à une seule adresse : celle de la passerelle interrogée.
type client struct {
	addr    netip.Addr
	timeout time.Duration
	tr      *http.Transport
	hc      *http.Client
}

func newClient(addr netip.Addr, timeout time.Duration) *client {
	dialer := &net.Dialer{Timeout: timeout}
	c := &client{addr: addr, timeout: timeout}
	c.tr = &http.Transport{
		Proxy: nil, // équipement du réseau local : jamais de proxy
		// Seconde barrière après pinned : la connexion elle-même ne peut
		// viser que l'adresse interrogée.
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(address)
			if err != nil {
				return nil, err
			}
			a, err := netip.ParseAddr(host)
			if err != nil || !sameAddr(a, addr) {
				return nil, errForeignHost
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(addr.String(), port))
		},
		// Les passerelles présentent des certificats autosignés ; on ne lit
		// ici que des réglages, sans rien envoyer de confidentiel.
		TLSClientConfig:        &tls.Config{InsecureSkipVerify: true},
		TLSHandshakeTimeout:    timeout,
		ResponseHeaderTimeout:  timeout,
		MaxResponseHeaderBytes: 32 << 10,
		DisableKeepAlives:      true, // les serveurs embarqués gèrent mal les connexions persistantes
		DisableCompression:     true, // les tailles lues sont celles reçues
	}
	c.hc = &http.Client{
		Transport: c.tr,
		// Aucune redirection n'est suivie : la réponse 3xx est rendue telle quelle.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return c
}

func (c *client) close() { c.tr.CloseIdleConnections() }

// pinned indique si l'URL désigne bien l'adresse interrogée, en HTTP ou en
// HTTPS, par son adresse littérale et sans identifiants.
func (c *client) pinned(u *url.URL) bool {
	if u == nil || u.User != nil || u.Opaque != "" {
		return false
	}
	if s := strings.ToLower(u.Scheme); s != "http" && s != "https" {
		return false
	}
	a, err := netip.ParseAddr(u.Hostname())
	return err == nil && sameAddr(a, c.addr)
}

// do envoie une requête et lit au plus limit octets de réponse ; au-delà, la
// réponse est refusée.
func (c *client) do(ctx context.Context, method string, u *url.URL, header http.Header, body []byte, limit int64) (int, []byte, error) {
	if !c.pinned(u) {
		return 0, nil, errForeignHost
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rd)
	if err != nil {
		return 0, nil, err
	}
	for k, v := range header {
		req.Header[k] = v // clé gardée telle quelle (casse comprise)
	}
	req.Header.Set("User-Agent", userAgent)

	resp, err := c.hc.Do(req)
	if err != nil {
		return 0, nil, shortErr(err)
	}
	defer resp.Body.Close()
	if resp.ContentLength > limit {
		return resp.StatusCode, nil, errTooBig
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if int64(len(data)) > limit {
		return resp.StatusCode, nil, errTooBig
	}
	if err != nil && !(errors.Is(err, io.ErrUnexpectedEOF) && len(data) > 0) {
		// Une longueur annoncée trop grande est tolérée : le contenu reçu
		// est analysé tel quel.
		return resp.StatusCode, nil, shortErr(err)
	}
	return resp.StatusCode, data, nil
}

// shortErr raccourcit une erreur réseau : sans l'URL, délai dépassé nommé.
func shortErr(err error) error {
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &ne) && ne.Timeout()) {
		return errTimeout
	}
	if errors.Is(err, errForeignHost) {
		return errForeignHost
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		return ue.Err
	}
	return err
}
