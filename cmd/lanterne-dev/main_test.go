package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGuard(t *testing.T) {
	const addr = "127.0.0.1:8765"
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	h := guard(addr, ok)

	type req struct {
		name, method, host string
		headers            map[string]string
		accepted           bool
	}
	json := map[string]string{"Content-Type": "application/json"}
	with := func(base map[string]string, k, v string) map[string]string {
		out := map[string]string{k: v}
		for bk, bv := range base {
			out[bk] = bv
		}
		return out
	}
	cases := []req{
		{"page servie", "GET", addr, nil, true},
		{"par localhost", "GET", "localhost:8765", nil, true},
		{"par ::1", "GET", "[::1]:8765", nil, true},
		{"appel de l'interface", "POST", addr, with(json, "Origin", "http://"+addr), true},
		{"appel de l'interface, navigateur récent", "POST", addr, with(with(json, "Origin", "http://"+addr), "Sec-Fetch-Site", "same-origin"), true},
		{"outil en ligne de commande", "POST", addr, json, true},
		{"JSON avec jeu de caractères", "POST", addr, map[string]string{"Content-Type": "application/json; charset=utf-8"}, true},

		{"nom de domaine pointé sur 127.0.0.1", "GET", "exemple.test:8765", nil, false},
		{"autre port", "GET", "127.0.0.1:9999", nil, false},
		{"sans port", "GET", "127.0.0.1", nil, false},
		{"adresse du réseau", "GET", "192.168.1.5:8765", nil, false},
		{"autre site", "POST", addr, with(json, "Origin", "https://exemple.test"), false},
		{"autre site, navigateur récent", "POST", addr, with(json, "Sec-Fetch-Site", "cross-site"), false},
		{"autre port de la machine", "POST", addr, with(json, "Origin", "http://127.0.0.1:3000"), false},
		{"formulaire", "POST", addr, map[string]string{"Content-Type": "text/plain"}, false},
		{"formulaire sans type", "POST", addr, nil, false},
		{"flux d'événements depuis un autre site", "GET", addr, map[string]string{"Origin": "https://exemple.test"}, false},
	}
	for _, c := range cases {
		r := httptest.NewRequest(c.method, "http://"+addr+"/api/call", strings.NewReader("{}"))
		r.Host = c.host
		for k, v := range c.headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if got := w.Code == http.StatusNoContent; got != c.accepted {
			t.Errorf("%s : code %d, acceptée attendu %v", c.name, w.Code, c.accepted)
		}
	}

	// Écoute volontairement ouverte au réseau : l'adresse choisie est admise.
	open := guard("192.168.1.5:8765", ok)
	r := httptest.NewRequest("GET", "http://192.168.1.5:8765/", nil)
	w := httptest.NewRecorder()
	open.ServeHTTP(w, r)
	if w.Code != http.StatusNoContent {
		t.Errorf("adresse d'écoute choisie : code %d", w.Code)
	}
}
