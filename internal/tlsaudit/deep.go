package tlsaudit

import (
	"crypto/tls"
	"errors"
	"slices"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// maxSuiteRounds borne le nombre de connexions consacrées à l'énumération
// d'une famille de suites faibles.
const maxSuiteRounds = 8

// deep teste chaque version de protocole une à une, puis les suites faibles
// par famille.
func (a *auditor) deep(rep *model.TLSReport) {
	rep.Deep = true
	rep.Versions = nil
	add := func(version uint16, supported, tested bool) {
		name := versionName(version)
		if name == rep.NegotiatedVersion {
			// La poignée de main principale fait foi.
			supported, tested = true, true
		}
		rep.Versions = append(rep.Versions, model.TLSVersion{Name: name, Supported: supported && tested, Tested: tested})
	}

	// SSL 2.0 et SSL 3.0 : crypto/tls ne les parle plus, ClientHello fait main.
	supported, tested := a.ssl2Hello()
	add(verSSL2, supported, tested)
	res := a.rawHello(verSSL3, broadSuites, false)
	add(verSSL3, res.ok && res.version == verSSL3, res.connected)

	legacy := res.ok
	for _, v := range []uint16{verTLS10, verTLS11, verTLS12, verTLS13} {
		supported, tested := a.testVersion(v)
		add(v, supported, tested)
		if supported && v != verTLS13 {
			legacy = true
		}
	}

	// Suites faibles : inutile si le serveur ne parle que TLS 1.3, qui n'en
	// comporte aucune.
	if !legacy {
		return
	}
	var accepted []uint16
	for _, class := range []int{classInsecure, classWeak, classLegacy} {
		accepted = append(accepted, a.enumerate(suitesOfClass(class))...)
	}
	rep.WeakCiphers = nil
	for _, id := range accepted {
		rep.WeakCiphers = append(rep.WeakCiphers, suiteName(id))
	}
}

// testVersion indique si le serveur accepte exactement cette version.
func (a *auditor) testVersion(v uint16) (supported, tested bool) {
	if a.ctx.Err() != nil {
		return false, false
	}
	state, err := a.handshake(a.config(v, v))
	if err == nil {
		return state.Version == v, true
	}
	var de *dialError
	if errors.As(err, &de) {
		return false, false
	}
	if v == tls.VersionTLS13 || strings.Contains(err.Error(), "protocol version") {
		// Refus explicite de la version, ou TLS 1.3 que crypto/tls négocie
		// toujours quand le serveur le propose.
		return false, a.ctx.Err() == nil
	}
	// Échec pour une autre raison (serveur limité à des suites DHE, EXPORT,
	// clé trop courte...) : le ServerHello seul suffit à établir la version.
	res := a.rawHello(v, broadSuites, false)
	if !res.connected {
		return false, false
	}
	return res.ok && res.version == v, true
}

// enumerate retourne, parmi les suites candidates, celles que le serveur
// accepte : on les propose toutes, on retire celle qu'il choisit, et on
// recommence jusqu'au refus.
func (a *auditor) enumerate(candidates []uint16) []uint16 {
	remaining := slices.Clone(candidates)
	var accepted []uint16
	for round := 0; round < maxSuiteRounds && len(remaining) > 0; round++ {
		res := a.rawHello(verTLS12, remaining, false)
		if !res.ok {
			break
		}
		i := slices.Index(remaining, res.suite)
		if i < 0 {
			break // le serveur a choisi une suite non proposée : réponse incohérente
		}
		accepted = append(accepted, res.suite)
		remaining = slices.Delete(remaining, i, i+1)
	}
	return accepted
}
