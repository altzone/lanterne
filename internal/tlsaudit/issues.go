package tlsaudit

import (
	"slices"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Codes des constats (TLSIssue.Code). Ils sont stables : l'interface les
// traduit. Detail porte une valeur neutre (date, nom, suite, taille).
//
// Certificat :
//
//	cert_expired        critique       date d'expiration (AAAA-MM-JJ)
//	cert_not_yet_valid  critique       date de début de validité
//	cert_expiring_soon  avertissement  date d'expiration (30 jours ou moins)
//	self_signed         avertissement  Common Name
//	untrusted_chain     avertissement  émetteur inconnu ou raison du rejet
//	hostname_mismatch   avert. / info  noms portés par le certificat
//	no_san              avert. / info  Common Name (pas d'extension SAN)
//	weak_signature      crit. / avert. algorithme (MD5 : critique, SHA-1 : avertissement)
//	weak_key            crit. / avert. type et taille de clé
//	long_validity       info           durée en jours (plus de 398)
//
// Protocole :
//
//	ssl2_enabled        critique
//	ssl3_enabled        critique
//	tls10_enabled       avertissement
//	tls11_enabled       avertissement
//	no_tls12            critique       meilleure version acceptée
//	no_tls13            info
//	insecure_cipher     critique       suites NULL, EXPORT, anonymes, DES
//	weak_cipher         avertissement  suites RC4, 3DES
//	legacy_cipher       info           suites CBC à MAC SHA-1
//	no_forward_secrecy  info           suite négociée à échange de clé RSA

// addIssue ajoute un constat, sans doublon exact.
func addIssue(rep *model.TLSReport, severity, code, detail string) {
	issue := model.TLSIssue{Severity: severity, Code: code, Detail: detail}
	if !slices.Contains(rep.Issues, issue) {
		rep.Issues = append(rep.Issues, issue)
	}
}

// versionOrder : de la plus ancienne à la plus récente.
var versionOrder = []string{"SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"}

// assess tire les constats de protocole (versions, suites), trie l'ensemble
// des constats et calcule la note.
func assess(rep *model.TLSReport) {
	// Versions acceptées. Sans audit approfondi, seule la version négociée est
	// connue : c'est la meilleure que le serveur propose.
	supported := map[string]bool{}
	tested := map[string]bool{}
	for _, v := range rep.Versions {
		tested[v.Name] = v.Tested
		supported[v.Name] = v.Supported
	}
	if rep.NegotiatedVersion != "" {
		supported[rep.NegotiatedVersion] = true
		if len(rep.Versions) == 0 {
			// Tout ce qui est plus récent a été proposé et refusé.
			for i := slices.Index(versionOrder, rep.NegotiatedVersion); i >= 0 && i < len(versionOrder); i++ {
				tested[versionOrder[i]] = true
			}
		}
	}
	best := ""
	for _, name := range versionOrder {
		if supported[name] {
			best = name
		}
	}

	if best != "" {
		if supported["SSL 2.0"] {
			addIssue(rep, model.SeverityCritical, "ssl2_enabled", "")
		}
		if supported["SSL 3.0"] {
			addIssue(rep, model.SeverityCritical, "ssl3_enabled", "")
		}
		if supported["TLS 1.0"] {
			addIssue(rep, model.SeverityWarning, "tls10_enabled", "")
		}
		if supported["TLS 1.1"] {
			addIssue(rep, model.SeverityWarning, "tls11_enabled", "")
		}
		switch {
		case !supported["TLS 1.2"] && !supported["TLS 1.3"] && tested["TLS 1.2"] && tested["TLS 1.3"]:
			addIssue(rep, model.SeverityCritical, "no_tls12", best)
		case !supported["TLS 1.3"] && tested["TLS 1.3"]:
			addIssue(rep, model.SeverityInfo, "no_tls13", "")
		}
	}

	// Suites : celles relevées par l'audit approfondi, plus la suite négociée.
	names := slices.Clone(rep.WeakCiphers)
	if rep.NegotiatedCipher != "" && cipherClass(rep.NegotiatedCipher) >= 0 && !slices.Contains(names, rep.NegotiatedCipher) {
		names = append(names, rep.NegotiatedCipher)
	}
	byClass := map[int][]string{}
	for _, name := range names {
		if c := cipherClass(name); c >= 0 {
			byClass[c] = append(byClass[c], name)
		}
	}
	rep.WeakCiphers = nil
	for _, c := range []struct {
		class          int
		severity, code string
	}{
		{classInsecure, model.SeverityCritical, "insecure_cipher"},
		{classWeak, model.SeverityWarning, "weak_cipher"},
		{classLegacy, model.SeverityInfo, "legacy_cipher"},
	} {
		if list := byClass[c.class]; len(list) > 0 {
			rep.WeakCiphers = append(rep.WeakCiphers, list...) // les pires d'abord
			addIssue(rep, c.severity, c.code, strings.Join(list, ", "))
		}
	}
	if strings.HasPrefix(rep.NegotiatedCipher, "TLS_RSA_") {
		// Échange de clé RSA : une clé privée compromise déchiffre tout le
		// trafic passé.
		addIssue(rep, model.SeverityInfo, "no_forward_secrecy", rep.NegotiatedCipher)
	}

	slices.SortStableFunc(rep.Issues, func(x, y model.TLSIssue) int {
		return severityRank(x.Severity) - severityRank(y.Severity)
	})
	rep.Grade = ""
	if best != "" {
		rep.Grade = grade(rep.Issues)
	}
}

// cipherClass retourne la famille de faiblesse d'une suite d'après son nom.
func cipherClass(name string) int {
	if c, ok := suiteClassByName[name]; ok {
		return c
	}
	return -1
}

func severityRank(severity string) int {
	switch severity {
	case model.SeverityCritical:
		return 0
	case model.SeverityWarning:
		return 1
	}
	return 2
}

// grade : « F » dès qu'un constat est critique ; sinon « A », abaissé d'un
// cran par avertissement, sans descendre sous « E ». Les constats
// d'information ne changent pas la note.
func grade(issues []model.TLSIssue) string {
	warnings := 0
	for _, issue := range issues {
		switch issue.Severity {
		case model.SeverityCritical:
			return "F"
		case model.SeverityWarning:
			warnings++
		}
	}
	if warnings > 4 {
		warnings = 4
	}
	return string(rune('A' + warnings))
}
