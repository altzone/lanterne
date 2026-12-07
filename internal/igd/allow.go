package igd

import "strings"

// Liste blanche des actions de lecture.
//
// Une action n'est appelée que si son nom est « Get… » (éventuellement après
// un préfixe constructeur « X_… »), qu'elle ne prend aucun argument d'entrée
// et que son nom n'annonce aucun effet de bord : « GetAndResetCounters » ou
// « X_GetNewLogAndClear » ne passent pas.

// sideEffectParts : fragments qui excluent un nom où qu'ils apparaissent.
// Ils sont assez longs pour ne pas se cacher dans un mot anodin.
var sideEffectParts = []string{
	"reset", "clear", "delete", "remove", "erase", "reboot", "restart", "purge", "flush", "destroy",
}

// sideEffectWords : mots entiers qui excluent un nom. La comparaison se fait
// mot à mot, sans quoi « Add » exclurait GetExternalIPAddress et « Set »
// GetSettings.
var sideEffectWords = map[string]bool{
	"set": true, "add": true, "del": true, "update": true, "force": true, "request": true,
	"enable": true, "disable": true, "start": true, "stop": true, "renew": true, "release": true,
	"create": true, "generate": true, "apply": true, "commit": true, "write": true, "save": true,
	"send": true, "trigger": true, "toggle": true, "wipe": true, "kill": true, "drop": true,
	"change": true, "modify": true, "replace": true, "insert": true, "upload": true,
	"install": true, "upgrade": true, "exec": true, "execute": true, "run": true, "wake": true,
	"terminate": true, "login": true, "logout": true,
}

// isReadAction indique si une action peut être appelée : nom de lecture, sans
// argument d'entrée.
func isReadAction(name string, inputs int) bool {
	if inputs != 0 || !validName(name) {
		return false
	}
	verb := name
	if len(name) > 2 && (name[0] == 'X' || name[0] == 'x') && name[1] == '_' {
		verb = name[strings.LastIndexByte(name, '_')+1:] // "X_AVM-DE_GetIPv6Prefix"
	}
	if len(verb) < 4 || verb[:3] != "Get" || !(isUpper(verb[3]) || isDigit(verb[3])) {
		return false
	}
	low := strings.ToLower(name)
	for _, p := range sideEffectParts {
		if strings.Contains(low, p) {
			return false
		}
	}
	for _, w := range splitWords(name) {
		if sideEffectWords[w] {
			return false
		}
	}
	return true
}

// validName n'admet que les caractères d'un nom d'action : il est recopié
// dans un en-tête HTTP et comme nom d'élément XML.
func validName(s string) bool {
	if s == "" || len(s) > maxNameRunes || !(isUpper(s[0]) || isLower(s[0]) || s[0] == '_') {
		return false
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != '_' && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// Secrets : une passerelle mal réglée livre parfois, sans authentification,
// un mot de passe PPP ou une clé Wi-Fi. La valeur n'est alors pas conservée ;
// seul le fait qu'elle a été livrée est retenu (UPnPValue.Redacted).

var secretParts = []string{
	"password", "passwd", "passphrase", "secret", "credential", "presharedkey", "securitykey", "privatekey",
	"wpapsk", "wpakey", "wepkey",
}

var secretWords = map[string]bool{
	"pwd": true, "pass": true, "psk": true, "key": true, "keys": true, "pin": true, "token": true,
}

// secretNeutral : derniers mots qui désignent une propriété d'un secret et
// non le secret lui-même ("WEPKeyIndex", "PasswordLength").
var secretNeutral = map[string]bool{
	"index": true, "length": true, "type": true, "mode": true, "interval": true,
	"count": true, "lifetime": true, "timeout": true, "status": true,
}

// isSecret indique si une valeur doit être tue, d'après le nom de l'action
// ou celui de l'argument.
func isSecret(action, argument string) bool {
	return secretName(action) || secretName(argument)
}

func secretName(name string) bool {
	words := splitWords(name)
	if len(words) == 0 || secretNeutral[words[len(words)-1]] {
		return false
	}
	low := strings.ToLower(name)
	for _, p := range secretParts {
		if strings.Contains(low, p) {
			return true
		}
	}
	for _, w := range words {
		if secretWords[w] {
			return true
		}
	}
	return false
}

// splitWords découpe un nom en mots, en minuscules : "GetExternalIPAddress"
// donne get, external, ip, address ; "NewWEPKey0" donne new, wep, key, 0.
func splitWords(name string) []string {
	var out []string
	start := 0
	cut := func(i int) {
		if i > start {
			out = append(out, strings.ToLower(name[start:i]))
		}
		start = i
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !isAlnum(c) {
			cut(i)
			start = i + 1
			continue
		}
		if i == start {
			continue
		}
		p := name[i-1]
		switch {
		case isDigit(c) != isDigit(p):
			cut(i)
		case isUpper(c) && isLower(p):
			cut(i)
		case isUpper(c) && isUpper(p) && i+1 < len(name) && isLower(name[i+1]):
			cut(i) // fin de sigle : "IP|Address"
		}
	}
	cut(len(name))
	return out
}

func isUpper(c byte) bool { return c >= 'A' && c <= 'Z' }
func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }
func isAlnum(c byte) bool { return isUpper(c) || isLower(c) || isDigit(c) }

// standardReads : lectures que la norme UPnP IGD définit sans argument
// d'entrée, par type de service. Elles servent quand le SCPD est illisible.
var standardReads = map[string][]string{
	"wanipconnection":          {"GetExternalIPAddress", "GetStatusInfo", "GetConnectionTypeInfo", "GetNATRSIPStatus"},
	"wanpppconnection":         {"GetExternalIPAddress", "GetStatusInfo", "GetConnectionTypeInfo", "GetNATRSIPStatus"},
	"wancommoninterfaceconfig": {"GetCommonLinkProperties", "GetTotalBytesSent", "GetTotalBytesReceived"},
	"lanhostconfigmanagement":  {"GetDNSServers"},
	"wanipv6firewallcontrol":   {"GetFirewallStatus"},
}

// knownReads : actions dont dépendent les champs normalisés, appelées en
// premier.
var knownReads = func() map[string]bool {
	m := map[string]bool{}
	for _, names := range standardReads {
		for _, n := range names {
			m[strings.ToLower(n)] = true
		}
	}
	return m
}()
