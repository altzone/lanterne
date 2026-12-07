package kb

import (
	"strconv"
	"strings"
)

// Niveaux de certitude d'une ligne de vendors.tsv et score correspondant.
// « mixed » reste sous le seuil de décision : seul, il ne suffit pas à
// désigner un type, mais il s'ajoute aux autres indices.
var vendorLevels = map[string]struct{ score, alt int }{
	"sure":   {78, 0},
	"likely": {55, 18},
	"mixed":  {24, 16},
}

// VendorInfo est ce que la base sait d'un constructeur.
type VendorInfo struct {
	Brand    string // marque telle que le public la connaît (« Aqara »)
	Type     string // type d'appareil le plus probable
	Score    int
	Alt      string // deuxième type possible
	AltScore int
	Note     string
}

type vendorEntry struct {
	info     VendorInfo
	words    []string
	exact    bool // la raison sociale entière doit correspondre
	anchored bool // les mots doivent ouvrir la raison sociale
	order    int
}

// vendorTable indexe les lignes par leur premier mot.
type vendorTable struct {
	exact  map[string]*vendorEntry
	byWord map[string][]*vendorEntry
	n      int
}

func (t *vendorTable) count() int { return t.n }

// parseVendors lit vendors.tsv. Colonnes, séparées par des tabulations :
//
//	clé  type  niveau  autre-type  marque  note
//
// La clé est une suite de mots à retrouver, entiers et dans cet ordre, dans
// la raison sociale du registre IEEE. Préfixée de « = », elle doit être la
// raison sociale entière ; préfixée de « ^ », elle doit en être le début.
// Le niveau vaut sure, likely ou mixed (ou un score de 1 à 100).
func parseVendors(data []byte) *vendorTable {
	t := &vendorTable{exact: map[string]*vendorEntry{}, byWord: map[string][]*vendorEntry{}}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) < 3 {
			continue
		}
		e := &vendorEntry{order: t.n}
		key := strings.TrimSpace(f[0])
		switch {
		case strings.HasPrefix(key, "="):
			e.exact, key = true, key[1:]
		case strings.HasPrefix(key, "^"):
			e.anchored, key = true, key[1:]
		}
		e.words = normalize(key)
		if len(e.words) == 0 || !validType(f[1]) {
			continue
		}
		e.info.Type = f[1]
		if lv, ok := vendorLevels[f[2]]; ok {
			e.info.Score, e.info.AltScore = lv.score, lv.alt
		} else if n, err := strconv.Atoi(f[2]); err == nil && n > 0 && n <= 100 {
			e.info.Score, e.info.AltScore = n, n/3
		} else {
			continue
		}
		if len(f) > 3 && f[3] != e.info.Type && validType(f[3]) {
			e.info.Alt = f[3]
		}
		if e.info.Alt == "" {
			e.info.AltScore = 0
		}
		if len(f) > 4 {
			e.info.Brand = strings.TrimSpace(f[4])
		}
		if len(f) > 5 {
			e.info.Note = strings.TrimSpace(f[5])
		}
		if e.exact {
			k := strings.Join(e.words, " ")
			if _, dup := t.exact[k]; !dup {
				t.exact[k] = e
				t.n++
			}
			continue
		}
		t.byWord[e.words[0]] = append(t.byWord[e.words[0]], e)
		t.n++
	}
	return t
}

// lookup cherche un constructeur. La raison sociale entière l'emporte sur une
// suite de mots, et une suite longue sur une courte.
func (t *vendorTable) lookup(name string) (VendorInfo, bool) {
	words := normalize(name)
	if len(words) == 0 {
		return VendorInfo{}, false
	}
	if e, ok := t.exact[strings.Join(words, " ")]; ok {
		return e.info, true
	}
	var best *vendorEntry
	for i, w := range words {
		for _, e := range t.byWord[w] {
			if e.anchored && i != 0 {
				continue
			}
			if !hasWordsAt(words, i, e.words) {
				continue
			}
			if best == nil || better(e, best) {
				best = e
			}
		}
	}
	if best == nil {
		return VendorInfo{}, false
	}
	return best.info, true
}

func hasWordsAt(words []string, at int, want []string) bool {
	if at+len(want) > len(words) {
		return false
	}
	for j, w := range want {
		if words[at+j] != w {
			return false
		}
	}
	return true
}

func better(a, b *vendorEntry) bool {
	if len(a.words) != len(b.words) {
		return len(a.words) > len(b.words)
	}
	if a.anchored != b.anchored {
		return a.anchored
	}
	return a.order < b.order
}

// BrandIn indique si la marque figure, en mots entiers, dans la raison
// sociale : « Meross » dans « Chengdu Meross Technology Co., Ltd. ».
func BrandIn(brand, registrant string) bool {
	bw, rw := normalize(brand), normalize(registrant)
	if len(bw) == 0 {
		return false
	}
	for i := range rw {
		if hasWordsAt(rw, i, bw) {
			return true
		}
	}
	return false
}

var deviceTypes = map[string]bool{
	"router": true, "firewall": true, "switch": true, "ap": true, "computer": true, "server": true,
	"hypervisor": true, "vm": true, "phone": true, "tablet": true, "printer": true, "nas": true,
	"camera": true, "tv": true, "speaker": true, "console": true, "iot": true, "voip": true,
	"ups": true, "industrial": true,
}

func validType(t string) bool { return deviceTypes[t] }
