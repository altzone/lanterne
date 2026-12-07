package shares

import (
	"sort"
	"strconv"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// adiskTimeMachine : bit de adVF marquant un volume de sauvegarde Time Machine
// (0x80 seul, ou 0x81, 0x82, 0x83 selon les protocoles qui le servent).
const adiskTimeMachine = 0x80

// FromMDNS extrait les partages annoncés en mDNS : les volumes des services
// _adisk._tcp (disques Time Machine et volumes des bornes Apple). Chaque
// enregistrement TXT « dkN=adVN=nom,adVF=0x82,... » donne un partage.
func FromMDNS(services []model.MDNSService) []model.Share {
	var out []model.Share
	for _, svc := range services {
		if !isADisk(svc.Type) {
			continue
		}
		type volume struct {
			index int
			share model.Share
		}
		var vols []volume
		for key, value := range svc.TXT {
			key = strings.ToLower(strings.TrimSpace(key))
			if !strings.HasPrefix(key, "dk") {
				continue
			}
			index, err := strconv.Atoi(key[2:])
			if err != nil || index < 0 {
				continue
			}
			name, flags := parseADiskVolume(value)
			if name == "" {
				continue
			}
			s := model.Share{Protocol: model.ShareADisk, Name: name, Kind: model.ShareKindDisk}
			if flags&adiskTimeMachine != 0 {
				s.Kind = model.ShareKindTimeMachine
			}
			vols = append(vols, volume{index, s})
		}
		sort.Slice(vols, func(i, j int) bool { return vols[i].index < vols[j].index })
		for _, v := range vols {
			out = append(out, v.share)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return finishShares(out)
}

// isADisk reconnaît le type de service, avec ou sans « .local. », quelle que
// soit la casse.
func isADisk(serviceType string) bool {
	t := strings.ToLower(strings.TrimSpace(serviceType))
	t = strings.TrimSuffix(t, ".")
	t = strings.TrimSuffix(t, ".local")
	return t == "_adisk._tcp" || strings.HasSuffix(t, "._adisk._tcp")
}

// parseADiskVolume lit « adVN=nom,adVF=0x82,adVU=... » : champs séparés par
// des virgules, une virgule du nom étant précédée d'une barre oblique inverse.
func parseADiskVolume(value string) (name string, flags uint64) {
	for _, field := range splitEscaped(value) {
		k, v, ok := strings.Cut(field, "=")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "advn":
			name = cleanText(v, maxNameLen)
		case "advf":
			v = strings.ToLower(strings.TrimSpace(v))
			if hex, isHex := strings.CutPrefix(v, "0x"); isHex {
				flags, _ = strconv.ParseUint(hex, 16, 32)
			} else if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				flags = n
			} else {
				flags, _ = strconv.ParseUint(v, 16, 32)
			}
		}
	}
	return name, flags
}

// splitEscaped découpe sur les virgules non échappées et retire l'échappement.
func splitEscaped(s string) []string {
	var fields []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '\\' && i+1 < len(s) && (s[i+1] == ',' || s[i+1] == '\\'):
			i++
			cur.WriteByte(s[i])
		case s[i] == ',':
			fields = append(fields, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(s[i])
		}
	}
	return append(fields, cur.String())
}
