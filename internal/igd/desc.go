package igd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Rang de lecture des services : les services connus d'abord.
const (
	rankConn  = iota // WANIPConnection, WANPPPConnection
	rankLink         // WANCommonInterfaceConfig
	rankLAN          // LANHostConfigManagement
	rankFw           // WANIPv6FirewallControl
	rankOther        // tout le reste
)

const (
	upnpForum  = "urn:schemas-upnp-org:service:"
	maxURNSize = 200
)

// service est un service annoncé par une description, et ce qu'on en a lu.
type service struct {
	out      model.UPnPService // ce qui sera rendu
	typ      string            // type complet, validé
	short    string            // "WANIPConnection"
	label    string            // "WANIPConnection:1", pour les messages
	rank     int
	standard bool     // type normalisé par l'UPnP Forum
	scpd     *url.URL // nil : absente ou refusée
	control  *url.URL // nil : absente ou refusée
	scpdOK   bool     // le SCPD a été lu
	actions  []action
}

// action est une action déclarée par un SCPD.
type action struct {
	name string
	in   int // arguments d'entrée (ou de sens inconnu)
}

// has indique si le SCPD du service déclare cette action.
func (s *service) has(name string) bool {
	for _, a := range s.actions {
		if strings.EqualFold(a.name, name) {
			return true
		}
	}
	return false
}

// value retourne une valeur lue, par nom d'action et d'argument.
func (s *service) value(action, name string) string {
	for _, v := range s.out.Values {
		if strings.EqualFold(v.Action, action) && strings.EqualFold(v.Name, name) {
			return v.Value
		}
	}
	return ""
}

// urnParts découpe "urn:domaine:service:Nom:version" en nom court et libellé.
func urnParts(urn string) (short, label string) {
	p := strings.Split(urn, ":")
	if len(p) >= 5 && strings.EqualFold(p[0], "urn") {
		return p[3], p[3] + ":" + p[4]
	}
	return urn, urn
}

func rankOf(short string) int {
	switch strings.ToLower(short) {
	case "wanipconnection", "wanpppconnection":
		return rankConn
	case "wancommoninterfaceconfig":
		return rankLink
	case "lanhostconfigmanagement":
		return rankLAN
	case "wanipv6firewallcontrol":
		return rankFw
	}
	return rankOther
}

// validURN n'admet que les caractères d'un type de service : il est recopié
// dans un en-tête HTTP et dans le corps SOAP.
func validURN(s string) bool {
	if s == "" || len(s) > maxURNSize {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !isAlnum(c) && c != ':' && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// isGatewayDevice reconnaît un type d'équipement de passerelle.
func isGatewayDevice(short string) bool {
	switch l := strings.ToLower(short); l {
	case "wandevice", "wanconnectiondevice", "landevice":
		return true
	default:
		return strings.Contains(l, "internetgatewaydevice")
	}
}

// isGatewayService reconnaît un type de service de passerelle.
func isGatewayService(short string) bool {
	l := strings.ToLower(short)
	return strings.HasPrefix(l, "wan") || l == "layer3forwarding" || l == "lanhostconfigmanagement"
}

// describe lit une description et parcourt tout l'arbre des équipements.
// Retourne les services annoncés, si la description est celle d'une
// passerelle, et les anomalies relevées sur les services.
func (r *reader) describe(ctx context.Context, loc *url.URL) (svcs []*service, gateway bool, errs []string) {
	status, body, err := r.c.do(ctx, http.MethodGet, loc, nil, nil, maxDescBytes)
	if err == nil && status != http.StatusOK {
		err = statusError(status)
	}
	var root *node
	if err == nil {
		root, err = parseXML(body, false)
	}
	if err == nil && root.child("device") == nil {
		err = errors.New("aucun équipement décrit")
	}
	if err != nil {
		if ctx.Err() == nil {
			r.errorf("description %s illisible (%v)", clean(loc.Path, 80), err)
		}
		return nil, false, nil
	}

	// URLBase (UPnP 1.0) n'est suivie que si elle désigne le même hôte.
	base := loc
	if ub := root.childText("urlbase"); ub != "" {
		if u, perr := url.Parse(ub); perr == nil && r.c.pinned(u) {
			base = u
		} else {
			errs = append(errs, fmt.Sprintf("URLBase ignorée, elle désigne un autre hôte : %s", clean(ub, 120)))
		}
	}

	resolve := func(label, what, ref string) *url.URL {
		ref = strings.TrimSpace(ref)
		if ref == "" {
			errs = append(errs, fmt.Sprintf("%s : URL %s absente", label, what))
			return nil
		}
		u, perr := base.Parse(ref)
		if perr != nil {
			errs = append(errs, fmt.Sprintf("%s : URL %s invalide", label, what))
			return nil
		}
		if !r.c.pinned(u) {
			errs = append(errs, fmt.Sprintf("%s : URL %s ignorée, elle désigne un autre hôte (%s)", label, what, clean(u.Host, 80)))
			return nil
		}
		u.Fragment = ""
		return u
	}

	var walk func(d *node, depth int)
	walk = func(d *node, depth int) {
		if depth > maxDeviceNest {
			return
		}
		dshort, _ := urnParts(clean(d.childText("devicetype"), maxURNSize))
		if isGatewayDevice(dshort) {
			gateway = true
		}
		for _, sn := range d.child("servicelist").all("service") {
			typ := sn.childText("servicetype")
			if !validURN(typ) {
				errs = append(errs, fmt.Sprintf("service ignoré, type invalide : %s", clean(typ, 80)))
				continue
			}
			s := &service{typ: typ}
			s.short, s.label = urnParts(typ)
			s.rank = rankOf(s.short)
			s.standard = len(typ) > len(upnpForum) && strings.EqualFold(typ[:len(upnpForum)], upnpForum)
			s.out = model.UPnPService{Type: typ, ID: clean(sn.childText("serviceid"), maxURNSize), Device: dshort}
			if isGatewayService(s.short) {
				gateway = true
			}
			s.scpd = resolve(s.label, "SCPD", sn.childText("scpdurl"))
			s.control = resolve(s.label, "de contrôle", sn.childText("controlurl"))
			svcs = append(svcs, s)
		}
		for _, sub := range d.child("devicelist").all("device") {
			walk(sub, depth+1)
		}
	}
	walk(root.child("device"), 0)
	return svcs, gateway, errs
}

// parseSCPD retourne les actions d'un SCPD avec leur nombre d'arguments
// d'entrée. Tout argument qui n'est pas clairement « out » compte comme une
// entrée : dans le doute, l'action ne sera pas appelée.
func parseSCPD(body []byte) ([]action, error) {
	root, err := parseXML(body, true)
	if err != nil {
		return nil, err
	}
	list := root.child("actionlist")
	if list == nil {
		list = root.find("actionlist")
	}
	var out []action
	index := map[string]int{}
	for _, an := range list.all("action") {
		name := clean(an.childText("name"), maxNameRunes)
		if name == "" {
			continue
		}
		in := 0
		if args := an.child("argumentlist"); args != nil {
			for _, arg := range args.children {
				if arg.lname != "argument" || !strings.EqualFold(arg.childText("direction"), "out") {
					in++
				}
			}
		}
		if i, dup := index[name]; dup {
			// Action déclarée deux fois : la déclaration la plus exigeante compte.
			if in > out[i].in {
				out[i].in = in
			}
			continue
		}
		index[name] = len(out)
		out = append(out, action{name: name, in: in})
	}
	return out, nil
}
