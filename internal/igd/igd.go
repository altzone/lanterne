// Package igd lit, sans rien modifier, l'état et les réglages qu'une
// passerelle expose en UPnP IGD et en NAT-PMP.
//
// Le matériel interrogé n'est pas le nôtre, d'où trois règles :
//   - lecture seule : ne sont appelées que les actions « Get… » sans aucun
//     argument d'entrée, plus GetGenericPortMappingEntry par index ;
//   - un seul interlocuteur : toute URL doit désigner l'adresse interrogée,
//     aucune redirection n'est suivie, aucun proxy n'est utilisé ;
//   - tout est borné : tailles, durées, nombre de services, d'appels et de
//     valeurs.
package igd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/altzone/lanterne/internal/model"
)

// Options règle la lecture.
type Options struct {
	Timeout     time.Duration // par requête ; 0 = 3 s
	Budget      time.Duration // durée totale ; 0 = 10 s
	MaxMappings int           // redirections de ports lues au plus ; 0 = 256
	Logf        func(format string, args ...any)
}

// Bornes fixes de la lecture.
const (
	maxDescBytes  = 512 << 10 // description et SCPD
	maxSOAPBytes  = 64 << 10  // réponse à une action
	maxLocations  = 8         // descriptions lues
	maxServices   = 32        // services lus
	maxCalls      = 80        // appels d'actions de lecture (hors liste des redirections)
	maxValues     = 40        // valeurs retenues par action
	maxValueRunes = 512       // longueur d'une valeur
	maxNameRunes  = 96        // longueur d'un nom d'action ou d'argument
	maxActions    = 128       // actions retenues par service
	maxErrors     = 24        // messages d'erreur retenus
	maxDeviceNest = 6         // profondeur d'équipements imbriqués
	maxFailures   = 2         // échecs réseau consécutifs avant d'abandonner un service
)

func (o Options) withDefaults() Options {
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Second
	}
	if o.Budget <= 0 {
		o.Budget = 10 * time.Second
	}
	if o.MaxMappings <= 0 {
		o.MaxMappings = 256
	}
	return o
}

// parseAddr lit l'adresse de l'hôte à interroger (IPv4 ou IPv6, zone admise).
func parseAddr(ip string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return netip.Addr{}, fmt.Errorf("igd : adresse invalide %q", ip)
	}
	return a.Unmap(), nil
}

// sameAddr compare deux adresses sans tenir compte de la zone IPv6.
func sameAddr(a, b netip.Addr) bool {
	return a.IsValid() && a.Unmap().WithZone("") == b.Unmap().WithZone("")
}

// Read lit les services de passerelle décrits aux URL données. Retourne
// (nil, nil) si aucun service de passerelle n'y répond.
//
// Les services connus (connexion WAN, lien, DNS, pare-feu IPv6) sont lus en
// premier, puis la liste des redirections de ports, puis les autres services.
// Un résultat partiel est retourné tel quel, ses lacunes notées dans Errors.
func Read(ctx context.Context, ip string, locations []string, opts Options) (*model.GatewayInfo, error) {
	addr, err := parseAddr(ip)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	opts = opts.withDefaults()
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, opts.Budget)
	defer cancel()

	r := &reader{
		c:      newClient(addr, opts.Timeout),
		opts:   opts,
		parent: parent,
		info:   &model.GatewayInfo{Source: "upnp"},
	}
	defer r.c.close()

	svcs := r.collect(ctx, locations)
	if len(svcs) == 0 {
		return nil, parent.Err()
	}

	// Passe 1 : services connus, dont dépendent les champs normalisés.
	for _, s := range svcs {
		if s.rank < rankOther {
			r.load(ctx, s)
			r.readValues(ctx, s)
		}
	}
	conns := r.normalise(svcs)
	r.readMappings(ctx, conns)

	// Passe 2 : tous les autres services.
	for _, s := range svcs {
		if s.rank >= rankOther {
			r.load(ctx, s)
			r.readValues(ctx, s)
		}
	}
	r.expired(ctx) // note une éventuelle interruption en toute fin de lecture

	for _, s := range svcs {
		for _, a := range s.out.Actions {
			if strings.EqualFold(a, "AddPortMapping") || strings.EqualFold(a, "AddAnyPortMapping") {
				r.info.AllowsPortMapping = true
			}
		}
		r.info.Services = append(r.info.Services, s.out)
	}
	r.info.CollectedAt = time.Now()
	return r.info, nil
}

// reader porte l'état d'une lecture ; il n'est utilisé que par une goroutine.
type reader struct {
	c      *client
	opts   Options
	parent context.Context
	info   *model.GatewayInfo

	calls     int  // appels d'actions de lecture déjà faits
	truncated bool // la limite d'appels a été notée
	stopped   bool // l'interruption a été notée
}

func (r *reader) logf(format string, args ...any) {
	if r.opts.Logf != nil {
		r.opts.Logf("igd %s : "+format, append([]any{r.c.addr}, args...)...)
	}
}

// errorf note une erreur de lecture (dédoublonnée, en nombre borné).
func (r *reader) errorf(format string, args ...any) {
	msg := clean(fmt.Sprintf(format, args...), 240)
	r.logf("%s", msg)
	if len(r.info.Errors) < maxErrors {
		r.addError(msg)
	}
}

// note ajoute un message qui doit figurer même si la liste est pleine
// (interruption, limite atteinte).
func (r *reader) note(format string, args ...any) {
	msg := clean(fmt.Sprintf(format, args...), 240)
	r.logf("%s", msg)
	r.addError(msg)
}

func (r *reader) addError(msg string) {
	for _, e := range r.info.Errors {
		if e == msg {
			return
		}
	}
	r.info.Errors = append(r.info.Errors, msg)
}

// expired indique si la lecture doit s'arrêter (budget épuisé ou annulation)
// et le note une seule fois.
func (r *reader) expired(ctx context.Context) bool {
	if ctx.Err() == nil {
		return false
	}
	if !r.stopped {
		r.stopped = true
		if r.parent.Err() != nil {
			r.note("lecture interrompue, résultat incomplet")
		} else {
			r.note("budget de temps épuisé (%s), résultat incomplet", r.opts.Budget)
		}
	}
	return true
}

// collect lit les descriptions et retourne les services de passerelle
// qu'elles annoncent, les services connus en tête.
func (r *reader) collect(ctx context.Context, locations []string) []*service {
	var svcs []*service
	seenLoc := map[string]bool{}
	seenSvc := map[string]bool{}
	read := 0
	for _, loc := range locations {
		if ctx.Err() != nil {
			break
		}
		loc = strings.TrimSpace(loc)
		if loc == "" || seenLoc[loc] {
			continue
		}
		seenLoc[loc] = true
		u, err := url.Parse(loc)
		if err != nil || !r.c.pinned(u) {
			r.errorf("description ignorée, elle ne désigne pas %s : %s", r.c.addr, clean(loc, 120))
			continue
		}
		if read++; read > maxLocations {
			r.note("au plus %d descriptions lues", maxLocations)
			break
		}
		list, gateway, errs := r.describe(ctx, u)
		if !gateway {
			r.logf("%s : pas une passerelle", u.Path)
			continue
		}
		for _, e := range errs {
			r.errorf("%s", e)
		}
		for _, s := range list {
			key := s.typ + "|" + s.out.ID + "|" + u.String()
			if s.control != nil {
				key = s.typ + "|" + s.control.String()
			}
			if !seenSvc[key] {
				seenSvc[key] = true
				svcs = append(svcs, s)
			}
		}
	}
	sort.SliceStable(svcs, func(i, j int) bool { return svcs[i].rank < svcs[j].rank })
	if len(svcs) > maxServices {
		r.note("%d services annoncés, %d lus au plus", len(svcs), maxServices)
		svcs = svcs[:maxServices]
	}
	return svcs
}

// load lit le SCPD d'un service et en retient les actions.
func (r *reader) load(ctx context.Context, s *service) {
	if s.scpd == nil || r.expired(ctx) {
		return
	}
	status, body, err := r.c.do(ctx, http.MethodGet, s.scpd, nil, nil, maxDescBytes)
	if err == nil && status != http.StatusOK {
		err = statusError(status)
	}
	if err == nil {
		s.actions, err = parseSCPD(body)
	}
	if err != nil {
		if ctx.Err() == nil {
			r.errorf("%s : SCPD illisible (%v)", s.label, err)
		}
		return
	}
	s.scpdOK = true
	for _, a := range s.actions {
		if len(s.out.Actions) >= maxActions {
			break
		}
		s.out.Actions = append(s.out.Actions, a.name)
	}
}

// readValues appelle les actions de lecture d'un service et retient ce
// qu'elles retournent.
func (r *reader) readValues(ctx context.Context, s *service) {
	if s.control == nil {
		return
	}
	var names []string
	switch {
	case s.scpdOK:
		for _, a := range s.actions {
			if isReadAction(a.name, a.in) {
				names = append(names, a.name)
			}
		}
	case s.standard:
		// SCPD illisible : on s'en tient aux lectures que la norme définit
		// sans argument d'entrée pour ce type de service.
		names = standardReads[strings.ToLower(s.short)]
	}
	// Les actions dont dépendent les champs normalisés passent d'abord.
	sort.SliceStable(names, func(i, j int) bool {
		return knownReads[strings.ToLower(names[i])] && !knownReads[strings.ToLower(names[j])]
	})

	failures := 0
	for _, name := range names {
		if r.expired(ctx) {
			return
		}
		if r.calls >= maxCalls {
			if !r.truncated {
				r.truncated = true
				r.note("au plus %d appels de lecture : les actions restantes sont ignorées", maxCalls)
			}
			return
		}
		r.calls++
		args, err := r.c.callRead(ctx, s, name)
		if err != nil {
			if ctx.Err() != nil {
				continue // l'interruption sera notée au tour suivant
			}
			r.errorf("%s %s : %v", s.label, name, err)
			var se *soapError
			if errors.As(err, &se) {
				failures = 0 // la passerelle a répondu : seul cet appel est refusé
				continue
			}
			if errors.Is(err, errAuthRequired) {
				// Service protégé : on n'insiste pas, aucun identifiant n'est tenté.
				r.errorf("%s : service protégé, non lu", s.label)
				return
			}
			if failures++; failures >= maxFailures {
				r.errorf("%s : service abandonné après %d échecs", s.label, failures)
				return
			}
			continue
		}
		failures = 0
		for _, a := range args {
			s.out.Values = append(s.out.Values, makeValue(name, a))
		}
	}
}

// makeValue range une valeur retournée ; un secret n'est jamais conservé.
func makeValue(action string, a outArg) model.UPnPValue {
	v := model.UPnPValue{Action: action, Name: a.name}
	if isSecret(action, a.name) {
		v.Redacted = a.value != ""
		return v
	}
	v.Value = a.value
	return v
}

// readMappings lit la liste des redirections de ports sur le premier service
// de connexion qui la livre.
func (r *reader) readMappings(ctx context.Context, conns []*service) {
	for _, s := range conns {
		if s.control == nil {
			continue
		}
		if s.scpdOK && !s.has("GetGenericPortMappingEntry") {
			continue
		}
		if !s.scpdOK && !s.standard {
			continue
		}
		if r.mappingsFrom(ctx, s) {
			return
		}
	}
}

// mappingsFrom lit les redirections par index croissant, jusqu'à l'erreur de
// fin de liste (713 ou 714). Retourne false si le service n'en livre aucune
// et qu'un autre mérite d'être essayé.
func (r *reader) mappingsFrom(ctx context.Context, s *service) bool {
	seen := map[string]bool{}
	for i := 0; ; i++ {
		if r.expired(ctx) {
			r.info.PortMappingsTruncated = true
			return true
		}
		if i >= r.opts.MaxMappings {
			r.info.PortMappingsTruncated = true
			return true
		}
		args, err := r.c.callMapping(ctx, s, i)
		if err != nil {
			var se *soapError
			if errors.As(err, &se) && (se.Code == 713 || se.Code == 714) {
				return true // fin de liste normale
			}
			if ctx.Err() != nil {
				continue // interruption : notée au tour suivant
			}
			if errors.As(err, &se) {
				// Certaines passerelles terminent la liste par une autre erreur.
				if i == 0 {
					r.errorf("%s : liste des redirections refusée (%v)", s.label, err)
					return false
				}
				r.logf("%s : fin de liste des redirections par %v", s.label, err)
				return true
			}
			r.errorf("%s : liste des redirections interrompue à l'entrée %d (%v)", s.label, i, err)
			if i == 0 {
				return false
			}
			r.info.PortMappingsTruncated = true
			return true
		}
		m := mappingFrom(args)
		key := fmt.Sprintf("%s|%d|%s", m.Protocol, m.ExternalPort, m.RemoteHost)
		if seen[key] {
			// La passerelle ignore l'index et répète la même entrée.
			r.logf("%s : entrée de redirection répétée, fin de lecture", s.label)
			return true
		}
		seen[key] = true
		r.info.PortMappings = append(r.info.PortMappings, m)
	}
}

// statusError décrit un code HTTP inattendu.
func statusError(status int) error {
	if status >= 300 && status < 400 {
		return fmt.Errorf("redirection non suivie (HTTP %d)", status)
	}
	return fmt.Errorf("HTTP %d", status)
}
