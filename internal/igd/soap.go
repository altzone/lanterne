package igd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// soapError est une erreur UPnP retournée par la passerelle (713, 714, 501...).
type soapError struct {
	Code int
	Desc string
}

func (e *soapError) Error() string {
	if e.Desc == "" {
		return fmt.Sprintf("erreur UPnP %d", e.Code)
	}
	return fmt.Sprintf("erreur UPnP %d (%s)", e.Code, e.Desc)
}

var (
	errRefused      = errors.New("action refusée : hors de la liste des lectures permises")
	errAuthRequired = errors.New("authentification exigée")
)

// outArg est un argument de sortie d'une réponse SOAP, déjà assaini.
type outArg struct{ name, value string }

const mappingAction = "GetGenericPortMappingEntry"

// callRead appelle une action de lecture sans argument. La liste blanche est
// revérifiée ici : aucune autre action ne peut partir par ce chemin.
func (c *client) callRead(ctx context.Context, s *service, name string) ([]outArg, error) {
	if !isReadAction(name, 0) {
		return nil, errRefused
	}
	return c.soap(ctx, s, name, "")
}

// callMapping lit une redirection de ports par son index : la seule action à
// argument d'entrée qui soit permise.
func (c *client) callMapping(ctx context.Context, s *service, index int) ([]outArg, error) {
	if index < 0 {
		return nil, errRefused
	}
	return c.soap(ctx, s, mappingAction, "<NewPortMappingIndex>"+strconv.Itoa(index)+"</NewPortMappingIndex>")
}

// soap envoie l'appel et lit la réponse. Réservé à callRead et callMapping.
func (c *client) soap(ctx context.Context, s *service, name, args string) ([]outArg, error) {
	if s.control == nil || !validURN(s.typ) || !validName(name) {
		return nil, errRefused
	}
	body := `<?xml version="1.0" encoding="utf-8"?>` + "\r\n" +
		`<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">` +
		`<s:Body><u:` + name + ` xmlns:u="` + s.typ + `">` + args + `</u:` + name + `></s:Body></s:Envelope>` + "\r\n"
	header := http.Header{
		"Content-Type": {`text/xml; charset="utf-8"`},
		// Clé écrite telle quelle : certains micrologiciels sont sensibles à sa casse.
		"SOAPAction": {`"` + s.typ + "#" + name + `"`},
	}
	status, data, err := c.do(ctx, http.MethodPost, s.control, header, []byte(body), maxSOAPBytes)
	if err != nil {
		return nil, err
	}
	return parseSOAP(status, data)
}

// parseSOAP lit une réponse : erreur UPnP, ou arguments de sortie (enfants
// directs du premier élément du corps).
func parseSOAP(status int, data []byte) ([]outArg, error) {
	root, perr := parseXML(data, false)
	var body *node
	if perr == nil {
		if root.lname == "body" {
			body = root
		} else {
			body = root.child("body")
		}
		if fault := body.child("fault"); fault != nil {
			if ue := fault.find("upnperror"); ue != nil {
				code, _ := strconv.Atoi(ue.childText("errorcode"))
				return nil, &soapError{Code: code, Desc: clean(ue.childText("errordescription"), 120)}
			}
			return nil, &soapError{Desc: clean(fault.childText("faultstring"), 120)}
		}
	}
	switch {
	case status >= 300 && status < 400:
		return nil, statusError(status)
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return nil, fmt.Errorf("%w (HTTP %d)", errAuthRequired, status)
	case status != http.StatusOK:
		return nil, statusError(status)
	case perr != nil:
		return nil, fmt.Errorf("réponse illisible (%v)", perr)
	case body == nil || len(body.children) == 0:
		return nil, errors.New("réponse SOAP vide")
	}
	var out []outArg
	for _, arg := range body.children[0].children {
		if len(out) >= maxValues {
			break
		}
		name := clean(arg.name, maxNameRunes)
		if name == "" {
			continue
		}
		out = append(out, outArg{name: name, value: clean(arg.text, maxValueRunes)})
	}
	return out, nil
}

// arg retourne un argument de sortie par son nom, sans égard à la casse.
func arg(args []outArg, name string) string {
	for _, a := range args {
		if strings.EqualFold(a.name, name) {
			return a.value
		}
	}
	return ""
}
