package igd

import (
	"bytes"
	"encoding/xml"
	"errors"
	"io"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Les documents UPnP sont lus dans un petit arbre générique plutôt que dans
// des structures : cela tolère les espaces de noms, les préfixes de toute
// casse (s:, S:, SOAP-ENV:...) et les noms d'éléments à la casse fantaisiste.
// encoding/xml ne résout ni DTD ni entité externe.

const (
	xmlMaxNodes = 20000
	xmlMaxDepth = 48
)

// node est un élément XML : nom local, texte direct, enfants.
type node struct {
	name     string // nom local, casse d'origine
	lname    string // nom local en minuscules
	text     string
	children []*node
}

// child retourne le premier enfant direct de ce nom (en minuscules).
func (n *node) child(lname string) *node {
	if n == nil {
		return nil
	}
	for _, c := range n.children {
		if c.lname == lname {
			return c
		}
	}
	return nil
}

// all retourne les enfants directs de ce nom.
func (n *node) all(lname string) []*node {
	if n == nil {
		return nil
	}
	var out []*node
	for _, c := range n.children {
		if c.lname == lname {
			out = append(out, c)
		}
	}
	return out
}

// childText retourne le texte du premier enfant direct de ce nom.
func (n *node) childText(lname string) string {
	if c := n.child(lname); c != nil {
		return strings.TrimSpace(c.text)
	}
	return ""
}

// find cherche un élément de ce nom dans tout le sous-arbre.
func (n *node) find(lname string) *node {
	if n == nil {
		return nil
	}
	for _, c := range n.children {
		if c.lname == lname {
			return c
		}
		if f := c.find(lname); f != nil {
			return f
		}
	}
	return nil
}

// parseXML lit un document en arbre. Ce qui suit l'élément racine est ignoré.
//
// En mode tolérant, les maladresses courantes des micrologiciels passent
// (« & » nu, balise mal refermée). Le mode strict sert aux SCPD : c'est
// d'eux que dépend le choix des actions appelées, et un SCPD douteux doit
// être écarté plutôt qu'interprété.
func parseXML(data []byte, strict bool) (*node, error) {
	dec := xml.NewDecoder(bytes.NewReader(normalizeXML(data)))
	dec.Strict = strict
	// Le contenu est déjà converti en UTF-8 par normalizeXML.
	dec.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }

	root := &node{}
	stack := []*node{root}
	count := 0
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, errors.New("XML mal formé")
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if count++; count > xmlMaxNodes || len(stack) > xmlMaxDepth {
				return nil, errors.New("XML trop complexe")
			}
			n := &node{name: t.Name.Local, lname: strings.ToLower(t.Name.Local)}
			parent := stack[len(stack)-1]
			parent.children = append(parent.children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
			if len(stack) == 1 && len(root.children) > 0 {
				return root.children[0], nil // racine refermée : le reste est ignoré
			}
		case xml.CharData:
			if cur := stack[len(stack)-1]; cur != root {
				cur.text += string(t)
			}
		}
	}
	if len(stack) != 1 || len(root.children) == 0 {
		return nil, errors.New("XML incomplet")
	}
	return root.children[0], nil
}

// normalizeXML rend un document lisible par encoding/xml : UTF-8 valide
// (Latin-1 converti s'il est déclaré), sans caractère de contrôle interdit.
func normalizeXML(data []byte) []byte {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	head := data
	if len(head) > 200 {
		head = head[:200]
	}
	if isLatin1(strings.ToLower(string(head))) {
		out := make([]byte, 0, len(data)+len(data)/8)
		for _, b := range data {
			out = utf8.AppendRune(out, rune(b))
		}
		data = out
	} else if !utf8.Valid(data) {
		data = bytes.ToValidUTF8(data, []byte("?"))
	}
	return bytes.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return r
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) || r == 0xfffe || r == 0xffff:
			return ' '
		}
		return r
	}, data)
}

// isLatin1 indique si la déclaration XML annonce un encodage latin.
func isLatin1(head string) bool {
	if !strings.HasPrefix(strings.TrimSpace(head), "<?xml") {
		return false
	}
	end := strings.Index(head, "?>")
	if end < 0 {
		return false
	}
	decl := head[:end]
	for _, enc := range []string{"iso-8859-1", "iso8859-1", "iso-8859-15", "latin1", "latin-1", "windows-1252", "cp1252"} {
		if strings.Contains(decl, enc) {
			return true
		}
	}
	return false
}

// clean assainit un texte venu de la passerelle : UTF-8 valide, sans
// caractère de contrôle ni de mise en forme invisible, rogné et tronqué à
// max caractères.
func clean(s string, max int) string {
	s = strings.ToValidUTF8(s, "")
	var b strings.Builder
	n := 0
	space := false // un blanc est en attente
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' || r == ' ' || r == '\u2028' || r == '\u2029' {
			space = n > 0
			continue
		}
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == utf8.RuneError {
			continue
		}
		if space {
			if n+1 >= max {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		if n >= max {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
