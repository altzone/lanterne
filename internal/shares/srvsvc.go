package shares

// Appel DCE/RPC NetrShareEnum (niveau 1) du service srvsvc, porté par le tube
// nommé IPC$\srvsvc. C'est lui qui donne le type et le commentaire de chaque
// partage ; go-smb2 n'en expose que les noms.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/altzone/lanterne/internal/model"
)

const (
	rpcRequest  = 0
	rpcResponse = 2
	rpcFault    = 3
	rpcBind     = 11
	rpcBindAck  = 12

	rpcFirstFrag = 0x01
	rpcLastFrag  = 0x02

	rpcHeaderLen = 16
	// rpcMaxFrag : taille de fragment annoncée au serveur.
	rpcMaxFrag = 4280
	// rpcMaxFragments et rpcMaxStub bornent la réponse acceptée.
	rpcMaxFragments = 256
	rpcMaxStub      = 1 << 20

	opNetrShareEnum = 15

	// rpcMaxEntries borne le nombre de partages lus avant tri et troncature.
	rpcMaxEntries = 4096
)

var (
	errRPC             = errors.New("malformed rpc reply")
	errRPCAccessDenied = errors.New("rpc access denied")

	// Interface srvsvc 4b324fc8-1670-01d3-1278-5a47bf6ee188, version 3.0.
	srvsvcUUID = []byte{0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88}
	// Syntaxe de transfert NDR 8a885d04-1ceb-11c9-9fe8-08002b104860, version 2.
	ndrUUID = []byte{0x04, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60}
)

// netShareEnum liste les partages par le tube srvsvc déjà ouvert. server est
// le nom UNC du serveur (« \\hôte »).
func netShareEnum(pipe io.ReadWriter, server string) ([]model.Share, error) {
	var id [4]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	callID := le.Uint32(id[:])
	buf := make([]byte, 16<<10)

	// Liaison à l'interface.
	if _, err := pipe.Write(rpcBindPDU(callID)); err != nil {
		return nil, err
	}
	ack, err := readPDU(pipe, buf)
	if err != nil {
		return nil, err
	}
	if ack[2] != rpcBindAck {
		return nil, errRPC
	}

	// Appel, puis réponse éventuellement découpée en fragments.
	if _, err := pipe.Write(rpcShareEnumPDU(callID, server)); err != nil {
		return nil, err
	}
	var stub []byte
	for n := 0; ; n++ {
		if n >= rpcMaxFragments {
			return nil, errRPC
		}
		pdu, err := readPDU(pipe, buf)
		if err != nil {
			return nil, err
		}
		switch pdu[2] {
		case rpcResponse:
		case rpcFault:
			if len(pdu) < 28 {
				return nil, errRPC
			}
			code := le.Uint32(pdu[24:])
			if code == 5 { // nca_s_fault_access_denied
				return nil, errRPCAccessDenied
			}
			return nil, fmt.Errorf("rpc fault 0x%08X", code)
		default:
			return nil, errRPC
		}
		end := len(pdu)
		if auth := int(le.Uint16(pdu[10:])); auth > 0 {
			end -= auth + 8
		}
		if end < 24 {
			return nil, errRPC
		}
		stub = append(stub, pdu[24:end]...)
		if len(stub) > rpcMaxStub {
			return nil, errRPC
		}
		if pdu[3]&rpcLastFrag != 0 {
			break
		}
	}
	return parseShareEnum(stub)
}

// readPDU lit un fragment DCE/RPC entier. Une lecture rend d'ordinaire un
// fragment complet ; le reste est réclamé s'il manque.
func readPDU(pipe io.Reader, buf []byte) ([]byte, error) {
	var pdu []byte
	want := rpcHeaderLen
	for empty := 0; len(pdu) < want; {
		n, err := pipe.Read(buf)
		pdu = append(pdu, buf[:n]...)
		if len(pdu) >= rpcHeaderLen && want == rpcHeaderLen {
			// Version 5, entiers petit-boutistes.
			if pdu[0] != 5 || pdu[4]&0xF0 != 0x10 {
				return nil, errRPC
			}
			want = int(le.Uint16(pdu[8:]))
			if want < rpcHeaderLen+8 {
				return nil, errRPC
			}
		}
		if len(pdu) >= want && want > rpcHeaderLen {
			break
		}
		if err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if n == 0 {
			if empty++; empty > 3 {
				return nil, errRPC
			}
		}
	}
	return pdu[:want], nil
}

// rpcBindPDU demande la liaison à l'interface srvsvc en syntaxe NDR.
func rpcBindPDU(callID uint32) []byte {
	b := make([]byte, 72)
	rpcHeader(b, rpcBind, callID)
	le.PutUint16(b[16:], rpcMaxFrag) // fragment émis
	le.PutUint16(b[18:], rpcMaxFrag) // fragment reçu
	b[24] = 1                        // un contexte de présentation
	le.PutUint16(b[28:], 0)          // identifiant du contexte
	b[30] = 1                        // une syntaxe de transfert
	copy(b[32:], srvsvcUUID)
	le.PutUint16(b[48:], 3) // version 3.0
	copy(b[52:], ndrUUID)
	le.PutUint32(b[68:], 2)
	return b
}

// rpcShareEnumPDU encode NetrShareEnum(serveur, niveau 1, taille illimitée).
func rpcShareEnumPDU(callID uint32, server string) []byte {
	name := utf16Bytes(server + "\x00")
	chars := len(name) / 2

	b := make([]byte, 24, 24+16+len(name)+32)
	le.PutUint16(b[22:], opNetrShareEnum)

	u32 := func(v uint32) { b = le.AppendUint32(b, v) }
	u32(0x00020000) // pointeur vers le nom du serveur
	u32(uint32(chars))
	u32(0)
	u32(uint32(chars))
	b = append(b, name...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	u32(1)          // niveau
	u32(1)          // sélecteur de l'union
	u32(0x00020004) // pointeur vers le conteneur de niveau 1
	u32(0)          // aucune entrée fournie
	u32(0)          // tableau nul
	u32(0xFFFFFFFF) // longueur préférée : sans limite
	u32(0)          // pas de reprise

	rpcHeader(b, rpcRequest, callID)
	le.PutUint32(b[16:], uint32(len(b)-24)) // taille de la charge
	return b
}

// rpcHeader remplit l'en-tête commun d'un fragment unique.
func rpcHeader(b []byte, ptype byte, callID uint32) {
	b[0], b[1], b[2] = 5, 0, ptype
	b[3] = rpcFirstFrag | rpcLastFrag
	b[4] = 0x10 // petit-boutiste, ASCII, IEEE
	le.PutUint16(b[8:], uint16(len(b)))
	le.PutUint32(b[12:], callID)
}

// ndrReader lit une charge NDR en vérifiant chaque borne.
type ndrReader struct {
	b   []byte
	off int
	bad bool
}

func (r *ndrReader) u32() uint32 {
	r.off = (r.off + 3) &^ 3
	if r.bad || r.off+4 > len(r.b) {
		r.bad = true
		return 0
	}
	v := le.Uint32(r.b[r.off:])
	r.off += 4
	return v
}

// str lit une chaîne large conforme et variable (taille maximale, décalage,
// longueur, caractères).
func (r *ndrReader) str() string {
	r.u32()
	r.u32()
	n := int(r.u32())
	if r.bad || n < 0 || n > 4096 || 2*n > len(r.b)-r.off {
		r.bad = true
		return ""
	}
	s := utf16String(r.b[r.off : r.off+2*n])
	r.off += 2 * n
	return s
}

// parseShareEnum décode la réponse de NetrShareEnum au niveau 1.
func parseShareEnum(stub []byte) ([]model.Share, error) {
	r := &ndrReader{b: stub}
	level, selector, container := r.u32(), r.u32(), r.u32()
	if r.bad || level != 1 || selector != 1 {
		return nil, errRPC
	}

	var list []model.Share
	if container != 0 {
		count, array := int(r.u32()), r.u32()
		if r.bad {
			return nil, errRPC
		}
		if array != 0 {
			// Un tableau présent porte toujours sa taille, même vide.
			max := int(r.u32())
			if r.bad || count < 0 || count > max || count > rpcMaxEntries || 12*count > len(stub)-r.off {
				return nil, errRPC
			}
			type entry struct{ name, stype, remark uint32 }
			entries := make([]entry, count)
			for i := range entries {
				entries[i] = entry{r.u32(), r.u32(), r.u32()}
			}
			list = make([]model.Share, 0, count)
			for _, e := range entries {
				var name, remark string
				if e.name != 0 {
					name = r.str()
				}
				if e.remark != 0 {
					remark = r.str()
				}
				if r.bad {
					return nil, errRPC
				}
				list = append(list, typedShare(name, e.stype, remark))
			}
		}
	}

	// Fin de la réponse : total, reprise, code de retour Windows.
	r.u32()
	if r.u32() != 0 {
		r.u32()
	}
	status := r.u32()
	if r.bad {
		if len(list) > 0 {
			return list, nil
		}
		return nil, errRPC
	}
	switch status {
	case 0, 234: // succès, ou liste partielle (ERROR_MORE_DATA)
		return list, nil
	case 5: // ERROR_ACCESS_DENIED
		return nil, errRPCAccessDenied
	}
	if len(list) > 0 {
		return list, nil
	}
	return nil, fmt.Errorf("srvsvc win32 %d", status)
}
