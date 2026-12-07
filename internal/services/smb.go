package services

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"net"
	"regexp"
	"strings"
)

var sambaVersionRe = regexp.MustCompile(`(?i)Samba ([0-9][\w.\-]*)`)

// smb interroge un serveur SMB : négociation SMB2/3 puis, à défaut, SMB1. Le
// premier échange d'ouverture de session (sans identifiants) fournit le défi
// NTLM, donc le nom de la machine, son domaine et sa version de Windows.
// netbios indique le port 139, où une demande de session NetBIOS précède SMB.
func (pr *prober) smb(netbios bool) bool {
	ok2 := pr.smb2(netbios)
	// SMB1 est toujours testé : sa seule présence est une information
	// (protocole obsolète). L'ouverture de session SMB1 n'est faite que si
	// SMB2 n'a rien donné.
	ok1 := pr.smb1(netbios, !ok2)
	if !ok1 && pr.p.Extra["smb.dialect"] != "" {
		pr.set("smb.v1", "false")
	}
	if !ok2 && !ok1 {
		return false
	}
	if netbios {
		pr.p.Service = "netbios-ssn"
	} else {
		pr.p.Service = "smb"
	}
	if pr.p.Product == "" {
		switch {
		case pr.p.Extra["ntlm.osName"] != "":
			pr.p.Product = "Microsoft Windows SMB"
		case strings.HasPrefix(pr.p.Extra["ntlm.osBuild"], "6.1.0"):
			// Signature de Samba : il annonce 6.1 avec un build nul.
			pr.p.Product = "Samba"
		default:
			pr.p.Product = "SMB"
		}
	}
	if pr.p.Version == "" {
		pr.p.Version = pr.p.Extra["smb.dialect"]
	}
	return true
}

// ---- transport NetBIOS ------------------------------------------------------

// nbss préfixe un message SMB de son en-tête de session NetBIOS (4 octets).
func nbss(msg []byte) []byte {
	out := make([]byte, 4, 4+len(msg))
	out[1] = byte(len(msg) >> 16)
	out[2] = byte(len(msg) >> 8)
	out[3] = byte(len(msg))
	return append(out, msg...)
}

// readNBSS lit un message de session NetBIOS et retourne son type et son
// contenu.
func (pr *prober) readNBSS(conn net.Conn) (byte, []byte, error) {
	hdr, err := readN(conn, 4, pr.opts.Timeout)
	if err != nil {
		return 0, nil, err
	}
	n := int(hdr[1])<<16 | int(hdr[2])<<8 | int(hdr[3])
	if n > 256<<10 {
		return 0, nil, errTooLarge
	}
	body, err := readN(conn, n, pr.opts.Timeout)
	return hdr[0], body, err
}

// nbName encode un nom NetBIOS (codage de premier niveau, 16 octets complétés
// par des espaces).
func nbName(name string, suffix byte) []byte {
	raw := []byte(name)
	for len(raw) < 15 {
		raw = append(raw, ' ')
	}
	raw = append(raw[:15], suffix)
	out := []byte{0x20}
	for _, c := range raw {
		out = append(out, 'A'+(c>>4), 'A'+(c&0x0F))
	}
	return append(out, 0x00)
}

// nbSessionRequest ouvre la session NetBIOS exigée sur le port 139.
func (pr *prober) nbSessionRequest(conn net.Conn) bool {
	payload := append(nbName("*SMBSERVER", 0x20), nbName("LANTERNE", 0x00)...)
	req := []byte{0x81, 0x00, byte(len(payload) >> 8), byte(len(payload))}
	if send(conn, append(req, payload...), pr.opts.Timeout) != nil {
		return false
	}
	typ, _, err := pr.readNBSS(conn)
	return err == nil && typ == 0x82
}

func (pr *prober) smbDial(netbios bool) net.Conn {
	conn, err := pr.dial()
	if err != nil {
		return nil
	}
	if netbios && !pr.nbSessionRequest(conn) {
		conn.Close()
		return nil
	}
	return conn
}

// ---- SMB2 / SMB3 -------------------------------------------------------------

var smb2Magic = []byte{0xFE, 'S', 'M', 'B'}

// smb2Header construit l'en-tête SMB2 de 64 octets.
func smb2Header(command uint16, messageID uint64) []byte {
	h := make([]byte, 64)
	copy(h, smb2Magic)
	binary.LittleEndian.PutUint16(h[4:], 64)       // StructureSize
	binary.LittleEndian.PutUint16(h[12:], command) // Command
	binary.LittleEndian.PutUint16(h[14:], 31)      // CreditRequest
	binary.LittleEndian.PutUint64(h[24:], messageID)
	binary.LittleEndian.PutUint32(h[32:], 0xFEFF) // ProcessId
	return h
}

// smb2Negotiate propose tous les dialectes de 2.0.2 à 3.1.1.
func smb2Negotiate() []byte {
	dialects := []uint16{0x0202, 0x0210, 0x0300, 0x0302, 0x0311}
	body := make([]byte, 36)
	binary.LittleEndian.PutUint16(body[0:], 36)                    // StructureSize
	binary.LittleEndian.PutUint16(body[2:], uint16(len(dialects))) // DialectCount
	binary.LittleEndian.PutUint16(body[4:], 1)                     // SecurityMode : signature activée
	_, _ = rand.Read(body[12:28])                                  // ClientGuid
	for _, d := range dialects {
		body = binary.LittleEndian.AppendUint16(body, d)
	}
	// Contextes de négociation exigés par le dialecte 3.1.1, alignés sur 8.
	for (64+len(body))%8 != 0 {
		body = append(body, 0)
	}
	ctxOffset := 64 + len(body)
	binary.LittleEndian.PutUint32(body[28:], uint32(ctxOffset)) // NegotiateContextOffset
	binary.LittleEndian.PutUint16(body[32:], 2)                 // NegotiateContextCount

	// SMB2_PREAUTH_INTEGRITY_CAPABILITIES : SHA-512, sel de 32 octets.
	preauth := make([]byte, 6, 38)
	binary.LittleEndian.PutUint16(preauth[0:], 1)
	binary.LittleEndian.PutUint16(preauth[2:], 32)
	binary.LittleEndian.PutUint16(preauth[4:], 0x0001)
	salt := make([]byte, 32)
	_, _ = rand.Read(salt)
	preauth = append(preauth, salt...)
	body = append(body, smb2Context(1, preauth)...)
	for (64+len(body))%8 != 0 {
		body = append(body, 0)
	}
	// SMB2_ENCRYPTION_CAPABILITIES : AES-128-GCM, AES-128-CCM.
	enc := []byte{2, 0, 0x02, 0x00, 0x01, 0x00}
	body = append(body, smb2Context(2, enc)...)

	return append(smb2Header(0, 0), body...)
}

func smb2Context(typ uint16, data []byte) []byte {
	out := make([]byte, 8, 8+len(data))
	binary.LittleEndian.PutUint16(out[0:], typ)
	binary.LittleEndian.PutUint16(out[2:], uint16(len(data)))
	return append(out, data...)
}

// smb2SessionSetup transporte le jeton SPNEGO/NTLM de type 1.
func smb2SessionSetup(blob []byte) []byte {
	body := make([]byte, 24)
	binary.LittleEndian.PutUint16(body[0:], 25)                 // StructureSize
	body[3] = 1                                                 // SecurityMode
	binary.LittleEndian.PutUint16(body[12:], 64+24)             // SecurityBufferOffset
	binary.LittleEndian.PutUint16(body[14:], uint16(len(blob))) // SecurityBufferLength
	return append(append(smb2Header(1, 1), body...), blob...)
}

var smb2Dialects = map[uint16]string{
	0x0202: "2.0.2", 0x0210: "2.1", 0x0300: "3.0", 0x0302: "3.0.2", 0x0311: "3.1.1",
}

func (pr *prober) smb2(netbios bool) bool {
	conn := pr.smbDial(netbios)
	if conn == nil {
		return false
	}
	defer conn.Close()

	if send(conn, nbss(smb2Negotiate()), pr.opts.Timeout) != nil {
		return false
	}
	_, resp, err := pr.readNBSS(conn)
	if err != nil || len(resp) < 64+8 || !bytes.HasPrefix(resp, smb2Magic) {
		return false
	}
	if binary.LittleEndian.Uint32(resp[8:]) != 0 { // Status
		return false
	}
	body := resp[64:]
	secMode := binary.LittleEndian.Uint16(body[2:])
	dialect := binary.LittleEndian.Uint16(body[4:])
	name, known := smb2Dialects[dialect]
	if !known {
		return false
	}
	pr.set("smb.dialect", name)
	switch {
	case secMode&0x02 != 0:
		pr.set("smb.signing", "required")
	case secMode&0x01 != 0:
		pr.set("smb.signing", "enabled")
	default:
		pr.set("smb.signing", "disabled")
	}

	// Premier échange d'ouverture de session : le serveur répond par son défi.
	if send(conn, nbss(smb2SessionSetup(spnegoInit(ntlmNegotiate()))), pr.opts.Timeout) != nil {
		return true
	}
	_, resp, err = pr.readNBSS(conn)
	if err == nil && len(resp) > 64 && bytes.HasPrefix(resp, smb2Magic) {
		if info, ok := parseNTLMChallenge(resp[64:]); ok {
			pr.applyNTLM(info)
		}
	}
	return true
}

// ---- SMB1 --------------------------------------------------------------------

var smb1Magic = []byte{0xFF, 'S', 'M', 'B'}

// smb1Header construit l'en-tête SMB1 de 32 octets.
func smb1Header(command byte) []byte {
	h := make([]byte, 32)
	copy(h, smb1Magic)
	h[4] = command
	h[9] = 0x18 // Flags : chemins insensibles à la casse, canonisés
	// Flags2 : noms longs, sécurité étendue, statuts NT, Unicode.
	binary.LittleEndian.PutUint16(h[10:], 0xC843)
	binary.LittleEndian.PutUint16(h[26:], 0xFEFF) // PID
	binary.LittleEndian.PutUint16(h[30:], 1)      // MID
	return h
}

func smb1Negotiate() []byte {
	dialect := append([]byte{0x02}, []byte("NT LM 0.12\x00")...)
	msg := smb1Header(0x72)
	msg = append(msg, 0x00) // WordCount
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(dialect)))
	return append(msg, dialect...)
}

// smb1SessionSetup : Session Setup AndX en sécurité étendue (12 mots).
func smb1SessionSetup(blob []byte) []byte {
	msg := smb1Header(0x73)
	words := make([]byte, 24)
	words[0] = 0xFF                                              // pas de commande AndX suivante
	binary.LittleEndian.PutUint16(words[4:], 4356)               // MaxBufferSize
	binary.LittleEndian.PutUint16(words[6:], 2)                  // MaxMpxCount
	binary.LittleEndian.PutUint16(words[8:], 1)                  // VcNumber
	binary.LittleEndian.PutUint16(words[14:], uint16(len(blob))) // SecurityBlobLength
	binary.LittleEndian.PutUint32(words[20:], 0x8000005C)        // Capabilities
	data := append([]byte{}, blob...)
	if (32+1+24+2+len(data))%2 != 0 {
		data = append(data, 0) // alignement des chaînes Unicode
	}
	data = append(data, 0, 0, 0, 0) // NativeOS et NativeLanMan vides
	msg = append(msg, 12)
	msg = append(msg, words...)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(data)))
	return append(msg, data...)
}

// smb1 négocie SMB1. full demande aussi l'ouverture de session (défi NTLM,
// système et gestionnaire de réseau annoncés).
func (pr *prober) smb1(netbios, full bool) bool {
	conn := pr.smbDial(netbios)
	if conn == nil {
		return false
	}
	defer conn.Close()

	if send(conn, nbss(smb1Negotiate()), pr.opts.Timeout) != nil {
		return false
	}
	_, resp, err := pr.readNBSS(conn)
	if err != nil || len(resp) < 35 || !bytes.HasPrefix(resp, smb1Magic) || resp[4] != 0x72 {
		return false
	}
	if binary.LittleEndian.Uint32(resp[5:]) != 0 { // Status
		return false
	}
	wordCount := int(resp[32])
	if wordCount < 1 || binary.LittleEndian.Uint16(resp[33:]) == 0xFFFF {
		return false // aucun dialecte commun : SMB1 refusé
	}
	pr.set("smb.v1", "true")
	if !full {
		return true
	}
	pr.set("smb.dialect", "1.0")
	if wordCount != 17 || len(resp) < 33+34+2 {
		return true
	}
	words := resp[33 : 33+34]
	secMode := words[2]
	switch {
	case secMode&0x08 != 0:
		pr.set("smb.signing", "required")
	case secMode&0x04 != 0:
		pr.set("smb.signing", "enabled")
	default:
		pr.set("smb.signing", "disabled")
	}
	caps := binary.LittleEndian.Uint32(words[19:])
	challengeLen := int(words[33])
	data := resp[33+34+2:]

	if caps&0x80000000 == 0 {
		// Sécurité classique : le domaine et le nom du serveur suivent le défi.
		// Ces chaînes ne sont pas alignées, et leur codage dépend de la
		// capacité CAP_UNICODE annoncée par le serveur.
		if challengeLen <= len(data) {
			rest := data[challengeLen:]
			strs := smbStrings(rest, caps&0x04 != 0, false)
			if len(strs) > 0 {
				pr.set("ntlm.domain", strs[0])
			}
			if len(strs) > 1 {
				pr.set("ntlm.computer", strs[1])
			}
		}
		return true
	}

	// Sécurité étendue : ouverture de session avec un jeton NTLM de type 1.
	if send(conn, nbss(smb1SessionSetup(spnegoInit(ntlmNegotiate()))), pr.opts.Timeout) != nil {
		return true
	}
	_, resp, err = pr.readNBSS(conn)
	if err != nil || len(resp) < 33 || !bytes.HasPrefix(resp, smb1Magic) || resp[4] != 0x73 {
		return true
	}
	if info, ok := parseNTLMChallenge(resp[32:]); ok {
		pr.applyNTLM(info)
	}
	// Réponse : 4 mots (AndX, Action, SecurityBlobLength), puis le jeton et
	// trois chaînes : système, gestionnaire de réseau, domaine.
	if int(resp[32]) != 4 || len(resp) < 33+8+2 {
		return true
	}
	blobLen := int(binary.LittleEndian.Uint16(resp[33+6:]))
	off := 33 + 8 + 2 + blobLen
	if off > len(resp) {
		return true
	}
	unicode := binary.LittleEndian.Uint16(resp[10:])&0x8000 != 0
	strs := smbStrings(resp[off:], unicode, off%2 != 0)
	if len(strs) > 0 {
		pr.set("smb.nativeOs", strs[0])
	}
	if len(strs) > 1 {
		pr.set("smb.nativeLanMan", strs[1])
		if m := sambaVersionRe.FindStringSubmatch(strs[1]); m != nil {
			pr.p.Product = "Samba"
			pr.p.Version = m[1]
		}
	}
	return true
}

// smbStrings découpe une suite de chaînes terminées par zéro, en Unicode
// (UTF-16LE, éventuellement précédé d'un octet d'alignement) ou en OEM.
func smbStrings(b []byte, unicode, pad bool) []string {
	var out []string
	if unicode {
		if pad && len(b) > 0 {
			b = b[1:]
		}
		for len(b) >= 2 && len(out) < 4 {
			end := 0
			for end+1 < len(b) && !(b[end] == 0 && b[end+1] == 0) {
				end += 2
			}
			out = append(out, utf16le(b[:end]))
			if end+2 > len(b) {
				break
			}
			b = b[end+2:]
		}
		return out
	}
	for len(b) > 0 && len(out) < 4 {
		end := bytes.IndexByte(b, 0)
		if end < 0 {
			out = append(out, string(b))
			break
		}
		out = append(out, string(b[:end]))
		b = b[end+1:]
	}
	return out
}
