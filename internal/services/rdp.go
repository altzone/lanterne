package services

import (
	"encoding/binary"
	"net"
	"strconv"
)

// Protocoles de sécurité RDP (MS-RDPBCGR, RDP_NEG_REQ.requestedProtocols).
const (
	rdpProtoStandard = 0x00 // chiffrement RDP historique
	rdpProtoTLS      = 0x01
	rdpProtoHybrid   = 0x02 // CredSSP : authentification au niveau du réseau (NLA)
	rdpProtoHybridEx = 0x08
)

// rdpRequest construit la demande de connexion X.224 avec négociation de
// sécurité.
func rdpRequest(protocols uint32) []byte {
	req := []byte{
		0x03, 0x00, 0x00, 0x13, // TPKT : version 3, longueur 19
		0x0e, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00, // X.224 Connection Request
		0x01, 0x00, 0x08, 0x00, // RDP_NEG_REQ, longueur 8
		0, 0, 0, 0,
	}
	binary.LittleEndian.PutUint32(req[15:], protocols)
	return req
}

// rdpNegotiate envoie la demande et lit la réponse. kind vaut 2 (RDP_NEG_RSP,
// value = protocole retenu), 3 (RDP_NEG_FAILURE, value = code d'échec) ou 0
// (serveur ancien sans négociation : sécurité RDP historique).
func (pr *prober) rdpNegotiate(conn net.Conn, protocols uint32) (kind byte, value uint32, ok bool) {
	if send(conn, rdpRequest(protocols), pr.opts.Timeout) != nil {
		return 0, 0, false
	}
	hdr, err := readN(conn, 4, pr.opts.Timeout)
	if err != nil || hdr[0] != 0x03 {
		return 0, 0, false
	}
	n := int(binary.BigEndian.Uint16(hdr[2:])) - 4
	if n < 7 || n > 512 {
		return 0, 0, false
	}
	body, err := readN(conn, n, pr.opts.Timeout)
	if err != nil || body[1]&0xF0 != 0xD0 { // X.224 Connection Confirm
		return 0, 0, false
	}
	if len(body) >= 15 && (body[7] == 0x02 || body[7] == 0x03) {
		return body[7], binary.LittleEndian.Uint32(body[11:]), true
	}
	return 0, 0, true
}

// rdp identifie un service Bureau à distance : niveau de sécurité, certificat
// et, si NLA est proposé, défi NTLM (nom de machine, domaine, version).
func (pr *prober) rdp() bool {
	conn, err := pr.dial()
	if err != nil {
		return false
	}
	defer conn.Close()

	kind, value, ok := pr.rdpNegotiate(conn, rdpProtoTLS|rdpProtoHybrid|rdpProtoHybridEx)
	if !ok {
		return false
	}
	pr.p.Service = "rdp"
	pr.p.Product = "Remote Desktop"

	selected := uint32(rdpProtoStandard)
	switch kind {
	case 0x02:
		selected = value
	case 0x03:
		pr.set("rdp.negFailure", strconv.Itoa(int(value)))
	}
	switch {
	case selected&(rdpProtoHybrid|rdpProtoHybridEx) != 0:
		pr.set("rdp.security", "nla")
		pr.set("rdp.nla", "true")
	case selected&rdpProtoTLS != 0:
		pr.set("rdp.security", "tls")
		pr.set("rdp.nla", "false")
	default:
		pr.set("rdp.security", "standard")
		pr.set("rdp.nla", "false")
	}
	if kind != 0x02 || selected == rdpProtoStandard {
		return true
	}

	// TLS : le certificat (généralement auto-signé) porte le nom de la machine.
	tc, err := pr.handshake(conn)
	if err != nil {
		return true
	}
	if selected&(rdpProtoHybrid|rdpProtoHybridEx) != 0 {
		// CredSSP : premier jeton NTLM sans identifiants, le serveur répond
		// par son défi.
		token := ntlmNegotiate()
		tsRequest := der(0x30, append(
			der(0xa0, []byte{0x02, 0x01, 0x06}),
			der(0xa1, der(0x30, der(0x30, der(0xa0, der(0x04, token)))))...,
		))
		if send(tc, tsRequest, pr.opts.Timeout) == nil {
			resp := readSome(tc, pr.opts.Timeout, 4096)
			if info, ok := parseNTLMChallenge(resp); ok {
				pr.applyNTLM(info)
				if pr.p.Extra["ntlm.osName"] != "" {
					pr.p.Product = "Microsoft Remote Desktop"
				}
			}
		}
		pr.rdpNLARequired()
	}
	return true
}

// rdpNLARequired vérifie, sur une nouvelle connexion, si le serveur accepte
// encore une session sans NLA (TLS seul).
func (pr *prober) rdpNLARequired() {
	conn, err := pr.dial()
	if err != nil {
		return
	}
	defer conn.Close()
	kind, value, ok := pr.rdpNegotiate(conn, rdpProtoTLS)
	if !ok {
		return
	}
	switch {
	case kind == 0x03 && value == 5: // HYBRID_REQUIRED_BY_SERVER
		pr.set("rdp.nlaRequired", "true")
	case kind == 0x02:
		pr.set("rdp.nlaRequired", "false")
	}
}
