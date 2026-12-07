package shares

import (
	"errors"
	"io"
	"math/rand"
	"testing"

	"github.com/altzone/lanterne/internal/model"
)

type rpcEntry struct {
	name   string
	stype  uint32
	remark string
}

// buildShareEnumStub encode la réponse de NetrShareEnum au niveau 1.
func buildShareEnumStub(entries []rpcEntry, status uint32) []byte {
	var b []byte
	u32 := func(v uint32) { b = le.AppendUint32(b, v) }
	str := func(s string) {
		w := utf16Bytes(s + "\x00")
		u32(uint32(len(w) / 2))
		u32(0)
		u32(uint32(len(w) / 2))
		b = append(b, w...)
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
	}
	u32(1)
	u32(1)
	u32(0x00020000)
	u32(uint32(len(entries)))
	u32(0x00020004)
	u32(uint32(len(entries)))
	for i, e := range entries {
		u32(0x00020008 + uint32(8*i))
		u32(e.stype)
		u32(0x0002000c + uint32(8*i))
	}
	for _, e := range entries {
		str(e.name)
		str(e.remark)
	}
	u32(uint32(len(entries)))
	u32(0)
	u32(status)
	return b
}

var rpcSample = []rpcEntry{
	{"ADMIN$", 0x80000000, "Administration à distance"},
	{"C$", 0x80000000, "Partage par défaut"},
	{"Documents", 0, "Dossier de l'équipe"},
	{"IPC$", 0x80000003, "IPC distant"},
	{"Imprimante laser", 1, "Bureau 2"},
	{"Photos été", 0, ""},
}

func checkSample(t *testing.T, list []model.Share) {
	t.Helper()
	if len(list) != len(rpcSample) {
		t.Fatalf("%d partages ; attendu %d : %+v", len(list), len(rpcSample), list)
	}
	want := []model.Share{
		{Protocol: "smb", Name: "ADMIN$", Kind: "disk", Comment: "Administration à distance", Hidden: true},
		{Protocol: "smb", Name: "C$", Kind: "disk", Comment: "Partage par défaut", Hidden: true},
		{Protocol: "smb", Name: "Documents", Kind: "disk", Comment: "Dossier de l'équipe"},
		{Protocol: "smb", Name: "IPC$", Kind: "ipc", Comment: "IPC distant", Hidden: true},
		{Protocol: "smb", Name: "Imprimante laser", Kind: "printer", Comment: "Bureau 2"},
		{Protocol: "smb", Name: "Photos été", Kind: "disk"},
	}
	for i := range want {
		if list[i] != want[i] {
			t.Errorf("partage %d = %+v ; attendu %+v", i, list[i], want[i])
		}
	}
}

func TestParseShareEnum(t *testing.T) {
	list, err := parseShareEnum(buildShareEnumStub(rpcSample, 0))
	if err != nil {
		t.Fatal(err)
	}
	checkSample(t, list)

	// Liste partielle (ERROR_MORE_DATA) : ce qui est arrivé est gardé.
	if list, err := parseShareEnum(buildShareEnumStub(rpcSample, 234)); err != nil || len(list) != len(rpcSample) {
		t.Errorf("liste partielle : %d partages, %v", len(list), err)
	}
	// Liste vide.
	if list, err := parseShareEnum(buildShareEnumStub(nil, 0)); err != nil || len(list) != 0 {
		t.Errorf("liste vide : %+v, %v", list, err)
	}
	// Refus du service.
	if _, err := parseShareEnum(buildShareEnumStub(nil, 5)); !errors.Is(err, errRPCAccessDenied) {
		t.Errorf("refus : %v", err)
	}
	if _, err := parseShareEnum(buildShareEnumStub(nil, 1722)); err == nil || classifySMB(err, "") != "smb: error: srvsvc win32 1722" {
		t.Errorf("autre erreur : %v", err)
	}
}

// Réponses tronquées ou hostiles : jamais de panique, jamais d'allocation
// démesurée.
func TestParseShareEnumHostile(t *testing.T) {
	valid := buildShareEnumStub(rpcSample, 0)
	for n := 0; n < len(valid); n++ {
		parseShareEnum(valid[:n])
	}

	huge := append([]byte(nil), valid...)
	le.PutUint32(huge[12:], 0xFFFFFFFF) // nombre d'entrées
	le.PutUint32(huge[20:], 0xFFFFFFFF) // taille du tableau
	if _, err := parseShareEnum(huge); err == nil {
		t.Error("nombre d'entrées démesuré accepté")
	}

	// Compteur supérieur à la taille annoncée du tableau.
	short := append([]byte(nil), valid...)
	le.PutUint32(short[20:], 1)
	if _, err := parseShareEnum(short); err == nil {
		t.Error("compteur incohérent accepté")
	}

	// Longueur de chaîne démesurée dans la première chaîne.
	firstString := 24 + 12*len(rpcSample)
	long := append([]byte(nil), valid...)
	le.PutUint32(long[firstString+8:], 0x7FFFFFFF)
	if _, err := parseShareEnum(long); err == nil {
		t.Error("chaîne démesurée acceptée")
	}

	// Mauvais niveau.
	level := append([]byte(nil), valid...)
	le.PutUint32(level[0:], 2)
	if _, err := parseShareEnum(level); err == nil {
		t.Error("niveau inattendu accepté")
	}

	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 3000; i++ {
		mutated := append([]byte(nil), valid...)
		for k := 0; k < 1+rng.Intn(6); k++ {
			mutated[rng.Intn(len(mutated))] = byte(rng.Intn(256))
		}
		list, _ := parseShareEnum(mutated[:rng.Intn(len(mutated)+1)])
		if len(list) > rpcMaxEntries {
			t.Fatalf("%d partages acceptés", len(list))
		}
	}
	for i := 0; i < 2000; i++ {
		junk := make([]byte, rng.Intn(400))
		rng.Read(junk)
		parseShareEnum(junk)
	}
}

// fakePipe imite le tube srvsvc : il répond à la liaison puis à l'appel, en
// découpant la réponse en fragments et les lectures en morceaux.
type fakePipe struct {
	stub     []byte // charge de la réponse
	fragSize int    // octets de charge par fragment (0 : un seul fragment)
	chunk    int    // octets rendus par lecture (0 : un fragment entier)
	fault    uint32 // si non nul, erreur RPC au lieu de la réponse
	nak      bool   // refuse la liaison

	queue  [][]byte
	writes int
}

func (p *fakePipe) Write(b []byte) (int, error) {
	p.writes++
	if len(b) < 24 {
		return 0, io.ErrShortWrite
	}
	callID := le.Uint32(b[12:])
	pdu := func(ptype, flags byte, body []byte) []byte {
		out := make([]byte, 16, 16+len(body))
		out[0], out[2], out[3], out[4] = 5, ptype, flags, 0x10
		le.PutUint16(out[8:], uint16(16+len(body)))
		le.PutUint32(out[12:], callID)
		return append(out, body...)
	}
	switch b[2] {
	case rpcBind:
		if p.nak {
			p.queue = append(p.queue, pdu(13, 3, make([]byte, 8)))
			break
		}
		p.queue = append(p.queue, pdu(rpcBindAck, 3, make([]byte, 52)))
	case rpcRequest:
		if p.fault != 0 {
			body := make([]byte, 16)
			le.PutUint32(body[8:], p.fault)
			p.queue = append(p.queue, pdu(rpcFault, 3, body))
			break
		}
		size := p.fragSize
		if size <= 0 {
			size = len(p.stub) + 1
		}
		for off := 0; ; off += size {
			end := off + size
			flags := byte(0)
			if off == 0 {
				flags |= rpcFirstFrag
			}
			if end >= len(p.stub) {
				end = len(p.stub)
				flags |= rpcLastFrag
			}
			body := make([]byte, 8, 8+end-off)
			le.PutUint32(body, uint32(len(p.stub)-off))
			p.queue = append(p.queue, pdu(rpcResponse, flags, append(body, p.stub[off:end]...)))
			if flags&rpcLastFrag != 0 {
				break
			}
		}
	}
	return len(b), nil
}

func (p *fakePipe) Read(b []byte) (int, error) {
	if len(p.queue) == 0 {
		return 0, io.EOF
	}
	n := len(p.queue[0])
	if p.chunk > 0 && n > p.chunk {
		n = p.chunk
	}
	n = copy(b, p.queue[0][:n])
	p.queue[0] = p.queue[0][n:]
	if len(p.queue[0]) == 0 {
		p.queue = p.queue[1:]
	}
	return n, nil
}

func TestNetShareEnumPipe(t *testing.T) {
	stub := buildShareEnumStub(rpcSample, 0)
	for _, p := range []*fakePipe{
		{stub: stub},
		{stub: stub, fragSize: 64},
		{stub: stub, fragSize: 7, chunk: 5},
		{stub: stub, chunk: 1},
	} {
		list, err := netShareEnum(p, `\\192.168.1.10`)
		if err != nil {
			t.Fatalf("fragments de %d, lectures de %d : %v", p.fragSize, p.chunk, err)
		}
		checkSample(t, list)
		if p.writes != 2 {
			t.Errorf("%d écritures sur le tube ; attendu la liaison et l'appel", p.writes)
		}
	}

	if _, err := netShareEnum(&fakePipe{fault: 5}, `\\h`); !errors.Is(err, errRPCAccessDenied) {
		t.Errorf("erreur RPC d'accès : %v", err)
	}
	if _, err := netShareEnum(&fakePipe{fault: 0x1C010002}, `\\h`); err == nil || classifySMB(err, "") != "smb: error: rpc fault 0x1C010002" {
		t.Errorf("autre erreur RPC : %v", err)
	}
	if _, err := netShareEnum(&fakePipe{nak: true}, `\\h`); err == nil {
		t.Error("liaison refusée acceptée")
	}
	// Tube qui se ferme au milieu de la réponse.
	cut := &fakePipe{stub: stub, fragSize: 64}
	cut.Write(rpcBindPDU(1))
	cut.Write(rpcShareEnumPDU(1, `\\h`))
	cut.queue = cut.queue[:3]
	cut.queue[2] = cut.queue[2][:20]
	if _, err := readAll(cut); err == nil {
		t.Error("réponse coupée acceptée")
	}
}

// readAll rejoue la lecture d'une réponse sur un tube déjà alimenté.
func readAll(p *fakePipe) ([]byte, error) {
	buf := make([]byte, 4096)
	var all []byte
	for {
		pdu, err := readPDU(p, buf)
		if err != nil {
			return nil, err
		}
		all = append(all, pdu...)
		if pdu[2] == rpcResponse && pdu[3]&rpcLastFrag != 0 {
			return all, nil
		}
	}
}

// En-têtes de fragment hostiles : refusés sans boucle ni panique.
func TestReadPDUHostile(t *testing.T) {
	buf := make([]byte, 4096)
	cases := map[string][]byte{
		"vide":             nil,
		"court":            {5, 0, 2, 3},
		"mauvaise version": {4, 0, 2, 3, 0x10, 0, 0, 0, 24, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"gros-boutiste":    {5, 0, 2, 3, 0x00, 0, 0, 0, 0, 24, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"longueur nulle":   {5, 0, 2, 3, 0x10, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0},
		"longueur géante":  {5, 0, 2, 3, 0x10, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0, 1, 2, 3, 4},
	}
	for name, data := range cases {
		p := &fakePipe{}
		if data != nil {
			p.queue = [][]byte{data}
		}
		if _, err := readPDU(p, buf); err == nil {
			t.Errorf("%s : fragment accepté", name)
		}
	}
	// Lectures vides à répétition : abandon.
	if _, err := readPDU(emptyReader{}, buf); err == nil {
		t.Error("lectures vides acceptées")
	}
}

type emptyReader struct{}

func (emptyReader) Read([]byte) (int, error) { return 0, nil }
