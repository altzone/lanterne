package discovery

import (
	"context"
	"encoding/binary"
	"testing"
)

// nbstatReply construit une réponse d'état de nœud.
func nbstatReply(txid uint16, names []struct {
	name   string
	suffix byte
	group  bool
}, mac []byte) []byte {
	out := binary.BigEndian.AppendUint16(nil, txid)
	out = append(out, 0x84, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00)
	out = append(out, 0x20, 'C', 'K')
	for i := 0; i < 30; i++ {
		out = append(out, 'A')
	}
	out = append(out, 0x00, 0x00, 0x21, 0x00, 0x01, 0, 0, 0, 0)
	rdata := []byte{byte(len(names))}
	for _, n := range names {
		field := make([]byte, 15)
		for i := range field {
			field[i] = ' '
		}
		copy(field, n.name)
		rdata = append(rdata, field...)
		rdata = append(rdata, n.suffix)
		flags := uint16(0x0400)
		if n.group {
			flags |= 0x8000
		}
		rdata = binary.BigEndian.AppendUint16(rdata, flags)
	}
	rdata = append(rdata, mac...)
	rdata = append(rdata, make([]byte, 40)...) // statistiques
	out = binary.BigEndian.AppendUint16(out, uint16(len(rdata)))
	return append(out, rdata...)
}

var nbNames = []struct {
	name   string
	suffix byte
	group  bool
}{
	{"SRV-FICHIERS", 0x00, false},
	{"ENTREPRISE", 0x00, true},
	{"SRV-FICHIERS", 0x20, false},
	{"ENTREPRISE", 0x1c, true},
	{"\x01\x02__MSBROWSE__\x02", 0x01, true},
}

func TestNBSTATParse(t *testing.T) {
	pkt := nbstatReply(0x1234, nbNames, []byte{0x00, 0x15, 0x5d, 0x01, 0x02, 0x03})
	info, ok := parseNBSTAT(pkt, 0x1234)
	if !ok {
		t.Fatal("réponse non reconnue")
	}
	if info.Name != "SRV-FICHIERS" || info.Workgroup != "ENTREPRISE" || info.MAC != "00:15:5D:01:02:03" {
		t.Errorf("identité incorrecte : %+v", info)
	}
	if !info.FileServer || !info.DomainController || !info.MasterBrowser {
		t.Errorf("rôles incorrects : %+v", info)
	}
	if len(info.Names) != 5 || info.Names[1].Suffix != 0 || !info.Names[1].Group {
		t.Errorf("table de noms incorrecte : %+v", info.Names)
	}
	if _, ok := parseNBSTAT(pkt, 0x9999); ok {
		t.Error("un identifiant de transaction différent doit être rejeté")
	}
	// Samba : MAC nulle, à ne pas reprendre.
	info, ok = parseNBSTAT(nbstatReply(1, nbNames[:1], make([]byte, 6)), 1)
	if !ok || info.MAC != "" {
		t.Errorf("MAC nulle mal gérée : %+v %v", info, ok)
	}
}

func TestNetBIOSProbeHost(t *testing.T) {
	quiet(t)
	old := netbiosPort
	netbiosPort = fakeUDP(t, func(req []byte) [][]byte {
		if len(req) < 50 || req[len(req)-3] != 0x21 {
			return nil
		}
		return [][]byte{nbstatReply(binary.BigEndian.Uint16(req[0:2]), nbNames, []byte{0xaa, 0xbb, 0xcc, 0x00, 0x11, 0x22})}
	}).Port
	t.Cleanup(func() { netbiosPort = old })

	fs := ProbeHost(context.Background(), "127.0.0.1", testOptions(t, "netbios"))
	if len(fs) != 1 {
		t.Fatalf("une observation attendue, obtenu %d", len(fs))
	}
	f := fs[0]
	if f.Protocol != "netbios" || f.IP != "127.0.0.1" || f.MAC != "AA:BB:CC:00:11:22" || f.Time.IsZero() {
		t.Errorf("observation incorrecte : %+v", f)
	}
	d := (&collector{fs: fs}).device("")
	if d.NetBIOS == nil || d.NetBIOS.Name != "SRV-FICHIERS" || d.MAC != "AA:BB:CC:00:11:22" || !hasName(d, "netbios", "SRV-FICHIERS") {
		t.Errorf("fiche incorrecte : %+v", d)
	}
	// La MAC déjà connue de la fiche n'est pas écrasée.
	d.MAC = "11:11:11:11:11:11"
	f.Apply(d)
	if d.MAC != "11:11:11:11:11:11" {
		t.Errorf("la MAC existante a été écrasée : %s", d.MAC)
	}
	if got := ProbeHost(context.Background(), "pas-une-ip", testOptions(t)); got != nil {
		t.Errorf("une cible invalide ne doit rien produire")
	}
}
