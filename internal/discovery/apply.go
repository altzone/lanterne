package discovery

import (
	"strings"

	"github.com/altzone/lanterne/internal/model"
)

// Fonctions de fusion utilisées par les Finding.Apply. Toutes sont
// idempotentes (appliquer deux fois la même observation ne change rien) et
// copient les tableaux et dictionnaires pour ne rien partager avec
// l'observation d'origine.

// setIfEmpty renseigne *dst seulement s'il est vide.
func setIfEmpty(dst *string, v string) {
	if *dst == "" && v != "" {
		*dst = v
	}
}

// setMAC pose la MAC seulement si la fiche n'en a pas.
func setMAC(d *model.Device, mac string) {
	if d.MAC == "" && mac != "" {
		d.MAC = mac
	}
}

// appendUnique ajoute les valeurs absentes (comparaison exacte), en ignorant
// les chaînes vides, dans la limite de max éléments (0 = sans limite).
func appendUnique(list []string, max int, values ...string) []string {
outer:
	for _, v := range values {
		if v == "" {
			continue
		}
		if max > 0 && len(list) >= max {
			break
		}
		for _, e := range list {
			if e == v {
				continue outer
			}
		}
		list = append(list, v)
	}
	return list
}

// addIPv6 ajoute une adresse IPv6 à la fiche (8 au plus).
func addIPv6(d *model.Device, ips ...string) {
	d.IPv6 = appendUnique(d.IPv6, 8, ips...)
}

func copyMap(m map[string]string) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func mergeMap(dst *map[string]string, src map[string]string) {
	if len(src) == 0 {
		return
	}
	if *dst == nil {
		*dst = make(map[string]string, len(src))
	}
	for k, v := range src {
		(*dst)[k] = v
	}
}

// upsertMDNS insère ou complète un service mDNS (clé : type + instance).
func upsertMDNS(d *model.Device, svc model.MDNSService) {
	for i := range d.MDNS {
		e := &d.MDNS[i]
		if e.Type == svc.Type && strings.EqualFold(e.Instance, svc.Instance) {
			if svc.Host != "" {
				e.Host = svc.Host
			}
			if svc.Port != 0 {
				e.Port = svc.Port
			}
			mergeMap(&e.TXT, svc.TXT)
			return
		}
	}
	svc.TXT = copyMap(svc.TXT)
	d.MDNS = append(d.MDNS, svc)
}

// upnpKey identifie un équipement UPnP : son UDN, sinon l'URL de description.
func upnpKey(u *model.UPnPDevice) string {
	if u.UDN != "" {
		return strings.ToLower(u.UDN)
	}
	if id := usnUUID(u.USN); id != "" {
		return id
	}
	return u.Location
}

// usnUUID extrait "uuid:xxxx" d'un USN ("uuid:xxxx::urn:...").
func usnUUID(usn string) string {
	usn = strings.ToLower(usn)
	if !strings.HasPrefix(usn, "uuid:") {
		return ""
	}
	if i := strings.Index(usn, "::"); i > 0 {
		usn = usn[:i]
	}
	return usn
}

// upsertUPnP insère ou complète un équipement UPnP.
func upsertUPnP(d *model.Device, dev model.UPnPDevice) {
	key := upnpKey(&dev)
	for i := range d.UPnP {
		e := &d.UPnP[i]
		if upnpKey(e) != key && (dev.Location == "" || e.Location != dev.Location) {
			continue
		}
		setNonEmpty(&e.Location, dev.Location)
		setNonEmpty(&e.Server, dev.Server)
		setIfEmpty(&e.USN, dev.USN)
		setNonEmpty(&e.DeviceType, dev.DeviceType)
		setNonEmpty(&e.FriendlyName, dev.FriendlyName)
		setNonEmpty(&e.Manufacturer, dev.Manufacturer)
		setNonEmpty(&e.ModelName, dev.ModelName)
		setNonEmpty(&e.ModelNumber, dev.ModelNumber)
		setNonEmpty(&e.ModelDescription, dev.ModelDescription)
		setNonEmpty(&e.SerialNumber, dev.SerialNumber)
		setNonEmpty(&e.UDN, dev.UDN)
		setNonEmpty(&e.PresentationURL, dev.PresentationURL)
		e.ST = appendUnique(e.ST, 40, dev.ST...)
		e.Services = appendUnique(e.Services, 40, dev.Services...)
		return
	}
	dev.ST = appendUnique(nil, 40, dev.ST...)
	dev.Services = appendUnique(nil, 40, dev.Services...)
	d.UPnP = append(d.UPnP, dev)
}

// setNonEmpty remplace *dst par v si v n'est pas vide.
func setNonEmpty(dst *string, v string) {
	if v != "" {
		*dst = v
	}
}

// upsertAnnouncement insère ou complète une annonce constructeur (une par
// protocole et par MAC).
func upsertAnnouncement(d *model.Device, vd model.VendorDiscovery) {
	for i := range d.Announcements {
		e := &d.Announcements[i]
		if e.Protocol != vd.Protocol {
			continue
		}
		if e.MAC != "" && vd.MAC != "" && e.MAC != vd.MAC {
			continue
		}
		setNonEmpty(&e.Name, vd.Name)
		setNonEmpty(&e.Model, vd.Model)
		setNonEmpty(&e.Platform, vd.Platform)
		setNonEmpty(&e.Version, vd.Version)
		setNonEmpty(&e.MAC, vd.MAC)
		e.Capabilities = appendUnique(e.Capabilities, 16, vd.Capabilities...)
		mergeMap(&e.Fields, vd.Fields)
		return
	}
	vd.Fields = copyMap(vd.Fields)
	vd.Capabilities = appendUnique(nil, 16, vd.Capabilities...)
	d.Announcements = append(d.Announcements, vd)
}

// neighborKey identifie un voisin : protocole + port local + identité.
func neighborKey(n *model.Neighbor) string {
	id := n.ChassisID
	if id == "" {
		id = n.MAC
	}
	if id == "" {
		id = n.SysName
	}
	return n.Protocol + "|" + n.LocalPort + "|" + strings.ToLower(id) + "|" + strings.ToLower(n.PortID)
}

// upsertNeighbor insère un voisin ou remplace l'entrée équivalente.
func upsertNeighbor(list *[]model.Neighbor, n model.Neighbor) {
	n.MgmtIPs = appendUnique(nil, 8, n.MgmtIPs...)
	n.Capabilities = appendUnique(nil, 16, n.Capabilities...)
	key := neighborKey(&n)
	for i := range *list {
		if neighborKey(&(*list)[i]) == key {
			(*list)[i] = n
			return
		}
	}
	*list = append(*list, n)
}

// mergeWSD insère ou complète les informations WS-Discovery.
func mergeWSD(d *model.Device, w model.WSDInfo) {
	if d.WSD == nil {
		d.WSD = &model.WSDInfo{}
	}
	e := d.WSD
	setNonEmpty(&e.EndpointRef, w.EndpointRef)
	e.Types = appendUnique(e.Types, 24, w.Types...)
	e.Scopes = appendUnique(e.Scopes, 40, w.Scopes...)
	e.XAddrs = appendUnique(e.XAddrs, 16, w.XAddrs...)
	setNonEmpty(&e.FriendlyName, w.FriendlyName)
	setNonEmpty(&e.Manufacturer, w.Manufacturer)
	setNonEmpty(&e.ModelName, w.ModelName)
	setNonEmpty(&e.Firmware, w.Firmware)
	setNonEmpty(&e.Serial, w.Serial)
	setNonEmpty(&e.Computer, w.Computer)
	setNonEmpty(&e.Workgroup, w.Workgroup)
}

// stripLocal retire le suffixe ".local" (et le point final) d'un nom mDNS.
func stripLocal(name string) string {
	name = strings.TrimSuffix(name, ".")
	if len(name) > 6 && strings.EqualFold(name[len(name)-6:], ".local") {
		name = name[:len(name)-6]
	}
	return name
}
