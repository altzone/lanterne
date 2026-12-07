package engine

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/igd"
	"github.com/altzone/lanterne/internal/model"
	"github.com/altzone/lanterne/internal/shares"
)

// scanShares énumère les partages de fichiers d'un hôte dont les ports SMB
// (445) ou AFP (548) sont ouverts.
func (e *Engine) scanShares(ctx context.Context, sc *scan, key, ip string, open []int) {
	has := func(port int) bool {
		for _, p := range open {
			if p == port {
				return true
			}
		}
		return false
	}
	smb, afp := has(445), has(548)
	if !smb && !afp {
		return
	}
	s := sc.settings.Shares
	opts := shares.Options{
		Domain: s.Domain, User: s.User, Password: s.Password,
		UseSession: s.UseSession, TryGuest: s.TryGuest, TestAccess: s.TestAccess,
		Gate: sc.accountGate,
	}
	var res *model.ShareScan
	var smbName, afpName string
	if smb {
		if r, _ := shares.SMB(ctx, ip, opts); r != nil {
			smbName = r.Server
			res = shares.Merge(res, r)
		}
	}
	if afp && ctx.Err() == nil {
		if r, _ := shares.AFP(ctx, ip, opts); r != nil {
			afpName = r.Server
			res = shares.Merge(res, r)
		}
	}
	if res == nil {
		return
	}
	e.update(sc, key, func(d *model.Device) {
		// Les disques annoncés en mDNS complètent la liste lue sur l'hôte.
		res = shares.Merge(res, announcedShares(d))
		d.Shares = res
		d.AddName("smb", smbName)
		d.AddName("afp", afpName)
	})
}

// announcedShares retourne les partages que l'appareil annonce en mDNS.
func announcedShares(d *model.Device) *model.ShareScan {
	list := shares.FromMDNS(d.MDNS)
	if len(list) == 0 {
		return nil
	}
	return &model.ShareScan{Shares: list, Auth: model.ShareAuthAnnounced, CollectedAt: time.Now()}
}

// isGatewayCandidate indique si l'appareil peut exposer des réglages de
// passerelle : passerelle par défaut, ou équipement UPnP de type IGD.
func isGatewayCandidate(d *model.Device) bool {
	if d.IsGateway {
		return true
	}
	for _, u := range d.UPnP {
		if strings.Contains(u.DeviceType, "InternetGatewayDevice") {
			return true
		}
		for _, st := range u.ST {
			if strings.Contains(st, "InternetGatewayDevice") || strings.Contains(st, "WANIPConnection") || strings.Contains(st, "WANPPPConnection") {
				return true
			}
		}
	}
	return false
}

// readGateway lit ce qu'une passerelle expose en UPnP IGD et en NAT-PMP.
func (e *Engine) readGateway(ctx context.Context, sc *scan, key, ip string) {
	e.mu.Lock()
	d := e.devices[key]
	var locations []string
	candidate, isDefault := false, false
	if d != nil {
		candidate, isDefault = isGatewayCandidate(d), d.IsGateway
		for _, u := range d.UPnP {
			if u.Location != "" {
				locations = append(locations, u.Location)
			}
		}
	}
	e.mu.Unlock()
	if !candidate {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// Sans annonce SSDP reçue (pare-feu, multicast filtré), on interroge la
	// passerelle directement.
	if len(locations) == 0 {
		locations = igd.Locate(ctx, ip, 1500*time.Millisecond)
	}
	var info *model.GatewayInfo
	if len(locations) > 0 {
		info, _ = igd.Read(ctx, ip, locations, igd.Options{})
	}
	if isDefault && ctx.Err() == nil {
		if pmp := igd.NATPMP(ctx, ip, 1200*time.Millisecond); pmp != nil {
			if info == nil {
				info = &model.GatewayInfo{Source: "nat-pmp", CollectedAt: time.Now()}
			} else {
				info.Source = "upnp+nat-pmp"
			}
			info.NATPMP = pmp
			if info.ExternalIP == "" {
				info.ExternalIP = pmp.ExternalIP
			}
		}
	}
	if info == nil {
		return
	}
	e.update(sc, key, func(d *model.Device) {
		d.Gateway = info
		if strings.Contains(info.Source, "upnp") {
			d.AddSource("igd")
		}
		if info.NATPMP != nil {
			d.AddSource("nat-pmp")
		}
	})
}

// extras complète les fiches une fois toutes les annonces reçues : partages
// annoncés en mDNS et passerelles identifiées tardivement par SSDP.
func (e *Engine) extras(sc *scan) {
	type job struct{ key, ip string }
	var gateways []job
	e.mu.Lock()
	for key, d := range e.devices {
		if d.Status == model.StatusGone || !d.Online {
			continue
		}
		if sc.settings.Shares.Enabled {
			if ann := announcedShares(d); ann != nil {
				d.Shares = shares.Merge(d.Shares, ann)
				e.dirty[key] = struct{}{}
			}
		}
		if sc.settings.Discovery.Gateway && d.Gateway == nil && isGatewayCandidate(d) {
			gateways = append(gateways, job{key, d.IP})
		}
	}
	e.mu.Unlock()

	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	for _, g := range gateways {
		wg.Add(1)
		go func(g job) {
			defer crashlog.Recover("engine.extras")
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-sc.ctx.Done():
				return
			}
			e.readGateway(sc.ctx, sc, g.key, g.ip)
		}(g)
	}
	wg.Wait()
}
