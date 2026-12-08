// Package snmp interroge les agents SNMP (v1, v2c, v3) : identité,
// interfaces, imprimante, onduleur, et tables de topologie.
package snmp

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/gosnmp/gosnmp"

	"github.com/altzone/lanterne/internal/crashlog"
	"github.com/altzone/lanterne/internal/model"
)

// Valeurs par défaut de Config.
const (
	DefaultPort    = 161
	DefaultTimeout = 1500 * time.Millisecond
	DefaultRetries = 1
)

// Config porte les identifiants et les réglages réseau.
type Config struct {
	// Port UDP de l'agent ; 161 par défaut.
	Port int
	// Communities : communautés v1/v2c à essayer, par ordre de préférence.
	// Si Communities et V3 sont vides, "public" est essayée.
	Communities []string
	// V3 : identifiants SNMPv3 à essayer après les communautés.
	V3 []model.SNMPv3Cred
	// Timeout : délai d'attente d'une réponse (1,5 s par défaut). C'est aussi
	// la durée totale de la phase de détection : un hôte sans agent coûte au
	// plus un Timeout, chaque requête de détection étant émise deux fois dans
	// cette fenêtre.
	Timeout time.Duration
	// Retries : réémissions par requête une fois l'agent détecté.
	// 0 = valeur par défaut (1) ; négatif = aucune réémission.
	Retries int
}

// normalized applique les valeurs par défaut et les bornes.
func (c Config) normalized() Config {
	if c.Port <= 0 || c.Port > 65535 {
		c.Port = DefaultPort
	}
	switch {
	case c.Timeout <= 0:
		c.Timeout = DefaultTimeout
	case c.Timeout < 200*time.Millisecond:
		c.Timeout = 200 * time.Millisecond
	case c.Timeout > 30*time.Second:
		c.Timeout = 30 * time.Second
	}
	switch {
	case c.Retries == 0:
		c.Retries = DefaultRetries
	case c.Retries < 0:
		c.Retries = 0
	case c.Retries > 5:
		c.Retries = 5
	}
	c.Communities = cleanCommunities(c.Communities)
	if len(c.Communities) == 0 && len(c.V3) == 0 {
		c.Communities = []string{"public"}
	}
	return c
}

// Depth règle la quantité d'information collectée par Probe.
type Depth int

const (
	DepthIdentity Depth = iota // groupe system + modèle/série
	DepthFull                  // + interfaces, imprimante, onduleur, ressources
)

// collector accumule les informations lues sur une session.
type collector struct {
	s    *session
	info *model.SNMPInfo
}

// note enregistre un échec partiel (non bloquant) de la collecte.
func (c *collector) note(section string, err error) {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return
	}
	c.info.Errors = append(c.info.Errors, section+": "+err.Error())
}

// Probe essaie chaque identifiant jusqu'à obtenir une réponse, puis collecte
// l'identité de l'équipement et, avec DepthFull, ses interfaces et ses
// ressources. Retourne (nil, nil) si aucun agent ne répond.
//
// Si ctx est annulé en cours de collecte, les informations déjà lues sont
// retournées avec l'erreur du contexte. Les échecs partiels (une table qui ne
// répond pas) sont consignés dans SNMPInfo.Errors et ne font pas échouer
// l'appel.
func Probe(ctx context.Context, ip string, cfg Config, depth Depth) (info *model.SNMPInfo, err error) {
	defer func() {
		if r := recover(); r != nil {
			crashlog.Report("SNMP", fmt.Sprintf("panique : %v", r), string(debug.Stack()))
			err = fmt.Errorf("snmp: erreur interne sur %s: %v", ip, r)
		}
	}()
	cfg = cfg.normalized()

	cred := detect(ctx, ip, cfg)
	if cred == nil {
		return nil, ctx.Err()
	}
	s, err := openSession(ctx, ip, cfg.Port, *cred, cfg.Timeout, cfg.Retries)
	if err != nil {
		return nil, err
	}
	defer s.close()

	info = &model.SNMPInfo{
		Version:     cred.versionString(),
		Port:        cfg.Port,
		CollectedAt: time.Now(),
	}
	if cred.version == gosnmp.Version3 {
		info.V3User = cred.v3.User
	} else {
		info.Community = cred.community
	}

	c := &collector{s: s, info: info}
	c.note("system", c.identity())
	if depth >= DepthFull {
		steps := []struct {
			name string
			run  func() error
		}{
			{"interfaces", c.interfaces},
			{"printer", c.printer},
			{"ups", c.ups},
			{"host", c.host},
			{"routing", c.routing},
		}
		for _, st := range steps {
			if !s.usable() {
				break
			}
			c.note(st.name, st.run())
		}
	}
	if err := ctx.Err(); err != nil {
		return info, err
	}
	return info, nil
}

// credentialFor retrouve l'identifiant qui avait fonctionné pour info.
func credentialFor(cfg Config, info *model.SNMPInfo) (credential, error) {
	switch info.Version {
	case "3":
		for i := range cfg.V3 {
			if cfg.V3[i].User == info.V3User {
				v3 := cfg.V3[i]
				return credential{version: gosnmp.Version3, v3: &v3}, nil
			}
		}
		return credential{}, fmt.Errorf("snmp: identifiant v3 %q absent de la configuration", info.V3User)
	case "1":
		return credential{version: gosnmp.Version1, community: info.Community}, nil
	case "2c", "2":
		return credential{version: gosnmp.Version2c, community: info.Community}, nil
	}
	return credential{}, fmt.Errorf("snmp: version %q inconnue", info.Version)
}

// Topology lit les tables ARP, de commutation et de voisinage avec
// l'identifiant qui a fonctionné pour info (retourné par Probe). info n'est
// pas modifié. Les tables absentes ne sont pas des erreurs ; les tables qui
// échouent sont listées dans SNMPTopology.Errors. Une erreur n'est retournée
// que si l'agent est injoignable ou si ctx est annulé (le résultat partiel
// est alors fourni).
func Topology(ctx context.Context, ip string, cfg Config, info *model.SNMPInfo) (topo *model.SNMPTopology, err error) {
	defer func() {
		if r := recover(); r != nil {
			crashlog.Report("SNMP", fmt.Sprintf("panique : %v", r), string(debug.Stack()))
			err = fmt.Errorf("snmp: erreur interne sur %s: %v", ip, r)
		}
	}()
	if info == nil {
		return nil, errors.New("snmp: Topology exige le résultat de Probe")
	}
	cfg = cfg.normalized()
	if info.Port > 0 && info.Port <= 65535 {
		cfg.Port = info.Port
	}
	cred, err := credentialFor(cfg, info)
	if err != nil {
		return nil, err
	}
	s, err := openSession(ctx, ip, cfg.Port, cred, cfg.Timeout, cfg.Retries)
	if err != nil {
		return nil, err
	}
	defer s.close()

	tc := &topoCollector{
		s:    s,
		ctx:  ctx,
		ip:   ip,
		cfg:  cfg,
		info: info,
		topo: &model.SNMPTopology{CollectedAt: time.Now()},
	}
	tc.run()
	if err := ctx.Err(); err != nil {
		return tc.topo, err
	}
	if s.dead && tc.empty() {
		return tc.topo, errAgentGone
	}
	return tc.topo, nil
}
