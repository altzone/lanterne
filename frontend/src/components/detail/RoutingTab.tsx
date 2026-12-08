// Onglet Routage : passerelles redondantes, OSPF, BGP et table de routage,
// tels que le routeur les donne en SNMP. Lecture seule.
import { useState } from "react";
import { code, fmtNumber, fmtUptime, t } from "../../i18n";
import type { BGPInfo, Device, FHRPGroup, OSPFInfo, SNMPRoute } from "../../types";
import { Badge, Empty, KV, Section } from "../ui";

type Tone = "neutral" | "ok" | "warn" | "info";

// Les états sont les termes des protocoles : on ne les traduit pas, on les colore.
function fhrpTone(state?: string): Tone {
  if (state === "Master" || state === "Active") return "ok";
  if (state === "Backup" || state === "Standby") return "info";
  return state ? "warn" : "neutral";
}

function ospfTone(state?: string): Tone {
  if (state === "Full") return "ok";
  if (state === "2-Way") return "neutral";
  if (state === "ExStart" || state === "Exchange" || state === "Loading") return "info";
  return "warn";
}

function Redundancy({ list }: { list: FHRPGroup[] }) {
  return (
    <Section title={t("routing.fhrp")} aside={<span className="dim">{t("routing.fhrp.count", { n: list.length })}</span>}>
      <ul className="fhrp">
        {list.map((g) => (
          <li key={`${g.protocol}-${g.ifIndex ?? 0}-${g.group}`}>
            <div className="fhrp-head">
              <Badge tone="accent">{g.protocol}</Badge>
              <strong>{t("routing.group", { n: g.group })}</strong>
              {g.ifName && <span className="dim truncate">{g.ifName}</span>}
              {g.state && <Badge tone={fhrpTone(g.state)}>{g.state}</Badge>}
            </div>
            <dl className="kvs kvs-tight">
              <KV label={t("routing.vip")} mono copy={(g.virtualIps ?? [])[0]}>{(g.virtualIps ?? []).join(", ")}</KV>
              <KV label={t("routing.vmac")} mono>{g.virtualMac}</KV>
              <KV label={t("routing.priority")}>
                {g.priority ? `${g.priority}${g.preempt ? ` · ${t("routing.preempt")}` : ""}` : ""}
              </KV>
              <KV label={t("routing.master")} mono>{g.masterIp}</KV>
              <KV label={t("routing.standby")} mono>{g.standbyIp}</KV>
              <KV label={t("routing.since")}>{g.uptimeSeconds ? fmtUptime(g.uptimeSeconds) : ""}</KV>
            </dl>
          </li>
        ))}
      </ul>
    </Section>
  );
}

function OSPF({ o }: { o: OSPFInfo }) {
  const roles = [o.areaBorder && t("routing.ospf.abr"), o.asBorder && t("routing.ospf.asbr")].filter(Boolean).join(" · ");
  const areas = (o.areas ?? []).map((a) => (a.kind && a.kind !== "normal" ? `${a.id} (${a.kind})` : a.id)).join(", ");
  const neighbors = o.neighbors ?? [];
  const interfaces = o.interfaces ?? [];
  const full = neighbors.filter((n) => n.state === "Full" || n.state === "2-Way").length;
  return (
    <Section
      title="OSPF"
      aside={neighbors.length > 0 ? <span className="dim">{t("routing.ospf.count", { up: full, n: neighbors.length })}</span> : undefined}
    >
      <dl className="kvs">
        <KV label={t("routing.routerid")} mono>{o.routerId}</KV>
        <KV label={t("routing.role")}>{roles}</KV>
        <KV label={t("routing.ospf.areas")} mono>{areas}</KV>
        <KV label={t("routing.status")}>{o.enabled === false ? t("routing.disabled") : ""}</KV>
      </dl>

      {neighbors.length > 0 && (
        <div className="mini-table route-table">
          <div className="mini-head rt-ospf-nbr">
            <span>{t("routing.ospf.neighbor")}</span>
            <span>{t("routing.address")}</span>
            <span>{t("routing.state")}</span>
          </div>
          {neighbors.map((n) => (
            <div key={n.ip} className="mini-row rt-ospf-nbr" title={n.events ? t("routing.ospf.events", { n: fmtNumber(n.events) }) : undefined}>
              <span className="mono truncate">{n.routerId || "—"}</span>
              <span className="mono dim truncate">{n.ip}</span>
              <span><Badge tone={ospfTone(n.state)}>{n.state || "?"}</Badge></span>
            </div>
          ))}
        </div>
      )}

      {interfaces.length > 0 && (
        <div className="mini-table route-table">
          <div className="mini-head rt-ospf-if">
            <span>{t("snmp.if.name")}</span>
            <span>{t("routing.ospf.area")}</span>
            <span>{t("routing.state")}</span>
            <span className="right">{t("routing.cost")}</span>
          </div>
          {interfaces.map((i) => (
            <div
              key={`${i.ip}-${i.ifIndex ?? 0}`}
              className="mini-row rt-ospf-if"
              title={[
                i.kind,
                i.helloSeconds ? `hello ${i.helloSeconds} s · dead ${i.deadSeconds ?? "?"} s` : "",
                i.designatedIp ? `DR ${i.designatedIp}` : "",
                i.backupIp ? `BDR ${i.backupIp}` : "",
              ].filter(Boolean).join(" · ")}
            >
              <span className="mono truncate">{i.ip}</span>
              <span className="mono dim truncate">{i.area || "—"}</span>
              <span className="truncate">{i.adminDisabled ? t("routing.disabled") : i.state || "—"}</span>
              <span className="right mono">{i.cost || "—"}</span>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

function BGP({ b }: { b: BGPInfo }) {
  const peers = b.peers ?? [];
  const up = peers.filter((p) => p.state === "Established").length;
  return (
    <Section
      title="BGP"
      aside={peers.length > 0 ? <span className="dim">{t("routing.bgp.count", { up, n: peers.length })}</span> : undefined}
    >
      <dl className="kvs">
        <KV label={t("routing.bgp.localas")} mono>{b.localAs ? `AS${b.localAs}` : ""}</KV>
        <KV label={t("routing.routerid")} mono>{b.routerId}</KV>
      </dl>
      {peers.length > 0 && (
        <div className="mini-table route-table">
          <div className="mini-head rt-bgp">
            <span>{t("routing.bgp.peer")}</span>
            <span>AS</span>
            <span>{t("routing.state")}</span>
            <span className="right">{t("routing.since")}</span>
          </div>
          {peers.map((p) => (
            <div
              key={p.ip}
              className="mini-row rt-bgp"
              title={[
                p.routerId ? `${t("routing.routerid")} ${p.routerId}` : "",
                p.localIp ? `${t("routing.bgp.local")} ${p.localIp}` : "",
                p.inUpdates || p.outUpdates ? t("routing.bgp.updates", { rx: fmtNumber(p.inUpdates ?? 0), tx: fmtNumber(p.outUpdates ?? 0) }) : "",
              ].filter(Boolean).join(" · ")}
            >
              <span className="mono truncate">{p.ip}</span>
              <span className="mono dim truncate">{p.remoteAs || "—"}</span>
              <span>
                {p.adminDown ? (
                  <Badge>{t("routing.disabled")}</Badge>
                ) : (
                  <Badge tone={p.state === "Established" ? "ok" : "warn"}>{p.state || "?"}</Badge>
                )}
              </span>
              <span className="right dim">{p.state === "Established" && p.establishedSeconds ? fmtUptime(p.establishedSeconds) : "—"}</span>
            </div>
          ))}
        </div>
      )}
    </Section>
  );
}

const ROUTES_SHOWN = 12;

function Routes({ list, truncated }: { list: SNMPRoute[]; truncated?: boolean }) {
  const [all, setAll] = useState(false);
  const shown = all ? list : list.slice(0, ROUTES_SHOWN);
  return (
    <Section title={t("routing.routes")} aside={<span className="dim">{t("routing.routes.count", { n: list.length })}</span>}>
      <div className="mini-table route-table">
        <div className="mini-head rt-routes">
          <span>{t("routing.dest")}</span>
          <span>{t("routing.nexthop")}</span>
          <span>{t("snmp.if.name")}</span>
          <span className="right">{t("routing.origin")}</span>
        </div>
        {shown.map((r, i) => {
          const special = r.kind === "reject" || r.kind === "blackhole";
          return (
            <div
              key={`${r.dest}-${r.nextHop ?? ""}-${i}`}
              className="mini-row rt-routes"
              title={[
                r.dest,
                r.metric ? `${t("routing.metric")} ${r.metric}` : "",
                r.ageSeconds ? `${t("routing.since")} ${fmtUptime(r.ageSeconds)}` : "",
              ].filter(Boolean).join(" · ")}
            >
              <span className="mono truncate">{r.dest}</span>
              <span className={`truncate ${r.nextHop ? "mono" : "dim"}`}>
                {r.nextHop || (special ? code("route.kind", r.kind) : t("routing.direct"))}
              </span>
              <span className="dim truncate">{r.ifName || (r.ifIndex ? `#${r.ifIndex}` : "—")}</span>
              <span className="right truncate">{code("route.proto", r.proto) || "—"}</span>
            </div>
          );
        })}
      </div>
      {!all && shown.length < list.length && (
        <button type="button" className="link" onClick={() => setAll(true)}>
          {t("routing.routes.showall", { n: list.length })}
        </button>
      )}
      {truncated && <p className="dim small route-note">{t("routing.routes.truncated", { n: list.length })}</p>}
    </Section>
  );
}

export function RoutingTab({ d }: { d: Device }) {
  const r = d.snmp?.routing;
  if (!r) return <Empty title={t("routing.none")} />;
  return (
    <>
      {(r.redundancy ?? []).length > 0 && <Redundancy list={r.redundancy!} />}
      {r.ospf && <OSPF o={r.ospf} />}
      {r.bgp && <BGP b={r.bgp} />}
      {(r.routes ?? []).length > 0 && <Routes list={r.routes!} truncated={r.routesTruncated} />}
      <p className="dim small route-note">{t("routing.source")}</p>
    </>
  );
}
