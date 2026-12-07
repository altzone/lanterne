// Onglet Internet : ce que la passerelle laisse lire en UPnP IGD et NAT-PMP.
import { ArrowRight, ShieldCheck, TriangleAlert } from "lucide-react";
import { selectDevice, useStore } from "../../store";
import { code, fmtBytes, fmtDateTime, fmtUptime, t, tn } from "../../i18n";
import type { Device, GatewayInfo, PortMapping, UPnPService } from "../../types";
import { displayName } from "../../lib/util";
import { Badge, Empty, KV, Section } from "../ui";

/** Débit en bits par seconde, lisible. */
export function fmtBps(bps: number | undefined): string {
  if (!bps || bps <= 0) return "";
  if (bps >= 1e9) return `${+(bps / 1e9).toFixed(bps % 1e9 === 0 ? 0 : 1)} Gbit/s`;
  if (bps >= 1e6) return `${+(bps / 1e6).toFixed(bps % 1e6 === 0 ? 0 : 1)} Mbit/s`;
  return `${Math.round(bps / 1e3)} kbit/s`;
}

function statusTone(status?: string): "ok" | "warn" | "danger" | "neutral" {
  const s = (status ?? "").toLowerCase();
  if (s === "connected" || s === "up") return "ok";
  if (s === "disconnected" || s === "down") return "danger";
  return s ? "warn" : "neutral";
}

function lease(seconds?: number): string {
  if (!seconds) return t("gw.map.permanent");
  if (seconds < 120) return `${seconds} s`;
  if (seconds < 7200) return `${Math.round(seconds / 60)} min`;
  if (seconds < 172800) return `${Math.round(seconds / 3600)} h`;
  return fmtUptime(seconds);
}

/** Libellé court d'une redirection : « TCP 443 ». */
export function mappingLabel(m: PortMapping): string {
  return `${m.protocol} ${m.externalPort}`;
}

function Mappings({ g }: { g: GatewayInfo }) {
  const devices = useStore((s) => s.devices);
  const byIp = new Map<string, Device>();
  for (const d of devices.values()) if (d.status !== "gone") byIp.set(d.ip, d);
  const list = [...(g.portMappings ?? [])].sort((a, b) => a.externalPort - b.externalPort || a.protocol.localeCompare(b.protocol));

  return (
    <Section title={t("gw.mappings")} aside={list.length > 0 ? <span className="dim">{list.length}</span> : undefined}>
      {list.length === 0 ? (
        <p className="dim small">{t("gw.mappings.none")}</p>
      ) : (
        <ul className="map-list">
          {list.map((m, i) => {
            const target = byIp.get(m.internalClient);
            return (
              <li key={i} className={`map${m.enabled ? "" : " is-off"}`}>
                <span className="map-port">
                  <span className="map-proto">{m.protocol}</span>
                  <span className="mono">{m.externalPort}</span>
                </span>
                <ArrowRight size={13} className="map-arrow" aria-hidden />
                <div className="map-main">
                  <div className="map-line">
                    {target ? (
                      <button type="button" className="link" onClick={() => selectDevice(target.key, "ports")}>
                        {displayName(target) || target.ip}
                      </button>
                    ) : null}
                    <span className="mono">
                      {m.internalClient}:{m.internalPort}
                    </span>
                  </div>
                  <div className="map-sub dim">
                    {[m.description, m.remoteHost ? t("gw.map.from", { h: m.remoteHost }) : "", lease(m.leaseSeconds)].filter(Boolean).join(" · ")}
                  </div>
                </div>
                {!m.enabled && <Badge tone="neutral">{t("gw.map.disabled")}</Badge>}
              </li>
            );
          })}
        </ul>
      )}
      {g.portMappingsTruncated && <p className="dim small">{t("gw.mappings.truncated")}</p>}
    </Section>
  );
}

function shortType(type: string): string {
  const m = /:service:([^:]+):(\d+)$/.exec(type);
  return m ? `${m[1]} v${m[2]}` : type;
}

function Service({ s }: { s: UPnPService }) {
  const values = s.values ?? [];
  const actions = s.actions ?? [];
  return (
    <details className="upnp-svc">
      <summary>
        <span className="upnp-name">{shortType(s.type)}</span>
        <span className="dim small">{[s.device, values.length ? tn("gw.raw.values", values.length) : ""].filter(Boolean).join(" · ")}</span>
      </summary>
      {values.length > 0 && (
        <dl className="upnp-values">
          {values.map((v, i) => (
            <div key={i} title={v.action}>
              <dt>{v.name.replace(/^New/, "")}</dt>
              <dd className="mono selectable">{v.redacted ? <span className="dim">{t("gw.raw.redacted")}</span> : v.value || "—"}</dd>
            </div>
          ))}
        </dl>
      )}
      {actions.length > 0 && (
        <div className="upnp-actions">
          <span className="dim small">{t("gw.raw.actions")}</span>
          <div className="tags">
            {actions.map((a) => (
              <span key={a} className={`act mono${/^(Get|Query|X_.*Get)/.test(a) ? "" : " act-write"}`}>
                {a}
              </span>
            ))}
          </div>
        </div>
      )}
    </details>
  );
}

export function GatewayTab({ d }: { d: Device }) {
  const g = d.gateway;
  if (!g) {
    return <Empty icon={<ShieldCheck size={36} strokeWidth={1.5} />} title={t("gw.none.title")} body={t("gw.none.body")} />;
  }
  const rate = [g.downstreamBps ? `↓ ${fmtBps(g.downstreamBps)}` : "", g.upstreamBps ? `↑ ${fmtBps(g.upstreamBps)}` : ""].filter(Boolean).join("  ·  ");
  const traffic = [g.bytesReceived ? `↓ ${fmtBytes(g.bytesReceived)}` : "", g.bytesSent ? `↑ ${fmtBytes(g.bytesSent)}` : ""].filter(Boolean).join("  ·  ");
  const hasUpnp = g.source.includes("upnp");
  const yesNo = (v: boolean | undefined, yes: string, no: string) => (v === undefined ? undefined : v ? yes : no);

  return (
    <>
      {g.allowsPortMapping && (
        <div className="callout callout-warn">
          <TriangleAlert size={16} />
          <div>
            <strong>{t("gw.allows.title")}</strong>
            <p>{t("gw.allows.body")}</p>
          </div>
        </div>
      )}
      <Section
        title={t("gw.internet")}
        aside={
          <span className="tags">
            {hasUpnp && <Badge tone="accent">UPnP IGD</Badge>}
            {g.natPmp && <Badge tone="accent">NAT-PMP</Badge>}
          </span>
        }
      >
        <dl className="kvs">
          <KV label={t("gw.externalip")} mono copy={g.externalIp}>
            {g.externalIp}
          </KV>
          <KV label={t("gw.status")}>
            {g.connectionStatus && <Badge tone={statusTone(g.connectionStatus)}>{code("gwstatus", g.connectionStatus.toLowerCase())}</Badge>}
          </KV>
          <KV label={t("gw.uptime")}>{g.uptimeSeconds ? fmtUptime(g.uptimeSeconds) : ""}</KV>
          <KV label={t("gw.conntype")}>{g.connectionType?.replaceAll("_", " ")}</KV>
          <KV label={t("gw.access")}>{g.wanAccessType}</KV>
          <KV label={t("gw.link")}>{g.linkStatus ? code("gwlink", g.linkStatus.toLowerCase()) : ""}</KV>
          <KV label={t("gw.rate")}>{rate}</KV>
          <KV label={t("gw.traffic")}>{traffic}</KV>
          <KV label={t("gw.nat")}>{yesNo(g.natEnabled, t("gw.nat.on"), t("gw.nat.off"))}</KV>
          <KV label={t("gw.dns")} mono>
            {(g.dnsServers ?? []).join(", ")}
          </KV>
          <KV label={t("gw.lasterror")}>{g.lastError}</KV>
        </dl>
      </Section>

      {hasUpnp && <Mappings g={g} />}

      {(g.firewallEnabled !== undefined || g.inboundPinholeAllowed !== undefined) && (
        <Section title={t("gw.firewall")}>
          <dl className="kvs">
            <KV label={t("gw.firewall.enabled")}>{yesNo(g.firewallEnabled, t("gw.nat.on"), t("gw.nat.off"))}</KV>
            <KV label={t("gw.firewall.pinhole")}>{yesNo(g.inboundPinholeAllowed, t("gw.firewall.allowed"), t("gw.firewall.refused"))}</KV>
          </dl>
        </Section>
      )}

      {g.natPmp && (
        <Section title={t("gw.natpmp")}>
          <p className="dim small section-note">{t("gw.natpmp.body")}</p>
          <dl className="kvs">
            <KV label={t("gw.externalip")} mono>
              {g.natPmp.externalIp}
            </KV>
            <KV label={t("gw.natpmp.epoch")}>{g.natPmp.epochSeconds ? fmtUptime(g.natPmp.epochSeconds) : ""}</KV>
          </dl>
        </Section>
      )}

      {(g.services ?? []).length > 0 && (
        <Section title={t("gw.raw")}>
          <p className="dim small section-note">{t("gw.raw.hint")}</p>
          {g.services!.map((s, i) => (
            <Service key={s.type + i} s={s} />
          ))}
        </Section>
      )}

      {(g.errors ?? []).length > 0 && (
        <Section title={t("gw.errors")}>
          <ul className="plain-list small dim">
            {g.errors!.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </Section>
      )}
      <p className="dim small share-foot">{t("gw.readat", { d: fmtDateTime(g.collectedAt) })}</p>
    </>
  );
}
