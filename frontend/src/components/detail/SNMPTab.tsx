// Onglet SNMP : système, interfaces, consommables, onduleur, voisins.
import { useState } from "react";
import { code, fmtBytes, fmtNumber, fmtSpeed, fmtUptime, t } from "../../i18n";
import type { Device, Neighbor, SNMPInterface } from "../../types";
import { Badge, Dot, Empty, KV, Meter, Section } from "../ui";

const INK: Record<string, string> = {
  black: "#3a3f4b", noir: "#3a3f4b", cyan: "#19a7ce", magenta: "#d6336c", yellow: "#e8b100", jaune: "#e8b100",
  red: "#d9480f", green: "#2f9e44", blue: "#1c7ed6", gray: "#868e96", grey: "#868e96", photo: "#845ef7",
};

function inkColor(color?: string, name?: string): string | undefined {
  const s = `${color ?? ""} ${name ?? ""}`.toLowerCase();
  for (const k of Object.keys(INK)) if (s.includes(k)) return INK[k];
  return undefined;
}

function Interfaces({ list }: { list: SNMPInterface[] }) {
  const [all, setAll] = useState(false);
  const up = list.filter((i) => i.operUp);
  const shown = all ? list : up.length > 0 ? up : list.slice(0, 8);
  return (
    <Section
      title={t("snmp.interfaces")}
      aside={<span className="dim">{t("snmp.interfaces.count", { up: up.length, n: list.length })}</span>}
    >
      <div className="mini-table">
        <div className="mini-head">
          <span>{t("snmp.if.name")}</span>
          <span className="right">{t("snmp.if.speed")}</span>
          <span className="right">{t("snmp.if.in")}</span>
          <span className="right">{t("snmp.if.out")}</span>
        </div>
        {shown.map((i) => (
          <div key={i.index} className="mini-row" title={[i.descr, i.typeName, i.mac, ...(i.ips ?? [])].filter(Boolean).join(" · ")}>
            <span className="if-name">
              <Dot tone={i.operUp ? "ok" : i.adminUp ? "off" : "off"} />
              <span className="truncate">{i.name || i.descr || `#${i.index}`}</span>
              {i.alias && <span className="dim truncate">{i.alias}</span>}
            </span>
            <span className="right mono">{i.operUp ? fmtSpeed(i.speedMbps) : "—"}</span>
            <span className="right mono dim">{fmtBytes(i.inOctets)}</span>
            <span className="right mono dim">{fmtBytes(i.outOctets)}</span>
          </div>
        ))}
      </div>
      {!all && shown.length < list.length && (
        <button type="button" className="link" onClick={() => setAll(true)}>
          {t("snmp.showall", { n: list.length })}
        </button>
      )}
    </Section>
  );
}

export function NeighborList({ list }: { list: Neighbor[] }) {
  return (
    <ul className="neighbors">
      {list.map((n, i) => (
        <li key={i}>
          <Badge tone="accent">{n.protocol.toUpperCase()}</Badge>
          <div>
            <strong>{n.sysName || n.chassisId || n.mac || "—"}</strong>
            <span className="dim">
              {[n.localPort && `${n.localPort} ↔ ${n.portId || n.portDescr || "?"}`, n.platform, (n.mgmtIps ?? [])[0]].filter(Boolean).join(" · ")}
            </span>
          </div>
        </li>
      ))}
    </ul>
  );
}

export function SNMPTab({ d }: { d: Device }) {
  const s = d.snmp;
  if (!s) return <Empty title={t("detail.nosnmp")} />;
  const neighbors = s.topology?.neighbors ?? [];
  const access = s.version === "3" ? `SNMPv3 · ${s.v3User ?? ""}` : `SNMP v${s.version}${s.community ? ` · ${s.community}` : ""}`;

  return (
    <>
      <Section title={t("snmp.system")}>
        <dl className="kvs">
          <KV label={t("col.name")}>{s.sysName}</KV>
          <KV label={t("snmp.descr")}>{s.sysDescr}</KV>
          <KV label={t("col.vendor")}>{s.enterpriseName}</KV>
          <KV label={t("col.model")}>{s.model}</KV>
          <KV label={t("detail.serial")} mono copy={s.serial}>{s.serial}</KV>
          <KV label={t("detail.firmware")}>{s.firmware}</KV>
          <KV label={t("snmp.location")}>{s.sysLocation}</KV>
          <KV label={t("snmp.contact")}>{s.sysContact}</KV>
          <KV label={t("snmp.uptime")}>{s.uptimeSeconds ? fmtUptime(s.uptimeSeconds) : ""}</KV>
          <KV label={t("snmp.credential")}>{access}</KV>
          <KV label="sysObjectID" mono>{s.sysObjectId}</KV>
        </dl>
      </Section>

      {s.printer && (
        <Section title={t("snmp.supplies")} aside={s.printer.pageCount ? <span className="dim">{t("snmp.pages", { n: fmtNumber(s.printer.pageCount) })}</span> : undefined}>
          {s.printer.status && <p className="dim printer-status">{code("printer", s.printer.status)}</p>}
          <ul className="supplies">
            {(s.printer.supplies ?? []).map((x, i) => (
              <li key={i}>
                <span className="supply-swatch" style={{ background: inkColor(x.color, x.name) ?? "var(--text-faint)" }} />
                <span className="truncate">{x.name}</span>
                {x.percent >= 0 ? (
                  <>
                    <Meter percent={x.percent} tone={x.percent <= 10 ? "danger" : x.percent <= 25 ? "warn" : "ok"} label={x.name} />
                    <span className="mono">{x.percent} %</span>
                  </>
                ) : (
                  <span className="dim supply-unknown">—</span>
                )}
              </li>
            ))}
          </ul>
          {(s.printer.alerts ?? []).map((a) => (
            <p key={a} className="text-warn">{code("printer", a)}</p>
          ))}
        </Section>
      )}

      {s.ups && (
        <Section title={t("snmp.ups")}>
          <dl className="kvs">
            <KV label={t("col.model")}>{s.ups.model}</KV>
            {s.ups.chargePercent !== undefined && (
              <KV label={t("snmp.ups.charge")}>
                <span className="type-line">
                  <Meter percent={s.ups.chargePercent} tone={s.ups.chargePercent < 30 ? "danger" : "ok"} label={t("snmp.ups.charge")} />
                  <span>{s.ups.chargePercent} %</span>
                </span>
              </KV>
            )}
            <KV label={t("snmp.ups.runtime")}>{s.ups.runtimeMinutes ? `${s.ups.runtimeMinutes} min` : ""}</KV>
            <KV label={t("snmp.ups.load")}>{s.ups.loadPercent !== undefined ? `${s.ups.loadPercent} %` : ""}</KV>
            <KV label={t("snmp.ups.onbattery")}>{s.ups.onBattery ? <span className="text-warn">{t("common.yes")}</span> : code("ups", s.ups.batteryStatus)}</KV>
          </dl>
        </Section>
      )}

      {s.host && ((s.host.storage ?? []).length > 0 || s.host.memoryMb) && (
        <Section title={t("snmp.host")}>
          <dl className="kvs">
            <KV label="RAM">{s.host.memoryMb ? fmtBytes(s.host.memoryMb * 1024 * 1024) : ""}</KV>
            <KV label="CPU">{(s.host.cpuLoad ?? []).length ? `${Math.round(s.host.cpuLoad!.reduce((a, b) => a + b, 0) / s.host.cpuLoad!.length)} % · ${s.host.cpuLoad!.length} cœurs` : ""}</KV>
          </dl>
          <ul className="supplies">
            {(s.host.storage ?? []).filter((x) => x.sizeBytes > 0).slice(0, 8).map((x, i) => {
              const pct = Math.round((x.usedBytes / x.sizeBytes) * 100);
              return (
                <li key={i}>
                  <span className="truncate">{x.descr}</span>
                  <Meter percent={pct} tone={pct > 90 ? "danger" : pct > 75 ? "warn" : "accent"} label={x.descr} />
                  <span className="mono">{fmtBytes(x.sizeBytes)}</span>
                </li>
              );
            })}
          </ul>
        </Section>
      )}

      {(s.interfaces ?? []).length > 0 && <Interfaces list={s.interfaces!} />}

      {neighbors.length > 0 && (
        <Section title={t("snmp.neighbors")}>
          <NeighborList list={neighbors} />
        </Section>
      )}

      {(s.errors ?? []).length > 0 && <p className="dim small">{s.errors!.join(" · ")}</p>}
    </>
  );
}
