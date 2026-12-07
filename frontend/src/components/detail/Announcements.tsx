// Onglet Annonces : ce que l'appareil publie lui-même sur le réseau.
import { t } from "../../i18n";
import type { Device } from "../../types";
import { Badge, Empty, KV, Section } from "../ui";
import { NeighborList } from "./SNMPTab";

function shortType(type: string): string {
  return type.replace(/\.local\.?$/, "").replace(/\._(tcp|udp)$/, "").replace(/^_/, "");
}

export function Announcements({ d }: { d: Device }) {
  const mdns = d.mdns ?? [];
  const upnp = d.upnp ?? [];
  const vendor = d.announcements ?? [];
  const neighbors = d.neighbors ?? [];
  if (!mdns.length && !upnp.length && !vendor.length && !d.netbios && !d.wsd && !neighbors.length) {
    return <Empty title={t("detail.nodiscovery")} />;
  }
  return (
    <>
      {vendor.length > 0 && (
        <Section title={t("disc.vendor")}>
          {vendor.map((v, i) => (
            <div key={i} className="announce">
              <header>
                <Badge tone="accent">{v.protocol.toUpperCase()}</Badge>
                <strong>{v.name || v.model || v.platform}</strong>
              </header>
              <dl className="kvs">
                <KV label={t("col.model")}>{v.model}</KV>
                <KV label="Plateforme">{v.platform}</KV>
                <KV label="Version">{v.version}</KV>
                <KV label="MAC" mono>{v.mac}</KV>
                {(v.capabilities ?? []).length > 0 && <KV label="Rôles">{v.capabilities!.join(", ")}</KV>}
                {Object.entries(v.fields ?? {}).map(([k, val]) => (
                  <KV key={k} label={k}>{val}</KV>
                ))}
              </dl>
            </div>
          ))}
        </Section>
      )}

      {neighbors.length > 0 && (
        <Section title={t("snmp.neighbors")}>
          <NeighborList list={neighbors} />
        </Section>
      )}

      {d.netbios && (
        <Section title={t("disc.netbios")}>
          <dl className="kvs">
            <KV label={t("col.name")}>{d.netbios.name}</KV>
            <KV label={t("disc.workgroup")}>{d.netbios.workgroup}</KV>
            <KV label={t("disc.dc")}>{d.netbios.domainController ? t("common.yes") : ""}</KV>
            <KV label={t("disc.fileserver")}>{d.netbios.fileServer ? t("common.yes") : ""}</KV>
          </dl>
        </Section>
      )}

      {mdns.length > 0 && (
        <Section title={t("disc.mdns")}>
          <ul className="mdns">
            {mdns.map((s, i) => {
              const txt = Object.entries(s.txt ?? {});
              return (
                <li key={i}>
                  <div className="mdns-head">
                    <Badge>{shortType(s.type)}</Badge>
                    <span className="truncate">{s.instance || s.host}</span>
                    {s.port ? <span className="mono dim">:{s.port}</span> : null}
                  </div>
                  {txt.length > 0 && (
                    <details>
                      <summary>TXT ({txt.length})</summary>
                      <dl className="kvs kvs-tight">
                        {txt.map(([k, v]) => (
                          <KV key={k} label={k} mono>{v}</KV>
                        ))}
                      </dl>
                    </details>
                  )}
                </li>
              );
            })}
          </ul>
        </Section>
      )}

      {upnp.length > 0 && (
        <Section title={t("disc.upnp")}>
          {upnp.map((u, i) => (
            <dl key={i} className="kvs announce">
              <KV label={t("col.name")}>{u.friendlyName}</KV>
              <KV label={t("col.vendor")}>{u.manufacturer}</KV>
              <KV label={t("col.model")}>{[u.modelName, u.modelNumber].filter(Boolean).join(" · ")}</KV>
              <KV label={t("col.type")}>{u.deviceType?.replace(/^urn:[^:]+:device:/, "")}</KV>
              <KV label={t("detail.serial")} mono>{u.serialNumber}</KV>
              <KV label="Serveur">{u.server}</KV>
            </dl>
          ))}
        </Section>
      )}

      {d.wsd && (
        <Section title={t("disc.wsd")}>
          <dl className="kvs">
            <KV label={t("col.name")}>{d.wsd.friendlyName || d.wsd.computer}</KV>
            <KV label={t("disc.workgroup")}>{d.wsd.workgroup}</KV>
            <KV label={t("col.vendor")}>{d.wsd.manufacturer}</KV>
            <KV label={t("col.model")}>{d.wsd.modelName}</KV>
            <KV label={t("col.type")}>{(d.wsd.types ?? []).join(", ")}</KV>
          </dl>
        </Section>
      )}
    </>
  );
}
