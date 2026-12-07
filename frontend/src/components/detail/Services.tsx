// Onglet Services : ports ouverts et ce qui y répond.
import { ExternalLink, Globe, Lock } from "lucide-react";
import { selectDevice, useStore } from "../../store";
import { has, t } from "../../i18n";
import type { Device, Port } from "../../types";
import { displayName, forwardsTo, isSecurePort, isWebPort } from "../../lib/util";
import { openWeb, rescan } from "../../lib/actions";
import { Button, Empty } from "../ui";

/** Libellé d'une précision relevée sur un service ("smb.signing"...). */
function extraLabel(key: string): string {
  return has("extra." + key) ? t("extra." + key) : key;
}

function extraValue(value: string): string {
  return has("extraval." + value) ? t("extraval." + value) : value;
}

function PortRow({ d, p }: { d: Device; p: Port }) {
  const product = [p.product, p.version].filter(Boolean).join(" ");
  const http = p.http;
  // Les indices internes au classement (hint.*) ne sont pas affichés.
  const extras = Object.entries(p.extra ?? {}).filter(([k, v]) => !k.startsWith("hint.") && v !== "");
  const web = isWebPort(p);
  return (
    <li className="svc">
      <div className="svc-port">
        <span className="mono">{p.port}</span>
        <span className="dim">/{p.proto || "tcp"}</span>
      </div>
      <div className="svc-main">
        <div className="svc-line">
          <strong>{p.service || "—"}</strong>
          {p.tls && (
            <span className="svc-tls" title="TLS">
              <Lock size={11} /> TLS
            </span>
          )}
          {product && <span>{product}</span>}
        </div>
        {http && (http.title || http.server || http.status) && (
          <div className="svc-sub">
            {http.status ? <span className="mono">{http.status}</span> : null}
            {http.title && <span>« {http.title} »</span>}
            {http.server && <span className="dim">{http.server}</span>}
            {http.authRealm && <span className="dim">auth : {http.authRealm}</span>}
          </div>
        )}
        {!http && p.banner && <div className="svc-sub mono banner">{p.banner}</div>}
        {extras.length > 0 && (
          <div className="svc-extra">
            {extras.map(([k, v]) => (
              <span key={k}>
                <span className="dim">{extraLabel(k)}</span> {extraValue(v)}
              </span>
            ))}
          </div>
        )}
      </div>
      {web && d.status !== "gone" && (
        <Button variant="ghost" size="sm" icon={<ExternalLink size={14} />} title={t("action.web")} onClick={() => openWeb(d, p.port, isSecurePort(p))} />
      )}
    </li>
  );
}

/** Ports publics que les passerelles du réseau redirigent vers cet appareil. */
function Exposure({ d }: { d: Device }) {
  const devices = useStore((s) => s.devices);
  const list = forwardsTo(devices.values(), d.ip);
  if (list.length === 0) return null;
  const gw = list[0].gw;
  return (
    <div className="callout callout-warn">
      <Globe size={16} />
      <div>
        <strong>{t("gw.exposed")}</strong>
        <p>
          <button type="button" className="link" onClick={() => selectDevice(gw.key, "gateway")}>
            {displayName(gw) || gw.ip}
          </button>{" "}
          {t("gw.exposed.body")}
        </p>
        <div className="tags exposure">
          {list.map(({ map }, i) => (
            <span key={i} className="mono">
              {map.protocol} {map.externalPort} → {map.internalPort}
              {map.description ? <span className="dim"> {map.description}</span> : null}
            </span>
          ))}
        </div>
      </div>
    </div>
  );
}

export function Services({ d }: { d: Device }) {
  const ports = d.ports ?? [];
  if (ports.length === 0) {
    return (
      <>
        <Exposure d={d} />
        <Empty title={t("detail.noports")}>
          {d.status !== "gone" && <Button onClick={() => rescan(d, true)}>{t("action.deep")}</Button>}
        </Empty>
      </>
    );
  }
  return (
    <>
      <Exposure d={d} />
      <ul className="svc-list">
        {ports.map((p) => (
          <PortRow key={(p.proto || "tcp") + p.port} d={d} p={p} />
        ))}
      </ul>
      {d.nmap && (d.nmap.osName || d.nmap.error) && (
        <div className="note">
          <strong>Nmap{d.nmap.version ? ` ${d.nmap.version}` : ""}</strong>
          {d.nmap.osName && <span> · {d.nmap.osName}{d.nmap.osAccuracy ? ` (${d.nmap.osAccuracy} %)` : ""}</span>}
          {d.nmap.error && <span className="text-danger"> · {d.nmap.error}</span>}
        </div>
      )}
    </>
  );
}
