// Panneau de détail d'un appareil.
import { Activity, Ellipsis, FolderOpen, Globe, RefreshCw, ScreenShare, Terminal, X } from "lucide-react";
import { api } from "../api";
import { setState, useStore } from "../store";
import type { DetailTab } from "../store";
import { t, typeLabel } from "../i18n";
import type { Device } from "../types";
import { displayName, forwardsTo, macKind, openShares, run, tlsSeverity, webTargets } from "../lib/util";
import { canRDP, canShare, canSSH, deviceMenu, openPing, openSSH, openWeb, rescan } from "../lib/actions";
import { TypeIcon } from "./Icons";
import { Badge, Button, MenuButton, Tabs } from "./ui";
import { Overview } from "./detail/Overview";
import { RoutingTab } from "./detail/RoutingTab";
import { Services } from "./detail/Services";
import { TLSTab } from "./detail/TLSTab";
import { SNMPTab } from "./detail/SNMPTab";
import { Announcements } from "./detail/Announcements";
import { SharesTab } from "./detail/SharesTab";
import { GatewayTab } from "./detail/GatewayTab";

export function DetailPanel({ device: d, onClose }: { device: Device; onClose: () => void }) {
  const wanted = useStore((s) => s.detailTab);
  const devices = useStore((s) => s.devices);
  const name = displayName(d);
  const gone = d.status === "gone";
  const webs = webTargets(d);
  const announces = (d.mdns?.length ?? 0) + (d.upnp?.length ?? 0) + (d.announcements?.length ?? 0) + (d.netbios ? 1 : 0) + (d.wsd ? 1 : 0);
  const shareCount = (d.shares?.shares ?? []).filter((x) => !x.hidden).length;
  const subtitle = [d.type !== "unknown" ? typeLabel(d.type) : "", d.vendor, d.model].filter(Boolean).join(" · ");

  const tabs: { id: DetailTab; label: string; count?: number; alert?: "critical" | "warning" | "" | "info" }[] = [
    { id: "overview", label: t("detail.overview") },
    { id: "ports", label: t("detail.ports"), count: d.ports?.length },
    { id: "tls", label: t("detail.tls"), count: d.tls?.length, alert: tlsSeverity(d) },
  ];
  // Les onglets facultatifs n'apparaissent que s'ils ont quelque chose à montrer.
  if (d.snmp) tabs.push({ id: "snmp", label: t("detail.snmp") });
  if (d.snmp?.routing) tabs.push({ id: "routing", label: t("detail.routing") });
  if (shareCount > 0 || d.shares?.errors?.length) tabs.push({ id: "shares", label: t("detail.shares"), count: shareCount, alert: openShares(d).length ? "warning" : "" });
  if (d.gateway || d.isGateway) tabs.push({ id: "gateway", label: t("detail.gateway"), count: d.gateway?.portMappings?.length, alert: d.gateway?.allowsPortMapping ? "warning" : "" });
  tabs.push({ id: "discovery", label: t("detail.discovery"), count: announces });
  const tab = tabs.some((x) => x.id === wanted) ? wanted : "overview";
  const exposed = forwardsTo(devices.values(), d.ip).length > 0;

  return (
    <aside className="detail" aria-label={name || d.ip}>
      <header className="detail-head">
        <div className="detail-title">
          <div className="detail-icon">
            <TypeIcon type={d.type} size={22} />
          </div>
          <div className="detail-names">
            <h2 title={name || d.ip}>{name || d.ip}</h2>
            <p>{subtitle || t("type.unknown")}</p>
          </div>
          <Button variant="ghost" size="sm" icon={<X size={16} />} title={t("action.close")} onClick={onClose} />
        </div>
        <div className="detail-badges">
          <Badge tone={gone || !d.online ? "neutral" : "ok"}>{gone ? t("status.gone") : d.online ? t("status.online") : t("status.offline")}</Badge>
          <span className="mono dim">{d.ip}</span>
          {d.isGateway && <Badge tone="accent">{t("badge.gateway")}</Badge>}
          {d.isSelf && <Badge tone="info">{t("badge.self")}</Badge>}
          {d.status === "new" && <Badge tone="ok">{t("status.new")}</Badge>}
          {d.status === "changed" && <Badge tone="warn">{t("status.changed")}</Badge>}
          {macKind(d) === "private" && <Badge tone="violet">{t("mac.random.full")}</Badge>}
          {macKind(d) === "virtual" && <Badge tone="info">{t("mac.virtual")}</Badge>}
          {exposed && <Badge tone="warn">{t("gw.exposed")}</Badge>}
        </div>
        <div className="detail-actions">
          {webs.length > 0 && (
            <Button size="sm" icon={<Globe size={14} />} onClick={() => openWeb(d)} title={`${webs[0].secure ? "https" : "http"}://${d.ip}:${webs[0].port}`}>
              Web
            </Button>
          )}
          {canRDP(d) && (
            <Button size="sm" icon={<ScreenShare size={14} />} onClick={() => run(api.openRDP(d.ip))}>
              RDP
            </Button>
          )}
          {canSSH(d) && (
            <Button size="sm" icon={<Terminal size={14} />} onClick={() => openSSH(d)}>
              SSH
            </Button>
          )}
          {canShare(d) && (
            <Button size="sm" icon={<FolderOpen size={14} />} onClick={() => run(api.openShare(d.ip))}>
              {t("action.share")}
            </Button>
          )}
          <Button size="sm" icon={<Activity size={14} />} onClick={() => openPing(d)}>
            Ping
          </Button>
          {!gone && <Button size="sm" icon={<RefreshCw size={14} />} title={t("action.rescan")} onClick={() => rescan(d, false)} />}
          <span className="grow" />
          <MenuButton items={deviceMenu(d)} icon={<Ellipsis size={16} />} size="sm" variant="ghost" align="right" title="Actions" />
        </div>
        <Tabs tabs={tabs} value={tab} onChange={(v) => setState({ detailTab: v })} />
      </header>
      <div className="detail-body" key={d.key + tab}>
        {tab === "overview" && <Overview d={d} />}
        {tab === "ports" && <Services d={d} />}
        {tab === "tls" && <TLSTab d={d} />}
        {tab === "snmp" && <SNMPTab d={d} />}
        {tab === "routing" && <RoutingTab d={d} />}
        {tab === "shares" && <SharesTab d={d} />}
        {tab === "gateway" && <GatewayTab d={d} />}
        {tab === "discovery" && <Announcements d={d} />}
      </div>
    </aside>
  );
}
