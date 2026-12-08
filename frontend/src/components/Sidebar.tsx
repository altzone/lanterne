// Navigation principale.
import { Activity, FolderTree, History, MonitorSmartphone, Radar, Settings, ShieldCheck, SquareTerminal, Waypoints, Wrench } from "lucide-react";
import type { ReactNode } from "react";
import { setState, useStore } from "../store";
import type { View } from "../store";
import { t } from "../i18n";
import { Logo } from "./Icons";
import { openShares, tlsSeverity } from "../lib/util";

function Item({ view, icon, label, badge, tone, dot }: {
  view: View;
  icon: ReactNode;
  label: string;
  badge?: number;
  tone?: "danger" | "warn" | "neutral";
  dot?: boolean;
}) {
  const current = useStore((s) => s.view);
  return (
    <button
      type="button"
      className={`nav-item${current === view ? " is-active" : ""}`}
      aria-current={current === view ? "page" : undefined}
      onClick={() => setState({ view })}
    >
      <span className="nav-icon">{icon}</span>
      <span className="nav-label">{label}</span>
      {badge !== undefined && badge > 0 && <span className={`nav-badge${tone === "danger" ? " is-danger" : tone === "warn" ? " is-warn" : ""}`}>{badge}</span>}
      {dot && <span className="dot dot-ok pulse" />}
    </button>
  );
}

export function Sidebar() {
  const devices = useStore((s) => s.devices);
  const monitor = useStore((s) => s.monitor.running);
  const listening = useStore((s) => s.listening);
  const version = useStore((s) => s.caps?.version);
  const sessions = useStore((s) => s.terms.filter((x) => x.status === "open").length);

  let count = 0;
  let alerts = 0;
  let openCount = 0;
  for (const d of devices.values()) {
    if (d.status !== "gone") count++;
    if (tlsSeverity(d) === "critical") alerts++;
    if (d.status !== "gone") openCount += openShares(d).length;
  }

  return (
    <nav className="sidebar" aria-label="Navigation">
      <div className="brand">
        <Logo size={24} />
        <span className="brand-name">Lanterne</span>
      </div>
      <div className="nav">
        <Item view="devices" icon={<MonitorSmartphone size={17} />} label={t("nav.devices")} badge={count} />
        <Item view="topology" icon={<Waypoints size={17} />} label={t("nav.topology")} />
        <Item view="feed" icon={<Radar size={17} />} label={t("nav.feed")} dot={listening} />
        <Item view="certs" icon={<ShieldCheck size={17} />} label={t("nav.certs")} badge={alerts} tone="danger" />
        <Item view="shares" icon={<FolderTree size={17} />} label={t("nav.shares")} badge={openCount} tone="warn" />
        <Item view="history" icon={<History size={17} />} label={t("nav.history")} />
        <Item view="tools" icon={<Wrench size={17} />} label={t("nav.tools")} />
        <Item view="terminal" icon={<SquareTerminal size={17} />} label={t("nav.terminal")} badge={sessions} tone="neutral" />
        <Item view="monitor" icon={<Activity size={17} />} label={t("nav.monitor")} dot={monitor} />
      </div>
      <div className="nav nav-bottom">
        <Item view="settings" icon={<Settings size={17} />} label={t("nav.settings")} />
        {version && <div className="version">v{version}</div>}
      </div>
    </nav>
  );
}
