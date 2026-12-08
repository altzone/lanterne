// Actions rapides sur un appareil (menu contextuel et panneau de détail).
import { Activity, Copy, FolderOpen, Globe, Plug, Power, Radio, RefreshCw, Route, ScanSearch, ScreenShare, Terminal } from "lucide-react";
import { api } from "../api";
import { setState } from "../store";
import type { ToolId } from "../store";
import { t } from "../i18n";
import type { Device, TermProtocol } from "../types";
import type { MenuItem } from "../components/ui";
import { copyText, displayName, hasPort, hasService, run, webTargets } from "./util";

export function canRDP(d: Device) {
  return hasPort(d, 3389) || hasService(d, "rdp");
}
export function canSSH(d: Device) {
  return hasPort(d, 22) || hasService(d, "ssh");
}
export function canShare(d: Device) {
  return hasPort(d, 445) || hasService(d, "smb");
}

export function openWeb(d: Device, port?: number, secure?: boolean) {
  const targets = webTargets(d);
  const w = port ? { port, secure: !!secure } : targets[0];
  if (!w) return;
  void run(api.openWeb(d.ip, w.port, w.secure));
}

export function openPing(d: Device) {
  setState({ dialog: { kind: "ping", ip: d.ip, name: displayName(d) } });
}

export function openTrace(d: Device) {
  setState({ dialog: { kind: "trace", ip: d.ip, name: displayName(d) } });
}

export function canTelnet(d: Device) {
  return hasPort(d, 23) || hasService(d, "telnet");
}

/** Ouvre le terminal intégré, prêt à se connecter à l'appareil. */
export function openTerminalFor(d: Device, protocol: TermProtocol) {
  setState({ view: "terminal", termActive: "", termDraft: { protocol, host: d.ip, name: displayName(d) } });
}

export function openSSH(d: Device) {
  openTerminalFor(d, "ssh");
}

/** Ouvre la boîte à outils sur un appareil. */
export function openTool(d: Device, tool: ToolId) {
  setState({ view: "tools", tool, toolTarget: d.ip });
}

export function rescan(d: Device, deep: boolean) {
  void run(api.rescan(d.key, deep), t("action.rescanning"));
}

export function wake(d: Device) {
  if (d.mac) void run(api.wake(d.mac), t("action.wol.sent"));
}

/** Menu contextuel complet d'un appareil. */
export function deviceMenu(d: Device): MenuItem[] {
  const items: MenuItem[] = [];
  const gone = d.status === "gone";
  const webs = webTargets(d);
  for (const w of webs.slice(0, 4)) {
    items.push({
      label: `${t("action.web")}`,
      hint: `${w.secure ? "https" : "http"} :${w.port}`,
      icon: <Globe size={15} />,
      onSelect: () => openWeb(d, w.port, w.secure),
    });
  }
  if (canRDP(d)) items.push({ label: t("action.rdp"), icon: <ScreenShare size={15} />, onSelect: () => run(api.openRDP(d.ip)) });
  if (canSSH(d)) items.push({ label: t("action.ssh"), icon: <Terminal size={15} />, onSelect: () => openSSH(d) });
  if (canTelnet(d)) items.push({ label: t("action.telnet"), icon: <Terminal size={15} />, onSelect: () => openTerminalFor(d, "telnet") });
  if (canShare(d)) items.push({ label: t("action.share"), icon: <FolderOpen size={15} />, onSelect: () => run(api.openShare(d.ip)) });
  if (items.length) items.push({ separator: true });
  items.push({ label: t("action.ping"), icon: <Activity size={15} />, onSelect: () => openPing(d) });
  items.push({ label: t("action.trace"), icon: <Route size={15} />, onSelect: () => openTrace(d) });
  items.push({ label: t("action.ports"), icon: <Plug size={15} />, onSelect: () => openTool(d, "ports") });
  items.push({ label: t("action.udp"), icon: <Radio size={15} />, onSelect: () => openTool(d, "udp") });
  if (d.mac) items.push({ label: t("action.wol"), icon: <Power size={15} />, onSelect: () => wake(d) });
  items.push({ separator: true });
  items.push({ label: t("action.copy.ip"), icon: <Copy size={15} />, onSelect: () => copyText(d.ip) });
  if (d.mac) items.push({ label: t("action.copy.mac"), icon: <Copy size={15} />, onSelect: () => copyText(d.mac!) });
  if (!gone) {
    items.push({ separator: true });
    items.push({ label: t("action.rescan"), icon: <RefreshCw size={15} />, onSelect: () => rescan(d, false) });
    items.push({ label: t("action.deep"), icon: <ScanSearch size={15} />, onSelect: () => rescan(d, true) });
  }
  return items;
}
