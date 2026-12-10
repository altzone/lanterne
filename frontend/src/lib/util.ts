// Fonctions utilitaires partagées par les vues.
import type { DataProblem, Device, Network, Port, PortMapping, Share, ShareScan, TLSReport } from "../types";
import { getState, toast } from "../store";
import { t } from "../i18n";

/** Ce qu'il est advenu d'un fichier de données trouvé illisible au lancement. */
export function dataProblemText(p: DataProblem): string {
  return t(p.restored ? "set.data.problem.restored" : "set.data.problem.lost", { file: p.file });
}

/** Cible à proposer quand on choisit une interface. */
export function scanTarget(n: Network): string {
  return n.scanCidr || n.cidr;
}

/** Libellé d'une interface dans un sélecteur : son nom, son adresse, et son genre quand ce n'est pas une carte ordinaire. */
export function networkLabel(n: Network): string {
  let label = `${n.name} · ${n.ip}`;
  if (n.kind === "vpn") label += ` · ${t("net.kind.vpn")}`;
  else if (n.kind === "virtual") label += ` · ${t("net.kind.virtual")}`;
  else if (n.ip.startsWith("169.254.")) label += ` · ${t("net.kind.auto")}`;
  return label;
}

export function ipToNum(ip: string | undefined): number {
  if (!ip) return Number.MAX_SAFE_INTEGER;
  const p = ip.split(".");
  if (p.length !== 4) return Number.MAX_SAFE_INTEGER;
  return ((+p[0] * 256 + +p[1]) * 256 + +p[2]) * 256 + +p[3];
}

/** Nom affiché : nom personnalisé, sinon meilleur nom trouvé. */
export function displayName(d: Device): string {
  return d.meta?.customName || d.name || "";
}

const WEB_PORTS = new Set([80, 81, 443, 3000, 5000, 5001, 7443, 8000, 8006, 8008, 8080, 8081, 8088, 8123, 8443, 8888, 9000, 9090, 9443, 10000]);
const WEB_SERVICES = new Set(["http", "https", "http-proxy", "ipp"]);

export interface WebTarget {
  port: number;
  secure: boolean;
  title?: string;
}

export function isWebPort(p: Port): boolean {
  if (p.proto && p.proto !== "tcp") return false;
  if (p.http) return true;
  if (p.service) return WEB_SERVICES.has(p.service);
  return WEB_PORTS.has(p.port);
}

export function isSecurePort(p: Port): boolean {
  return !!p.tls || p.service === "https";
}

/** Interfaces web de l'appareil, la plus probable en premier. */
export function webTargets(d: Device): WebTarget[] {
  const out: WebTarget[] = [];
  for (const p of d.ports ?? []) {
    if (isWebPort(p)) out.push({ port: p.port, secure: isSecurePort(p), title: p.http?.title });
  }
  const rank = (w: WebTarget) => (w.port === 443 ? 0 : w.port === 80 ? 1 : w.secure ? 2 : 3);
  return out.sort((a, b) => rank(a) - rank(b) || a.port - b.port);
}

export function hasPort(d: Device, port: number): boolean {
  return (d.ports ?? []).some((p) => p.port === port && (!p.proto || p.proto === "tcp"));
}

export function hasService(d: Device, ...names: string[]): boolean {
  return (d.ports ?? []).some((p) => !!p.service && names.includes(p.service));
}

export type Severity = "critical" | "warning" | "info" | "";

export function reportSeverity(r: TLSReport): Severity {
  let sev: Severity = "";
  for (const i of r.issues ?? []) {
    if (i.severity === "critical") return "critical";
    if (i.severity === "warning") sev = "warning";
    else if (!sev) sev = "info";
  }
  return sev;
}

/** Gravité TLS la plus haute de l'appareil. */
export function tlsSeverity(d: Device): Severity {
  let sev: Severity = "";
  for (const r of d.tls ?? []) {
    const s = reportSeverity(r);
    if (s === "critical") return "critical";
    if (s === "warning") sev = "warning";
  }
  return sev;
}

export async function copyText(text: string, message?: string) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    document.execCommand("copy");
    ta.remove();
  }
  if (message) toast("success", message);
  else toast("success", t("action.copied"), text.length > 80 ? text.slice(0, 80) + "…" : text);
}

/** Lance une action asynchrone et affiche l'erreur éventuelle. */
export async function run<T>(p: Promise<T>, success?: string): Promise<T | undefined> {
  try {
    const r = await p;
    if (success) toast("success", success);
    return r;
  } catch (e: any) {
    toast("error", t("common.error"), e?.message ?? String(e));
    return undefined;
  }
}

/** Texte recherchable d'un appareil (minuscules). */
export function searchText(d: Device): string {
  const parts: (string | undefined)[] = [
    d.ip, d.mac, d.name, d.meta?.customName, d.meta?.notes, d.vendor, d.macInfo?.vendor, d.model, d.os,
    d.osDetail, d.type, d.serial, d.firmware, d.snmp?.sysDescr, d.snmp?.sysLocation, d.attachment?.switchName,
    d.attachment?.ifName,
  ];
  for (const n of d.names ?? []) parts.push(n.name);
  for (const p of d.ports ?? []) parts.push(String(p.port), p.service, p.product, p.http?.title);
  for (const v of d.ipv6 ?? []) parts.push(v);
  for (const tag of d.meta?.tags ?? []) parts.push(tag);
  for (const sh of d.shares?.shares ?? []) parts.push(sh.name);
  parts.push(d.gateway?.externalIp);
  return parts.filter(Boolean).join(" ").toLowerCase();
}

export function clamp(n: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, n));
}

/** Traduit une raison du classement "famille|détail". */
export function splitReason(reason: string): { family: string; detail: string } {
  const i = reason.indexOf("|");
  if (i < 0) return { family: "text", detail: reason };
  return { family: reason.slice(0, i), detail: reason.slice(i + 1) };
}

/** Met en forme un changement "ip:a→b", "port+:8080"... */
export function changeLabel(change: string, lang: "fr" | "en"): string {
  const i = change.indexOf(":");
  if (i < 0) return change;
  const kind = change.slice(0, i);
  const val = change.slice(i + 1).replace("→", " → ");
  const fr: Record<string, string> = {
    ip: "IP", name: "Nom", mac: "MAC", type: "Type", os: "Système", vendor: "Constructeur", model: "Modèle",
    "port+": "Port ouvert", "port-": "Port fermé", firmware: "Micrologiciel", cert: "Certificat", online: "État",
    "share+": "Partage apparu", "share-": "Partage disparu", "map+": "Redirection ajoutée", "map-": "Redirection supprimée", wan: "IP publique",
  };
  const en: Record<string, string> = {
    ip: "IP", name: "Name", mac: "MAC", type: "Type", os: "System", vendor: "Vendor", model: "Model",
    "port+": "Port opened", "port-": "Port closed", firmware: "Firmware", cert: "Certificate", online: "State",
    "share+": "Share added", "share-": "Share removed", "map+": "Port forward added", "map-": "Port forward removed", wan: "Public IP",
  };
  const label = (lang === "en" ? en : fr)[kind] ?? kind;
  return lang === "en" ? `${label}: ${val}` : `${label} : ${val}`;
}

const CLIENT_TYPES = new Set(["phone", "tablet", "computer", "unknown", "tv", "speaker", "console", "iot"]);

export type MacKind = "private" | "local" | "virtual" | "special" | "universal" | "";

/**
 * Nature de l'adresse MAC telle qu'on la présente. Une adresse administrée
 * localement est une MAC « privée » sur un appareil personnel, mais une simple
 * adresse « locale » sur un routeur, un serveur ou une interface virtuelle.
 */
export function macKind(d: Device): MacKind {
  const k = d.macInfo?.kind;
  if (!d.mac || !k) return "";
  if (k !== "random") return k;
  return d.isGateway || !CLIENT_TYPES.has(d.type || "unknown") ? "local" : "private";
}

/**
 * Clé du texte qui dit pourquoi l'adresse MAC d'un appareil manque, si le
 * moteur l'a établi ; « .help » y ajoute l'explication.
 */
export function macWhyKey(d: Device): string | undefined {
  if (d.mac) return undefined;
  if (d.macWhy === "offlink" || d.macWhy === "silent") return `mac.why.${d.macWhy}`;
  return undefined;
}

/**
 * Partage lisible par n'importe qui : son contenu se laisse lister sans
 * identité. Le second cas couvre les fiches enregistrées avant que chaque
 * partage porte la marque.
 */
export function isOpenShare(scan: ShareScan | undefined, sh: Share): boolean {
  if (sh.kind === "ipc") return false;
  return !!sh.guest || ((scan?.auth === "guest" || scan?.auth === "anonymous") && sh.access === "read");
}

export function openShares(d: Device): Share[] {
  return (d.shares?.shares ?? []).filter((sh) => isOpenShare(d.shares, sh));
}

/** Chemin d'un partage tel qu'on le saisit dans l'Explorateur ou le Finder. */
export function sharePath(ip: string, sh: Share): string {
  if (sh.protocol === "afp") return `afp://${ip}/${encodeURIComponent(sh.name)}`;
  if (sh.protocol === "adisk") return `smb://${ip}/${encodeURIComponent(sh.name)}`;
  // Sous macOS, le Finder attend une adresse smb:// (Aller → Se connecter au serveur).
  if (getState().caps?.os === "darwin") return `smb://${ip.includes(":") ? `[${ip}]` : ip}/${encodeURIComponent(sh.name)}`;
  return `\\\\${ip}\\${sh.name}`;
}

/** Redirections de ports des passerelles du réseau qui visent cette adresse. */
export function forwardsTo(devices: Iterable<Device>, ip: string): { gw: Device; map: PortMapping }[] {
  const out: { gw: Device; map: PortMapping }[] = [];
  for (const gw of devices) {
    for (const map of gw.gateway?.portMappings ?? []) {
      if (map.enabled && map.internalClient === ip) out.push({ gw, map });
    }
  }
  return out;
}
