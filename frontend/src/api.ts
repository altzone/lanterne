// Pont vers le moteur Go : liaison Wails dans l'application, HTTP + SSE dans
// un navigateur (serveur de développement).
import type { AddressPlan, Capabilities, CrashReport, Device, DeviceMeta, DiagReport, DNSAnswer, FeedItem, Hop, Knowledge, MACLookup, MonitorSettings, MonitorState, Network, PingMode, PortCheck, ProtocolInfo, ScanDiff, ScanRequest, ScanState, ScanSummary, Settings, Subnet, TermRecent, TermRequest, TermResult, TLSReport, ToolTarget, UDPScan, UDPService, WakeResult } from "./types";

type Handler = (data: any) => void;

const w = window as any;
const inWails = typeof w.chrome?.webview !== "undefined" || !!w.wails || !!w.runtime;

function sleep(ms: number) {
  return new Promise((r) => setTimeout(r, ms));
}

async function wailsApp(): Promise<any> {
  for (let i = 0; i < 100; i++) {
    const a = w.go?.app?.App;
    if (a) return a;
    await sleep(50);
  }
  throw new Error("Liaison avec le moteur indisponible");
}

async function call<T>(method: string, ...args: unknown[]): Promise<T> {
  if (inWails) {
    const a = await wailsApp();
    if (typeof a[method] !== "function") throw new Error(`Méthode inconnue : ${method}`);
    try {
      return (await a[method](...args)) as T;
    } catch (e: any) {
      throw new Error(typeof e === "string" ? e : e?.message ?? String(e));
    }
  }
  const res = await fetch("/api/call", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ method, args }),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.error ?? `Erreur ${res.status}`);
  return body.result as T;
}

const handlers = new Map<string, Set<Handler>>();
let source: EventSource | null = null;

function dispatch(event: string, data: any) {
  handlers.get(event)?.forEach((h) => {
    try {
      h(data);
    } catch (e) {
      console.error(e);
    }
  });
}

/** S'abonne à un événement du moteur ; retourne la fonction de désabonnement. */
export function on(event: string, handler: Handler): () => void {
  let set = handlers.get(event);
  if (!set) {
    set = new Set();
    handlers.set(event, set);
    if (inWails) {
      const attach = async () => {
        for (let i = 0; i < 100 && !w.runtime?.EventsOn; i++) await sleep(50);
        w.runtime?.EventsOn(event, (data: any) => dispatch(event, data));
      };
      void attach();
    }
  }
  set.add(handler);
  if (!inWails && !source) {
    source = new EventSource("/api/events");
    source.onmessage = (m) => {
      try {
        const { event: ev, data } = JSON.parse(m.data);
        dispatch(ev, data);
      } catch {
        /* message illisible : ignoré */
      }
    };
  }
  return () => set!.delete(handler);
}

export const api = {
  inWails,
  capabilities: () => call<Capabilities>("GetCapabilities"),
  diagnosticChecks: () => call<string[]>("GetDiagnosticChecks"),
  runDiagnostics: () => call<DiagReport>("RunDiagnostics"),
  saveDiagnostics: () => call<string>("SaveDiagnostics"),
  crashReport: () => call<CrashReport>("GetCrashReport"),
  saveCrashReport: () => call<string>("SaveCrashReport"),
  dismissCrashReport: () => call<void>("DismissCrashReport"),
  reportClientError: (message: string, stack: string) => call<void>("ReportClientError", message, stack),
  knowledge: () => call<Knowledge>("GetKnowledge"),
  learnType: (key: string, scope: "vendor" | "model", type: string) => call<Knowledge>("LearnDeviceType", key, scope, type),
  forgetKnowledge: (id: string) => call<Knowledge>("ForgetKnowledge", id),
  fingerprint: (key: string) => call<string>("DeviceFingerprint", key),
  protocols: () => call<ProtocolInfo[] | null>("GetProtocols"),
  networks: () => call<Network[]>("GetNetworks"),
  settings: () => call<Settings>("GetSettings"),
  saveSettings: (s: Settings) => call<Settings>("SaveSettings", s),
  startScan: (req: ScanRequest) => call<ScanState>("StartScan", req),
  stopScan: () => call<ScanState>("StopScan"),
  scanState: () => call<ScanState>("GetScanState"),
  devices: () => call<Device[]>("GetDevices"),
  feed: () => call<FeedItem[]>("GetFeed"),
  rescan: (key: string, deep: boolean) => call<void>("RescanDevice", key, deep),
  setMeta: (id: string, meta: DeviceMeta) => call<void>("SetDeviceMeta", id, meta),
  forget: (id: string, key: string) => call<void>("ForgetDevice", id, key),
  startListen: (iface: string) => call<void>("StartListen", iface),
  stopListen: () => call<void>("StopListen"),
  isListening: () => call<boolean>("IsListening"),
  auditTLS: (ip: string, port: number, names: string[]) => call<TLSReport>("AuditTLS", ip, port, names),
  history: () => call<ScanSummary[]>("GetHistory"),
  openScan: (id: string) => call<void>("OpenScan", id),
  deleteScan: (id: string) => call<void>("DeleteScan", id),
  compare: (from: string, to: string) => call<ScanDiff>("CompareScans", from, to),
  exportData: (format: string, keys: string[], lang: string) => call<string>("Export", format, keys, lang),
  openWeb: (ip: string, port: number, secure: boolean) => call<void>("OpenWeb", ip, port, secure),
  openToolPage: (tool: "nmap" | "npcap") => call<void>("OpenToolPage", tool),
  openRDP: (ip: string) => call<void>("OpenRDP", ip),
  termOpen: (req: TermRequest) => call<TermResult>("TermOpen", req),
  termWrite: (id: string, data: string) => call<void>("TermWrite", id, data),
  termResize: (id: string, cols: number, rows: number) => call<void>("TermResize", id, cols, rows),
  termClose: (id: string) => call<void>("TermClose", id),
  termCloseAll: () => call<void>("TermCloseAll"),
  termTrust: (host: string, key: string, replace: boolean) => call<void>("TermTrust", host, key, replace),
  termRecent: () => call<TermRecent[] | null>("TermRecent"),
  termForgetRecent: (r: TermRecent) => call<void>("TermForgetRecent", r.protocol, r.host, r.port, r.user ?? ""),
  termKeys: () => call<string[] | null>("TermKeys"),
  pickKeyFile: () => call<string>("PickKeyFile"),
  saveTerminalLog: (host: string, text: string) => call<string>("SaveTerminalLog", host, text),
  openExternalTerminal: (protocol: string, host: string, port: number, user: string) => call<void>("OpenExternalTerminal", protocol, host, port, user),
  /** Presse-papiers du système (liaison Wails) ; null si indisponible. */
  clipboardText: async (): Promise<string | null> => {
    try {
      if (w.runtime?.ClipboardGetText) return (await w.runtime.ClipboardGetText()) ?? "";
      return await navigator.clipboard.readText();
    } catch {
      return null;
    }
  },
  openShare: (ip: string, share = "") => call<void>("OpenShare", ip, share),
  wake: (mac: string) => call<void>("WakeOnLAN", mac),
  startPing: (ip: string, mode: PingMode = "auto", port = 0) => call<void>("StartPingMode", ip, mode, port),
  stopPing: (ip: string) => call<void>("StopPing", ip),
  traceroute: (ip: string) => call<Hop[]>("Traceroute", ip),
  resolveTarget: (target: string) => call<ToolTarget>("ResolveTarget", target),
  checkPorts: (ip: string, spec: string) => call<PortCheck>("CheckPorts", ip, spec),
  scanUDP: (ip: string) => call<UDPScan>("ScanUDP", ip),
  udpServices: () => call<UDPService[]>("UDPServices"),
  lookupDNS: (query: string, server: string) => call<DNSAnswer>("LookupDNS", query, server),
  subnetCalc: (input: string) => call<Subnet>("SubnetCalc", input),
  lookupMAC: (mac: string) => call<MACLookup>("LookupMAC", mac),
  wakeAndWait: (mac: string, ip: string) => call<WakeResult>("WakeAndWait", mac, ip),
  addressPlan: (cidr: string) => call<AddressPlan>("GetAddressPlan", cidr),
  stopTool: (id: string) => call<void>("StopTool", id),
  startMonitor: (cfg: MonitorSettings) => call<MonitorState>("StartMonitor", cfg),
  stopMonitor: () => call<MonitorState>("StopMonitor"),
  monitorState: () => call<MonitorState>("GetMonitorState"),
  loadDemo: () => call<void>("LoadDemo"),
  resetData: () => call<void>("ResetData"),
};
