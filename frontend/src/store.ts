// État global de l'interface : un petit magasin observable, sans dépendance.
import { useSyncExternalStore } from "react";
import type {
  Capabilities, Device, FeedItem, MonitorState, Network, ProtocolInfo, ScanState, ScanSummary, Settings,
} from "./types";

export type View = "devices" | "topology" | "feed" | "certs" | "shares" | "history" | "tools" | "monitor" | "settings";

export type ToolId = "ping" | "trace" | "ports" | "udp" | "dns" | "subnet" | "mac" | "wake" | "plan";

export interface Toast {
  id: number;
  kind: "info" | "success" | "error";
  title: string;
  body?: string;
}

export interface ScanForm {
  targets: string;
  iface: string;
  profile: string;
}

export type DetailTab = "overview" | "ports" | "tls" | "snmp" | "shares" | "gateway" | "discovery";

export interface Dialog {
  kind: "ping" | "trace" | "ssh";
  ip: string;
  name?: string;
}

export interface State {
  ready: boolean;
  caps: Capabilities | null;
  protocols: ProtocolInfo[];
  networks: Network[];
  settings: Settings | null;
  scan: ScanState;
  devices: Map<string, Device>;
  feed: FeedItem[];
  monitor: MonitorState;
  history: ScanSummary[];
  listening: boolean;
  view: View;
  /** Boîte à outils : outil affiché et cible saisie. */
  tool: ToolId;
  toolTarget: string;
  selectedKey: string | null;
  detailTab: DetailTab;
  form: ScanForm;
  dialog: Dialog | null;
  toasts: Toast[];
  lang: "fr" | "en";
}

const idleScan: ScanState = {
  running: false, phase: "idle", total: 0, probed: 0, found: 0, analyzed: 0, progress: 0,
  startedAt: "", finishedAt: "",
};

let state: State = {
  ready: false,
  caps: null,
  protocols: [],
  networks: [],
  settings: null,
  scan: idleScan,
  devices: new Map(),
  feed: [],
  monitor: { running: false, lastRun: "", nextRun: "", runs: 0, events: [] },
  history: [],
  listening: false,
  view: "devices",
  tool: "ping",
  toolTarget: "",
  selectedKey: null,
  detailTab: "overview",
  form: { targets: "", iface: "", profile: "standard" },
  dialog: null,
  toasts: [],
  lang: "fr",
};

const listeners = new Set<() => void>();

export function getState(): State {
  return state;
}

export function setState(patch: Partial<State> | ((s: State) => Partial<State>)) {
  const p = typeof patch === "function" ? patch(state) : patch;
  state = { ...state, ...p };
  listeners.forEach((l) => l());
}

function subscribe(l: () => void) {
  listeners.add(l);
  return () => listeners.delete(l);
}

/** Lit une portion de l'état ; le composant se redessine quand elle change. */
export function useStore<T>(selector: (s: State) => T): T {
  return useSyncExternalStore(subscribe, () => selector(state));
}

let toastSeq = 1;

export function toast(kind: Toast["kind"], title: string, body?: string) {
  const id = toastSeq++;
  setState((s) => ({ toasts: [...s.toasts, { id, kind, title, body }] }));
  setTimeout(() => dismissToast(id), kind === "error" ? 9000 : 5000);
}

export function dismissToast(id: number) {
  setState((s) => ({ toasts: s.toasts.filter((t) => t.id !== id) }));
}

/** Insère ou met à jour des fiches. */
export function upsertDevices(list: Device[]) {
  if (!list || list.length === 0) return;
  setState((s) => {
    const next = new Map(s.devices);
    for (const d of list) next.set(d.key, d);
    return { devices: next };
  });
}

export function removeDevices(keys: string[]) {
  setState((s) => {
    const next = new Map(s.devices);
    for (const k of keys) next.delete(k);
    return { devices: next, selectedKey: s.selectedKey && keys.includes(s.selectedKey) ? null : s.selectedKey };
  });
}

const MAX_FEED = 2000;

export function appendFeed(items: FeedItem[]) {
  if (!items || items.length === 0) return;
  setState((s) => {
    const feed = s.feed.concat(items);
    return { feed: feed.length > MAX_FEED ? feed.slice(feed.length - MAX_FEED) : feed };
  });
}

/** Sélectionne un appareil et l'affiche dans la vue principale. */
export function selectDevice(key: string | null, tab?: DetailTab) {
  setState((s) => ({ selectedKey: key, detailTab: tab ?? s.detailTab, view: key && tab ? "devices" : s.view }));
}
