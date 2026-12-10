// Sessions de terminal : chaque session garde son écran (xterm.js) hors de
// React, pour continuer à recevoir pendant qu'une autre vue est affichée.
import { Terminal } from "@xterm/xterm";
import type { ITheme } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api, on } from "../api";
import { getState, setState } from "../store";
import type { TermTab } from "../store";
import { t } from "../i18n";
import type { TermResult, TermSpec } from "../types";
import { copyText, run } from "./util";

interface Live {
  id: string;
  spec: TermSpec;
  term: Terminal;
  fit: FitAddon;
  el: HTMLDivElement;
  /** L'écran a été installé dans la page au moins une fois. */
  opened: boolean;
  /** Sortie reçue avant l'installation de l'écran. */
  pending: Uint8Array[];
  alive: boolean;
  /** Frappe en attente d'envoi : un seul appel à la fois, pour garder l'ordre. */
  queue: string;
  sending: boolean;
}

const live = new Map<string, Live>();
let counter = 0;

const DARK: ITheme = {
  background: "#0c0f14", foreground: "#dfe3ea", cursor: "#f5a524", cursorAccent: "#0c0f14",
  selectionBackground: "rgba(245, 165, 36, 0.32)",
  black: "#1c212b", red: "#f4706a", green: "#3fb950", yellow: "#e3b341", blue: "#6cb6ff", magenta: "#b99cf5", cyan: "#56c7d4", white: "#c9d1dc",
  brightBlack: "#6b7486", brightRed: "#ff8e88", brightGreen: "#63d27a", brightYellow: "#f5cb5c", brightBlue: "#9acbff", brightMagenta: "#d0bbff", brightCyan: "#86e0ea", brightWhite: "#ffffff",
};

const LIGHT: ITheme = {
  background: "#ffffff", foreground: "#1a1f29", cursor: "#9a5b00", cursorAccent: "#ffffff",
  selectionBackground: "rgba(240, 160, 28, 0.3)",
  black: "#1a1f29", red: "#cf222e", green: "#1a7f37", yellow: "#8f5d00", blue: "#0b63c5", magenta: "#7241d0", cyan: "#0f7d8c", white: "#586172",
  brightBlack: "#8a93a3", brightRed: "#a40e26", brightGreen: "#116329", brightYellow: "#6f4700", brightBlue: "#0550ae", brightMagenta: "#5a2fb5", brightCyan: "#0a6470", brightWhite: "#3a4252",
};

const theme = (): ITheme => (document.documentElement.dataset.theme === "light" ? LIGHT : DARK);

// Le thème de l'application peut changer pendant qu'une session est ouverte.
new MutationObserver(() => {
  for (const l of live.values()) l.term.options.theme = theme();
}).observe(document.documentElement, { attributes: true, attributeFilter: ["data-theme"] });

function decode(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function patchTab(id: string, patch: Partial<TermTab>) {
  setState((s) => ({ terms: s.terms.map((x) => (x.id === id ? { ...x, ...patch } : x)) }));
}

on("term:data", (m: { id: string; data: string }) => {
  const l = live.get(m.id);
  if (!l) return;
  const bytes = decode(m.data);
  if (l.opened) l.term.write(bytes);
  else l.pending.push(bytes);
});

on("term:closed", (m: { id: string; error?: string; lost?: boolean }) => {
  const l = live.get(m.id);
  if (!l || !l.alive) return;
  l.alive = false;
  l.queue = "";
  const text = m.lost ? t("term.lost") : m.error ? m.error : t("term.ended");
  note(l, text, !!m.error);
  patchTab(m.id, { status: "closed", error: m.error ? text : undefined });
});

/** Écrit une ligne de Lanterne dans l'écran, distincte de la sortie de l'appareil. */
function note(l: Live, text: string, bad = false) {
  const line = new TextEncoder().encode(`\r\n\x1b[0m\x1b[${bad ? "31" : "2"}m— ${text} —\x1b[0m\r\n`);
  if (l.opened) l.term.write(line);
  else l.pending.push(line);
}

function send(l: Live, data: string) {
  if (!l.alive) return;
  l.queue += data;
  if (l.sending) return;
  l.sending = true;
  void (async () => {
    while (l.queue && l.alive) {
      const chunk = l.queue;
      l.queue = "";
      try {
        await api.termWrite(l.id, chunk);
      } catch {
        break;
      }
    }
    l.queue = "";
    l.sending = false;
  })();
}

function create(spec: TermSpec): Live {
  const id = `t${Date.now().toString(36)}-${++counter}`;
  const term = new Terminal({
    cursorBlink: true,
    fontFamily: '"Cascadia Mono", "Cascadia Code", Consolas, "SF Mono", ui-monospace, "DejaVu Sans Mono", monospace',
    fontSize: 13,
    lineHeight: 1.15,
    scrollback: 10000,
    theme: theme(),
  });
  const fit = new FitAddon();
  term.loadAddon(fit);
  const el = document.createElement("div");
  el.className = "term-screen";
  const l: Live = { id, spec, term, fit, el, opened: false, pending: [], alive: false, queue: "", sending: false };

  term.onData((data) => send(l, data));
  term.onResize(({ cols, rows }) => {
    if (l.alive) void api.termResize(l.id, cols, rows).catch(() => {});
  });
  // Raccourcis de copie et de collage, comme dans le Terminal Windows ou
  // celui du Mac (Cmd+C, Cmd+V ; Ctrl+C y reste toujours l'interruption).
  // Pour coller, il suffit de laisser faire le navigateur : xterm reçoit le
  // texte.
  const mac = getState().caps?.os === "darwin";
  term.attachCustomKeyEventHandler((e) => {
    if (e.type !== "keydown") return true;
    const key = e.key.toLowerCase();
    if (mac && e.metaKey) {
      if (key === "c" && term.hasSelection()) {
        copySelection(id);
        e.preventDefault();
        return false;
      }
      // Cmd+V et les autres raccourcis du Mac restent au système.
      return false;
    }
    const copy = (e.ctrlKey && e.shiftKey && key === "c") || (e.ctrlKey && !e.shiftKey && key === "insert") || (!mac && e.ctrlKey && !e.shiftKey && !e.altKey && key === "c" && term.hasSelection());
    if (copy) {
      copySelection(id);
      e.preventDefault();
      return false;
    }
    const paste = (e.ctrlKey && key === "v") || (e.shiftKey && !e.ctrlKey && key === "insert");
    return !paste;
  });
  // Clic droit : copie la sélection s'il y en a une, sinon colle (comme PuTTY).
  el.addEventListener("contextmenu", (e) => {
    e.preventDefault();
    if (term.hasSelection()) copySelection(id);
    else void pasteInto(id);
  });
  live.set(id, l);
  return l;
}

function dispose(l: Live) {
  live.delete(l.id);
  l.alive = false;
  l.term.dispose();
  l.el.remove();
}

function request(l: Live) {
  return api.termOpen({
    ...l.spec,
    id: l.id,
    cols: l.opened ? l.term.cols : 80,
    rows: l.opened ? l.term.rows : 24,
    english: getState().lang === "en",
  });
}

export function termTitle(spec: { name?: string; host: string }): string {
  return spec.name?.trim() || spec.host;
}

/**
 * Ouvre une session. Un statut autre que « ok » n'ouvre rien : l'appelant
 * pose la question correspondante puis rappelle.
 */
export async function openTerminal(spec: TermSpec): Promise<TermResult> {
  const l = create(spec);
  let res: TermResult;
  try {
    l.alive = true; // la sortie peut arriver avant la réponse
    res = await request(l);
  } catch (e) {
    dispose(l);
    throw e;
  }
  if (res.status !== "ok") {
    dispose(l);
    return res;
  }
  const tab: TermTab = {
    id: l.id, title: termTitle(spec), protocol: spec.protocol, host: spec.host, port: spec.port, user: spec.user,
    status: "open", demo: !!res.demo, legacy: spec.legacy,
  };
  setState((s) => ({ terms: [...s.terms, tab], termActive: l.id, view: "terminal" }));
  return res;
}

/** Rouvre une session fermée dans le même onglet, en gardant l'écran. */
export async function reconnectTerminal(id: string): Promise<void> {
  const l = live.get(id);
  if (!l || l.alive) return;
  note(l, t("term.reconnecting"));
  l.alive = true;
  try {
    const res = await request(l);
    if (res.status === "ok") {
      patchTab(id, { status: "open", error: undefined });
      l.term.focus();
      return;
    }
    l.alive = false;
    note(l, t(`term.reconnect.${res.status}`), true);
  } catch (e: any) {
    l.alive = false;
    note(l, e?.message ?? String(e), true);
  }
}

/** Ferme la session et son onglet. */
export function closeTerminal(id: string) {
  const l = live.get(id);
  if (l) {
    if (l.alive) void api.termClose(id).catch(() => {});
    dispose(l);
  }
  setState((s) => {
    const terms = s.terms.filter((x) => x.id !== id);
    const at = s.terms.findIndex((x) => x.id === id);
    const next = terms[Math.min(at, terms.length - 1)];
    return { terms, termActive: s.termActive === id ? next?.id ?? "" : s.termActive };
  });
}

/** Installe l'écran d'une session dans la page ; retourne la fonction de retrait. */
export function attachTerminal(id: string, host: HTMLElement): () => void {
  const l = live.get(id);
  if (!l) return () => {};
  host.replaceChildren(l.el);
  if (!l.opened) {
    l.term.open(l.el);
    l.opened = true;
    for (const chunk of l.pending) l.term.write(chunk);
    l.pending = [];
  }
  const fit = () => {
    if (!l.el.isConnected || host.clientWidth < 40 || host.clientHeight < 20) return;
    try {
      l.fit.fit();
    } catch {
      /* écran pas encore mesurable */
    }
  };
  fit();
  // Les polices peuvent finir de charger après le premier calcul.
  const later = window.setTimeout(fit, 120);
  const observer = new ResizeObserver(() => fit());
  observer.observe(host);
  l.term.focus();
  // La taille réelle n'est connue qu'ici : l'annoncer à l'appareil.
  if (l.alive) void api.termResize(l.id, l.term.cols, l.term.rows).catch(() => {});
  return () => {
    window.clearTimeout(later);
    observer.disconnect();
    if (l.el.parentElement === host) l.el.remove();
  };
}

export function focusTerminal(id: string) {
  live.get(id)?.term.focus();
}

export function copySelection(id: string) {
  const l = live.get(id);
  const text = l?.term.getSelection();
  if (!l || !text) return;
  void copyText(text, t("term.copied"));
  l.term.clearSelection();
}

export async function pasteInto(id: string) {
  const l = live.get(id);
  if (!l || !l.alive) return;
  const text = await api.clipboardText();
  if (text) l.term.paste(text);
  l.term.focus();
}

export function clearTerminal(id: string) {
  const l = live.get(id);
  l?.term.clear();
  l?.term.focus();
}

/** Texte de l'écran et de son historique, lignes repliées recollées. */
export function terminalText(id: string): string {
  const l = live.get(id);
  if (!l) return "";
  const buffer = l.term.buffer.active;
  const lines: string[] = [];
  for (let i = 0; i < buffer.length; i++) {
    const line = buffer.getLine(i);
    if (!line) continue;
    const text = line.translateToString(true);
    if (line.isWrapped && lines.length) lines[lines.length - 1] += text;
    else lines.push(text);
  }
  while (lines.length && !lines[lines.length - 1].trim()) lines.pop();
  return lines.join("\n") + "\n";
}

export async function saveTerminal(id: string) {
  const l = live.get(id);
  if (!l) return;
  const path = await run(api.saveTerminalLog(l.spec.host, terminalText(id)));
  if (path) await run(Promise.resolve(), t("term.saved"));
}

export function openExternal(spec: { protocol: string; host: string; port: number; user: string }) {
  return run(api.openExternalTerminal(spec.protocol, spec.host, spec.port, spec.user));
}

export function liveSpec(id: string): TermSpec | undefined {
  return live.get(id)?.spec;
}
