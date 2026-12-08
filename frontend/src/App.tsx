// Racine de l'interface : chargement initial, événements du moteur, mise en page.
import { useEffect } from "react";
import { api, on } from "./api";
import { appendFeed, getState, removeDevices, setState, toast, upsertDevices, useStore } from "./store";
import { fmtDuration, resolveLang, t, tn } from "./i18n";
import type { Device, ScanState, Settings } from "./types";
import { Sidebar } from "./components/Sidebar";
import { ScanBar } from "./components/ScanBar";
import { StatusBar } from "./components/StatusBar";
import { Toasts } from "./components/Toasts";
import { Dialogs } from "./components/Dialogs";
import { DevicesView } from "./views/DevicesView";
import { TopologyView } from "./views/TopologyView";
import { FeedView } from "./views/FeedView";
import { CertsView } from "./views/CertsView";
import { SharesView } from "./views/SharesView";
import { HistoryView } from "./views/HistoryView";
import { MonitorView } from "./views/MonitorView";
import { ToolsView } from "./views/ToolsView";
import { TerminalView } from "./views/TerminalView";
import { SettingsView } from "./views/SettingsView";
import { Logo } from "./components/Icons";
import { dataProblemText, scanTarget } from "./lib/util";
import { CrashNotice } from "./components/CrashNotice";

const darkQuery = window.matchMedia("(prefers-color-scheme: dark)");

function applyTheme(settings: Settings | null) {
  const pref = settings?.theme ?? "auto";
  const dark = pref === "dark" || (pref !== "light" && darkQuery.matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

/** Applique des réglages reçus du moteur (thème, langue). */
export function applySettings(settings: Settings) {
  const lang = resolveLang(settings.language);
  document.documentElement.lang = lang;
  setState({ settings, lang });
  applyTheme(settings);
}

async function safe<T>(p: Promise<T>, fallback: T): Promise<T> {
  try {
    const v = await p;
    return v ?? fallback;
  } catch (e) {
    console.error(e);
    return fallback;
  }
}

export async function refreshHistory() {
  setState({ history: await safe(api.history(), []) });
}

async function boot() {
  const settings = await api.settings();
  applySettings(settings);
  // Sessions de terminal d'avant un rechargement : plus personne ne les affiche.
  void api.termCloseAll().catch(() => {});

  const [caps, protocols, networks, scan, devices, feed, history, monitor, listening] = await Promise.all([
    safe(api.capabilities(), null),
    safe(api.protocols(), []),
    safe(api.networks(), []),
    safe(api.scanState(), getState().scan),
    safe(api.devices(), [] as Device[]),
    safe(api.feed(), []),
    safe(api.history(), []),
    safe(api.monitorState(), getState().monitor),
    safe(api.isListening(), false),
  ]);

  const net = networks.find((n) => n.isDefault) ?? networks[0];
  const map = new Map<string, Device>();
  for (const d of devices) map.set(d.key, d);
  setState({
    ready: true,
    caps,
    protocols: protocols ?? [],
    networks,
    scan,
    devices: map,
    feed,
    history,
    monitor,
    listening,
    form: {
      targets: scan.running && scan.targets ? scan.targets : net ? scanTarget(net) : "",
      iface: net?.name ?? "",
      profile: settings.profile || "standard",
    },
  });
  // Un fichier de données illisible au lancement : le dire tout de suite,
  // le détail reste dans Réglages → Données.
  for (const p of caps?.dataProblems ?? []) toast("error", t("set.data.problem.title"), dataProblemText(p));
}

function onScanState(next: ScanState) {
  const prev = getState().scan;
  setState({ scan: next });
  if (prev.running && !next.running) {
    void refreshHistory();
    if (!next.monitor) {
      if (next.phase === "done") {
        toast("success", t("phase.done"), tn("scan.summary", getState().devices.size, { d: fmtDuration(next.durationMs) }));
      } else if (next.phase === "error") {
        toast("error", t("phase.error"), next.error);
      }
    }
  }
}

export function App() {
  const ready = useStore((s) => s.ready);
  const lang = useStore((s) => s.lang);
  const view = useStore((s) => s.view);

  useEffect(() => {
    const off = [
      on("scan:state", onScanState),
      on("scan:reset", () => setState((s) => ({ devices: new Map(), feed: [], caps: s.caps ? { ...s.caps, demo: false } : s.caps }))),
      on("scan:devices", (list: Device[]) => upsertDevices(list)),
      on("scan:removed", (keys: string[]) => removeDevices(keys ?? [])),
      on("feed:items", appendFeed),
      on("monitor:state", (m) => setState({ monitor: m })),
      on("monitor:events", async () => setState({ monitor: await safe(api.monitorState(), getState().monitor) })),
      on("notify", (n: { title: string; body?: string }) => toast("info", n.title, n.body)),
      on("dev:open", (d: { url: string }) => toast("info", t("action.launched"), d.url)),
      on("dev:launch", (d: { name: string; args?: string[] }) => toast("info", t("action.launched"), [d.name, ...(d.args ?? [])].join(" "))),
    ];
    boot().catch((e) => toast("error", t("common.error"), e?.message ?? String(e)));
    const themeChange = () => applyTheme(getState().settings);
    darkQuery.addEventListener("change", themeChange);
    return () => {
      off.forEach((f) => f());
      darkQuery.removeEventListener("change", themeChange);
    };
  }, []);

  if (!ready) {
    return (
      <div className="splash">
        <Logo size={40} />
        <span>Lanterne</span>
      </div>
    );
  }

  return (
    <div className="app" key={lang}>
      <Sidebar />
      <div className="main">
        <CrashNotice />
        <ScanBar />
        <div className="content">
          {view === "devices" && <DevicesView />}
          {view === "topology" && <TopologyView />}
          {view === "feed" && <FeedView />}
          {view === "certs" && <CertsView />}
          {view === "shares" && <SharesView />}
          {view === "history" && <HistoryView />}
          {view === "tools" && <ToolsView />}
          {view === "terminal" && <TerminalView />}
          {view === "monitor" && <MonitorView />}
          {view === "settings" && <SettingsView />}
        </div>
        <StatusBar />
      </div>
      <Dialogs />
      <Toasts />
    </div>
  );
}
