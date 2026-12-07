// Vue Surveillance : rescans périodiques et journal des événements.
import { useEffect, useState } from "react";
import { Activity, CirclePlus, CircleMinus, RefreshCw, RotateCcw } from "lucide-react";
import { api } from "../api";
import { selectDevice, setState, useStore } from "../store";
import { fmtAgo, fmtDateTime, fmtTime, t, typeLabel } from "../i18n";
import type { MonitorEvent, MonitorSettings } from "../types";
import { changeLabel, displayName, networkLabel, run, scanTarget } from "../lib/util";
import { Button, Dot, Empty, Field, Toggle } from "../components/ui";
import { TypeIcon } from "../components/Icons";
import { getState } from "../store";

const INTERVALS = [2, 5, 10, 15, 30, 60];

function nextIn(iso: string): string {
  if (!iso || iso.startsWith("0001")) return "—";
  const s = Math.round((new Date(iso).getTime() - Date.now()) / 1000);
  if (s <= 0) return t("time.now");
  if (s < 90) return t("time.in.sec", { n: s });
  return t("time.in.min", { n: Math.round(s / 60) });
}

function EventRow({ e }: { e: MonitorEvent }) {
  const devices = getState().devices;
  const d = e.device;
  const icon =
    e.kind === "new" ? <CirclePlus size={16} className="text-ok" /> : e.kind === "gone" ? <CircleMinus size={16} className="text-danger" /> : e.kind === "back" ? <RotateCcw size={16} className="text-info" /> : <RefreshCw size={16} className="text-warn" />;
  const live = devices.get(d.key) ?? devices.get(d.ip);
  return (
    <li className={live ? "is-link" : ""} onClick={() => live && selectDevice(live.key, "overview")}>
      {icon}
      <span className="mono dim ev-time" title={fmtDateTime(e.time)}>{fmtTime(e.time)}</span>
      <strong className="ev-kind">{t("mon.ev." + e.kind)}</strong>
      <span className="cell-name">
        <TypeIcon type={d.type} />
        <span className="name truncate">{displayName(d) || (d.vendor ? `${typeLabel(d.type)} ${d.vendor}` : typeLabel(d.type))}</span>
        <span className="mono dim">{d.ip}</span>
      </span>
      {(e.detail ?? []).length > 0 && <span className="dim small truncate">{e.detail!.map((c) => changeLabel(c, getState().lang)).join(" · ")}</span>}
    </li>
  );
}

export function MonitorView() {
  const monitor = useStore((s) => s.monitor);
  const settings = useStore((s) => s.settings);
  const form = useStore((s) => s.form);
  const networks = useStore((s) => s.networks);
  const [cfg, setCfg] = useState<MonitorSettings>(() => ({
    ...(settings?.monitor ?? { enabled: false, intervalMin: 10, notifyNew: true, notifyGone: false, notifyChanged: false }),
    targets: settings?.monitor.targets || form.targets,
    interface: settings?.monitor.interface || form.iface,
  }));
  const [, tick] = useState(0);

  useEffect(() => {
    if (!monitor.running) return;
    const id = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(id);
  }, [monitor.running]);

  const start = async () => {
    const m = await run(api.startMonitor({ ...cfg, enabled: true }));
    if (m) setState({ monitor: m, settings: await api.settings() });
  };
  const stop = async () => {
    const m = await run(api.stopMonitor());
    if (m) setState({ monitor: m, settings: await api.settings() });
  };

  const events = [...(monitor.events ?? [])].reverse();
  const locked = monitor.running;

  return (
    <div className="view">
      <header className="view-head">
        <div>
          <h1>{t("mon.title")}</h1>
          <p className="dim measure">{t("mon.intro")}</p>
        </div>
      </header>
      <div className="view-scroll monitor">
        <section className="card">
          <header className="card-head">
            <h3>
              <Dot tone={monitor.running ? "ok" : "off"} /> {monitor.running ? t("mon.running") : t("mon.stopped")}
            </h3>
            {monitor.running ? (
              <Button variant="danger" onClick={stop}>
                {t("mon.stop")}
              </Button>
            ) : (
              <Button variant="primary" icon={<Activity size={15} />} disabled={!cfg.targets?.trim()} onClick={start}>
                {t("mon.start")}
              </Button>
            )}
          </header>
          <div className="form-grid">
            <Field label={t("scan.network")}>
              <select value={cfg.interface ?? ""} disabled={locked} onChange={(e) => {
                const n = networks.find((x) => x.name === e.target.value);
                setCfg({ ...cfg, interface: e.target.value, targets: n ? scanTarget(n) : cfg.targets });
              }}>
                {networks.map((n) => (
                  <option key={n.name + n.ip} value={n.name}>
                    {networkLabel(n)}
                  </option>
                ))}
              </select>
            </Field>
            <Field label={t("mon.targets")}>
              <input type="text" className="mono" spellCheck={false} disabled={locked} value={cfg.targets ?? ""} onChange={(e) => setCfg({ ...cfg, targets: e.target.value })} />
            </Field>
            <Field label={t("mon.interval")}>
              <select value={cfg.intervalMin} disabled={locked} onChange={(e) => setCfg({ ...cfg, intervalMin: Number(e.target.value) })}>
                {INTERVALS.map((n) => (
                  <option key={n} value={n}>
                    {t("mon.minutes", { n })}
                  </option>
                ))}
              </select>
            </Field>
          </div>
          <div className="form-stack">
            <span className="field-label">{t("mon.notify")}</span>
            <Toggle checked={cfg.notifyNew} disabled={locked} onChange={(v) => setCfg({ ...cfg, notifyNew: v })} label={t("mon.notify.new")} />
            <Toggle checked={cfg.notifyGone} disabled={locked} onChange={(v) => setCfg({ ...cfg, notifyGone: v })} label={t("mon.notify.gone")} />
            <Toggle checked={cfg.notifyChanged} disabled={locked} onChange={(v) => setCfg({ ...cfg, notifyChanged: v })} label={t("mon.notify.changed")} />
          </div>
          {monitor.running && (
            <dl className="stats">
              <div>
                <dt>{t("mon.runs")}</dt>
                <dd>{monitor.runs}</dd>
              </div>
              <div>
                <dt>{t("mon.lastrun")}</dt>
                <dd>{fmtAgo(monitor.lastRun)}</dd>
              </div>
              <div>
                <dt>{t("mon.nextrun")}</dt>
                <dd>{nextIn(monitor.nextRun)}</dd>
              </div>
            </dl>
          )}
          {monitor.lastError && <p className="text-danger">{monitorError(monitor.lastError)}</p>}
        </section>

        <section className="card">
          <header className="card-head">
            <h3>{t("mon.events")}</h3>
            <span className="dim">{events.length || ""}</span>
          </header>
          {events.length === 0 ? (
            <Empty title={t("mon.noevents")} />
          ) : (
            <ul className="events">
              {events.map((e, i) => (
                <EventRow key={e.time + e.device.id + e.kind + i} e={e} />
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  );
}

/** Raison d'un passage sans résultat : un code du moteur, sinon son message. */
function monitorError(code: string): string {
  return ["away", "othernet", "silent"].includes(code) ? t(`mon.err.${code}`) : code;
}
