// Vue Historique : scans enregistrés, réouverture et comparaison.
import { useState } from "react";
import { ArrowLeft, GitCompare, History, Trash2 } from "lucide-react";
import { api } from "../api";
import { getState, setState, toast, useStore } from "../store";
import { fmtDateTime, fmtDuration, t, tn, typeLabel } from "../i18n";
import type { Device, ScanDiff } from "../types";
import { changeLabel, displayName, run } from "../lib/util";
import { refreshHistory } from "../App";
import { Badge, Button, Empty } from "../components/ui";
import { TypeIcon } from "../components/Icons";

function DiffDevice({ d, changes }: { d: Device; changes?: string[] }) {
  const lang = getState().lang;
  return (
    <li>
      <TypeIcon type={d.type} />
      <span className="stack">
        <span className="name">{displayName(d) || (d.vendor ? `${typeLabel(d.type)} ${d.vendor}` : typeLabel(d.type))}</span>
        <span className="mono dim small">
          {d.ip}
          {d.mac ? ` · ${d.mac}` : ""}
        </span>
      </span>
      {changes && (
        <span className="diff-changes">
          {changes.map((c) => (
            <Badge key={c} tone={c.startsWith("port-") ? "neutral" : "warn"}>
              {changeLabel(c, lang)}
            </Badge>
          ))}
        </span>
      )}
    </li>
  );
}

function DiffView({ diff, onBack }: { diff: ScanDiff; onBack: () => void }) {
  const empty = !diff.added?.length && !diff.removed?.length && !diff.changed?.length;
  return (
    <div className="view">
      <header className="view-head">
        <div>
          <button type="button" className="link back" onClick={onBack}>
            <ArrowLeft size={14} /> {t("hist.back")}
          </button>
          <h1>
            {fmtDateTime(diff.from.startedAt)} → {fmtDateTime(diff.to.startedAt)}
          </h1>
          <p className="dim">{tn("hist.same", diff.same)}</p>
        </div>
      </header>
      <div className="view-scroll diff">
        {empty && <Empty title={t("hist.nochange")} />}
        {(diff.added ?? []).length > 0 && (
          <section className="card">
            <header className="card-head">
              <h3 className="text-ok">{t("hist.added")}</h3>
              <span className="dim">{diff.added.length}</span>
            </header>
            <ul className="diff-list">
              {diff.added.map((d) => (
                <DiffDevice key={d.id} d={d} />
              ))}
            </ul>
          </section>
        )}
        {(diff.removed ?? []).length > 0 && (
          <section className="card">
            <header className="card-head">
              <h3 className="text-danger">{t("hist.removed")}</h3>
              <span className="dim">{diff.removed.length}</span>
            </header>
            <ul className="diff-list">
              {diff.removed.map((d) => (
                <DiffDevice key={d.id} d={d} />
              ))}
            </ul>
          </section>
        )}
        {(diff.changed ?? []).length > 0 && (
          <section className="card">
            <header className="card-head">
              <h3 className="text-warn">{t("hist.changed")}</h3>
              <span className="dim">{diff.changed.length}</span>
            </header>
            <ul className="diff-list">
              {diff.changed.map((c) => (
                <DiffDevice key={c.after.id} d={c.after} changes={c.changes} />
              ))}
            </ul>
          </section>
        )}
      </div>
    </div>
  );
}

export function HistoryView() {
  const history = useStore((s) => s.history);
  const currentId = useStore((s) => s.scan.id);
  const [picked, setPicked] = useState<string[]>([]);
  const [diff, setDiff] = useState<ScanDiff | null>(null);
  const [busy, setBusy] = useState(false);

  if (diff) return <DiffView diff={diff} onBack={() => setDiff(null)} />;

  if (history.length === 0) {
    return (
      <div className="view view-center">
        <Empty icon={<History size={40} strokeWidth={1.5} />} title={t("hist.empty.title")} body={t("hist.empty.body")} />
      </div>
    );
  }

  const toggle = (id: string) => setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p.slice(-1), id]));

  const compare = async () => {
    const [a, b] = picked.map((id) => history.find((h) => h.id === id)!).sort((x, y) => x.startedAt.localeCompare(y.startedAt));
    setBusy(true);
    const d = await run(api.compare(a.id, b.id));
    setBusy(false);
    if (d) setDiff(d);
  };

  const open = async (id: string, date: string) => {
    await run(api.openScan(id));
    setState({ view: "devices", selectedKey: null });
    toast("info", t("hist.opened", { d: fmtDateTime(date) }));
  };

  const remove = async (id: string) => {
    await run(api.deleteScan(id));
    setPicked((p) => p.filter((x) => x !== id));
    await refreshHistory();
  };

  return (
    <div className="view">
      <header className="view-head">
        <div>
          <h1>{t("nav.history")}</h1>
          <p className="dim">{t("hist.compare.hint")}</p>
        </div>
        <div className="view-head-actions">
          <Button variant="primary" icon={<GitCompare size={15} />} disabled={picked.length !== 2} busy={busy} onClick={compare}>
            {t("hist.compare")}
          </Button>
        </div>
      </header>
      <div className="view-scroll">
        <table className="grid-table history">
          <thead>
            <tr>
              <th className="w-check" />
              <th>{t("hist.date")}</th>
              <th>{t("hist.targets")}</th>
              <th className="right">{t("hist.devices")}</th>
              <th>{t("hist.changes")}</th>
              <th className="right">{t("hist.duration")}</th>
              <th className="w-actions" />
            </tr>
          </thead>
          <tbody>
            {history.map((h) => (
              <tr key={h.id} className={h.id === currentId ? "is-current" : ""}>
                <td className="w-check">
                  <input type="checkbox" checked={picked.includes(h.id)} onChange={() => toggle(h.id)} aria-label={t("hist.compare")} />
                </td>
                <td>
                  <span className="stack">
                    <span>{fmtDateTime(h.startedAt)}</span>
                    <span className="dim small">
                      {h.monitor ? t("hist.monitor") : t("scan.profile." + (h.profile || "standard"))}
                    </span>
                  </span>
                </td>
                <td className="mono">{h.targets}</td>
                <td className="right mono">{h.devices}</td>
                <td>
                  <span className="tags">
                    {h.new > 0 && <Badge tone="ok">+{h.new}</Badge>}
                    {h.changed > 0 && <Badge tone="warn">~{h.changed}</Badge>}
                    {h.gone > 0 && <Badge tone="danger">−{h.gone}</Badge>}
                    {!h.new && !h.changed && !h.gone && <span className="faint">—</span>}
                  </span>
                </td>
                <td className="right dim">{fmtDuration(h.durationMs)}</td>
                <td className="w-actions">
                  <Button size="sm" onClick={() => open(h.id, h.startedAt)}>
                    {t("action.open")}
                  </Button>
                  <Button size="sm" variant="ghost" icon={<Trash2 size={14} />} title={t("action.delete")} onClick={() => remove(h.id)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
