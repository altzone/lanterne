// Vue Découverte : flux des annonces captées, écoute en direct.
import { useMemo, useState } from "react";
import { Radar } from "lucide-react";
import { api } from "../api";
import { selectDevice, setState, useStore } from "../store";
import { fmtTime, t, tn } from "../i18n";
import { displayName, run } from "../lib/util";
import { Badge, Button, Empty, Toggle } from "../components/ui";

export function FeedView() {
  const feed = useStore((s) => s.feed);
  const devices = useStore((s) => s.devices);
  const listening = useStore((s) => s.listening);
  const protocols = useStore((s) => s.protocols);
  const capture = useStore((s) => s.caps?.capture ?? false);
  const iface = useStore((s) => s.form.iface);
  const [proto, setProto] = useState("");

  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of feed) m.set(f.protocol, (m.get(f.protocol) ?? 0) + 1);
    return m;
  }, [feed]);

  const shown = useMemo(() => {
    const list = proto ? feed.filter((f) => f.protocol === proto) : feed;
    return list.slice(-500).reverse();
  }, [feed, proto]);

  const toggle = async (v: boolean) => {
    if (v) await run(api.startListen(iface));
    else await run(api.stopListen());
    setState({ listening: await api.isListening().catch(() => false) });
  };

  return (
    <div className="view feed">
      <header className="view-head">
        <div>
          <h1>{t("feed.title")}</h1>
          <p className="dim">{tn("feed.count", feed.length)}</p>
        </div>
        <div className="view-head-actions">
          <Toggle checked={listening} onChange={toggle} label={t("feed.listen")} hint={t("feed.listen.hint")} />
          {feed.length > 0 && (
            <Button size="sm" variant="ghost" onClick={() => setState({ feed: [] })}>
              {t("feed.clear")}
            </Button>
          )}
        </div>
      </header>
      <div className="feed-body">
        <div className="feed-main">
          {feed.length === 0 ? (
            <div className="view-center">
              <Empty icon={<Radar size={40} strokeWidth={1.5} />} title={t("feed.empty.title")} body={t("feed.empty.body")} />
            </div>
          ) : (
            <div className="view-scroll">
              <table className="grid-table feed-table">
                <thead>
                  <tr>
                    <th className="w-time">{t("feed.time")}</th>
                    <th className="w-proto">{t("feed.protocol")}</th>
                    <th className="w-src">{t("feed.source")}</th>
                    <th>{t("feed.message")}</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((f, i) => {
                    const d = f.ip ? devices.get(f.ip) : undefined;
                    return (
                      <tr key={f.time + f.protocol + (f.ip ?? "") + i} className={d ? "is-link" : ""} onClick={() => d && selectDevice(d.key, "discovery")}>
                        <td className="w-time mono dim">{fmtTime(f.time)}</td>
                        <td className="w-proto">
                          <Badge tone="accent">{f.protocol}</Badge>
                        </td>
                        <td className="w-src">
                          <span className="stack">
                            <span className="mono">{f.ip || f.mac || "—"}</span>
                            {d && displayName(d) && <span className="dim small truncate">{displayName(d)}</span>}
                          </span>
                        </td>
                        <td>{f.summary}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
        <aside className="feed-side">
          <h4>{t("feed.protocols")}</h4>
          <ul className="proto-list">
            {protocols.map((p) => {
              const n = counts.get(p.id) ?? 0;
              const unavailable = p.needsCapture && !capture;
              return (
                <li key={p.id}>
                  <button
                    type="button"
                    className={`proto-item${proto === p.id ? " is-active" : ""}${unavailable ? " is-off" : ""}`}
                    aria-pressed={proto === p.id}
                    onClick={() => setProto(proto === p.id ? "" : p.id)}
                    title={unavailable ? t("feed.needscapture") : p.transport}
                  >
                    <span className="proto-name">{p.name}</span>
                    {unavailable ? <span className="dim small">Npcap</span> : n > 0 ? <span className="chip-count">{n}</span> : null}
                  </button>
                </li>
              );
            })}
          </ul>
        </aside>
      </div>
    </div>
  );
}
