// Ping continu et traceroute : le contenu commun à la fenêtre ouverte depuis
// un appareil et à la boîte à outils.
import { useEffect, useState } from "react";
import { api, on } from "../api";
import { fmtRtt, t } from "../i18n";
import type { Hop, PingMode, PingReply } from "../types";
import { Segmented, Spinner } from "./ui";

// Hauteur du graphique de ping : la première valeur « ronde » qui contient la
// plus longue réponse affichée. Une échelle collée au maximum ferait d'un
// réseau filaire à 1 ou 2 ms une suite de barres pleines.
const PING_SCALES = [5, 10, 20, 50, 100, 200, 500, 1000];
function pingScale(maxMs: number): number {
  return PING_SCALES.find((s) => s >= maxMs) ?? Math.ceil(maxMs / 1000) * 1000;
}

/** Ce qui a répondu, en clair : « ICMP · TTL 64 », « ARP · AA:BB:… », « TCP 443 · ouvert ». */
function methodLine(r: PingReply): string {
  if (r.method === "arp") return r.mac ? `ARP · ${r.mac}` : "ARP";
  if (r.method === "tcp") return `TCP ${r.port ?? ""} · ${t(r.open ? "ping.tcp.open" : "ping.tcp.refused")}`;
  return r.ttl ? `ICMP · TTL ${r.ttl}` : "ICMP";
}

export function PingPanel({ ip }: { ip: string }) {
  const [mode, setMode] = useState<PingMode>("auto");
  const [portText, setPortText] = useState("");
  const [port, setPort] = useState(0);
  const [replies, setReplies] = useState<PingReply[]>([]);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    setReplies([]);
    setError("");
    const off = on("ping:reply", (r: PingReply) => {
      if (r.ip === ip && alive) setReplies((list) => [...list.slice(-299), r]);
    });
    api.startPing(ip, mode, mode === "tcp" ? port : 0).catch((e) => alive && setError(e?.message ?? String(e)));
    return () => {
      alive = false;
      off();
      void api.stopPing(ip).catch(() => undefined);
    };
  }, [ip, mode, port]);

  const applyPort = () => {
    const n = Number(portText);
    setPort(Number.isInteger(n) && n > 0 && n <= 65535 ? n : 0);
  };

  const ok = replies.filter((r) => r.ok);
  const rtts = ok.map((r) => r.rttMs ?? 0);
  const lost = replies.length - ok.length;
  const avg = rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : 0;
  const min = rtts.length ? Math.min(...rtts) : 0;
  const max = rtts.length ? Math.max(...rtts) : 0;
  // Gigue : écart moyen entre deux réponses qui se suivent.
  const jitter = rtts.length > 1 ? rtts.slice(1).reduce((sum, v, i) => sum + Math.abs(v - rtts[i]), 0) / (rtts.length - 1) : 0;
  const last = replies[replies.length - 1];
  const lastOk = ok[ok.length - 1];
  const window60 = replies.slice(-60);
  const scale = pingScale(Math.max(0, ...window60.map((r) => r.rttMs ?? 0)));
  const fallback = mode === "auto" && lastOk && lastOk.method !== "icmp";

  return (
    <div className="ping-panel">
      <div className="ping-modes">
        <Segmented<PingMode>
          value={mode}
          label={t("ping.mode")}
          onChange={setMode}
          options={[
            { value: "auto", label: t("ping.mode.auto"), title: t("ping.mode.auto.hint") },
            { value: "icmp", label: "ICMP", title: t("ping.mode.icmp.hint") },
            { value: "arp", label: "ARP", title: t("ping.mode.arp.hint") },
            { value: "tcp", label: "TCP", title: t("ping.mode.tcp.hint") },
          ]}
        />
        {mode === "tcp" && (
          <form
            className="ping-port"
            onSubmit={(e) => {
              e.preventDefault();
              applyPort();
            }}
          >
            <label>
              <span className="dim small">{t("ping.port")}</span>
              <input type="text" inputMode="numeric" className="mono" spellCheck={false} value={portText} placeholder={t("ping.port.auto")} onChange={(e) => setPortText(e.target.value)} onBlur={applyPort} />
            </label>
          </form>
        )}
      </div>
      {error ? (
        <p className="tool-error">{error}</p>
      ) : (
        <>
          <div className="ping-now">
            {!last ? (
              <Spinner size={20} />
            ) : last.ok ? (
              <span className="ping-value">{fmtRtt(last.rttMs)}</span>
            ) : (
              <span className="ping-value text-danger">{t("ping.timeout")}</span>
            )}
            {last?.ok ? <span className="dim mono">{methodLine(last)}</span> : null}
          </div>
          {fallback && <p className="hint ping-hint">{t(lastOk.method === "arp" ? "ping.fallback.arp" : "ping.fallback.tcp")}</p>}
          <div className="ping-chart" aria-hidden>
            <span className="ping-scale">{fmtRtt(scale)}</span>
            <div className="ping-bars">
              {Array.from({ length: 60 }).map((_, i) => {
                const r = window60[i - (60 - window60.length)];
                if (!r) return <span key={i} className="ping-bar is-blank" />;
                if (!r.ok) return <span key={i} className="ping-bar is-lost" title={t("ping.timeout")} />;
                return <span key={i} className="ping-bar" style={{ height: `${Math.max(4, ((r.rttMs ?? 0) / scale) * 100)}%` }} title={fmtRtt(r.rttMs)} />;
              })}
            </div>
          </div>
          <dl className="stats">
            <div>
              <dt>{t("ping.sent")}</dt>
              <dd>{replies.length}</dd>
            </div>
            <div>
              <dt>{t("ping.lost")}</dt>
              <dd className={lost ? "text-danger" : ""}>
                {lost}
                {replies.length ? ` (${Math.round((lost / replies.length) * 100)} %)` : ""}
              </dd>
            </div>
            <div>
              <dt>{t("ping.avg")}</dt>
              <dd>{rtts.length ? fmtRtt(avg) : "—"}</dd>
            </div>
            <div>
              <dt>{t("ping.minmax")}</dt>
              <dd>{rtts.length ? `${fmtRtt(min)} / ${fmtRtt(max)}` : "—"}</dd>
            </div>
            <div>
              <dt>{t("ping.jitter")}</dt>
              <dd>{rtts.length > 1 ? fmtRtt(Math.max(jitter, 0.01)) : "—"}</dd>
            </div>
          </dl>
        </>
      )}
    </div>
  );
}

export function TracePanel({ ip }: { ip: string }) {
  const [hops, setHops] = useState<Hop[]>([]);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
    setHops([]);
    setDone(false);
    setError("");
    const off = on("trace:hop", (e: { ip: string; hop: Hop }) => {
      if (e.ip === ip && alive) setHops((list) => (list.some((h) => h.n === e.hop.n) ? list : [...list, e.hop]));
    });
    api
      .traceroute(ip)
      .then((all) => alive && all && setHops(all))
      .catch((e) => alive && setError(e?.message ?? String(e)))
      .finally(() => alive && setDone(true));
    return () => {
      alive = false;
      off();
    };
  }, [ip]);

  return (
    <>
      <ol className="hops">
        {hops.map((h) => (
          <li key={h.n} className={h.final ? "is-final" : ""}>
            <span className="hop-n">{h.n}</span>
            <span className="mono hop-ip">{h.timeout || !h.ip ? "* * *" : h.ip}</span>
            <span className="mono dim">{h.timeout ? "" : fmtRtt(h.rttMs)}</span>
          </li>
        ))}
      </ol>
      {!done && (
        <p className="dim trace-running">
          <Spinner size={14} /> {t("trace.running")}
        </p>
      )}
      {error && <p className="text-danger">{error}</p>}
    </>
  );
}
