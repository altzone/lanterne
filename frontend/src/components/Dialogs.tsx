// Boîtes de dialogue : ping continu, traceroute, connexion SSH.
import { useEffect, useState } from "react";
import { api, on } from "../api";
import { setState, useStore } from "../store";
import { fmtRtt, t } from "../i18n";
import type { Hop, PingReply } from "../types";
import { run } from "../lib/util";
import { Button, Modal, Spinner } from "./ui";

const close = () => setState({ dialog: null });

// Hauteur du graphique de ping : la première valeur « ronde » qui contient la
// plus longue réponse affichée. Une échelle collée au maximum ferait d'un
// réseau filaire à 1 ou 2 ms une suite de barres pleines.
const PING_SCALES = [5, 10, 20, 50, 100, 200, 500, 1000];
function pingScale(maxMs: number): number {
  return PING_SCALES.find((s) => s >= maxMs) ?? Math.ceil(maxMs / 1000) * 1000;
}

function PingDialog({ ip, name }: { ip: string; name?: string }) {
  const [replies, setReplies] = useState<PingReply[]>([]);

  useEffect(() => {
    const off = on("ping:reply", (r: PingReply) => {
      if (r.ip === ip) setReplies((list) => [...list.slice(-299), r]);
    });
    void run(api.startPing(ip));
    return () => {
      off();
      void api.stopPing(ip).catch(() => undefined);
    };
  }, [ip]);

  const ok = replies.filter((r) => r.ok);
  const rtts = ok.map((r) => r.rttMs ?? 0);
  const lost = replies.length - ok.length;
  const avg = rtts.length ? rtts.reduce((a, b) => a + b, 0) / rtts.length : 0;
  const min = rtts.length ? Math.min(...rtts) : 0;
  const max = rtts.length ? Math.max(...rtts) : 0;
  const last = replies[replies.length - 1];
  const window60 = replies.slice(-60);
  const scale = pingScale(Math.max(0, ...window60.map((r) => r.rttMs ?? 0)));

  return (
    <Modal title={t("ping.title", { ip }) + (name ? ` · ${name}` : "")} onClose={close} width={560}>
      <div className="ping-now">
        {!last ? (
          <Spinner size={20} />
        ) : last.ok ? (
          <span className="ping-value">{fmtRtt(last.rttMs)}</span>
        ) : (
          <span className="ping-value text-danger">{t("ping.timeout")}</span>
        )}
        {last?.ok && last.ttl ? <span className="dim">TTL {last.ttl}</span> : null}
      </div>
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
      </dl>
    </Modal>
  );
}

function TraceDialog({ ip, name }: { ip: string; name?: string }) {
  const [hops, setHops] = useState<Hop[]>([]);
  const [done, setDone] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    let alive = true;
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
    <Modal title={t("trace.title", { ip }) + (name ? ` · ${name}` : "")} onClose={close} width={520}>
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
    </Modal>
  );
}

function SSHDialog({ ip, name }: { ip: string; name?: string }) {
  const [user, setUser] = useState(() => localStorage.getItem("lanterne.sshUser") ?? "");
  const submit = async () => {
    localStorage.setItem("lanterne.sshUser", user.trim());
    await run(api.openSSH(ip, user.trim()));
    close();
  };
  return (
    <Modal
      title={`SSH · ${name || ip}`}
      onClose={close}
      width={400}
      footer={
        <>
          <Button onClick={close}>{t("action.cancel")}</Button>
          <Button variant="primary" onClick={submit}>
            {t("action.open")}
          </Button>
        </>
      }
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void submit();
        }}
      >
        <label className="field">
          <span className="field-label">{t("action.ssh.user")}</span>
          <input type="text" autoFocus spellCheck={false} value={user} placeholder="root" onChange={(e) => setUser(e.target.value)} />
        </label>
        <p className="dim mono small">ssh {user.trim() ? `${user.trim()}@` : ""}{ip}</p>
      </form>
    </Modal>
  );
}

export function Dialogs() {
  const dialog = useStore((s) => s.dialog);
  if (!dialog) return null;
  if (dialog.kind === "ping") return <PingDialog ip={dialog.ip} name={dialog.name} />;
  if (dialog.kind === "trace") return <TraceDialog ip={dialog.ip} name={dialog.name} />;
  return <SSHDialog ip={dialog.ip} name={dialog.name} />;
}
