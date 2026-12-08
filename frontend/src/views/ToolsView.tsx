// Vue Outils : la boîte à outils de l'administrateur. Chaque outil vise une
// adresse du scan ou une cible saisie à la main ; tout reste en lecture.
import { useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { Activity, Calculator, Fingerprint, Globe, LayoutGrid, Play, Plug, Power, Radio, Route, Square } from "lucide-react";
import { api, on } from "../api";
import { setState, useStore } from "../store";
import type { ToolId } from "../store";
import { fmtNumber, fmtRtt, has, t, tn } from "../i18n";
import type { AddressPlan, DNSAnswer, MACLookup, PortCheck, PortState, Subnet, ToolTarget, UDPScan, UDPService, WakeResult } from "../types";
import { copyText, displayName, ipToNum } from "../lib/util";
import { Badge, Button, Empty, KV, Spinner } from "../components/ui";
import { PingPanel, TracePanel } from "../components/NetPanels";

const TOOLS: { id: ToolId; icon: ReactNode }[] = [
  { id: "ping", icon: <Activity size={17} /> },
  { id: "trace", icon: <Route size={17} /> },
  { id: "ports", icon: <Plug size={17} /> },
  { id: "udp", icon: <Radio size={17} /> },
  { id: "dns", icon: <Globe size={17} /> },
  { id: "wake", icon: <Power size={17} /> },
  { id: "plan", icon: <LayoutGrid size={17} /> },
  { id: "subnet", icon: <Calculator size={17} /> },
  { id: "mac", icon: <Fingerprint size={17} /> },
];

const errorText = (e: any): string => e?.message ?? String(e);

/** Liste des appareils connus, proposée à la saisie d'une cible. */
function DeviceOptions({ id, withMac }: { id: string; withMac?: boolean }) {
  const devices = useStore((s) => s.devices);
  const list = useMemo(
    () =>
      [...devices.values()]
        .filter((d) => d.status !== "gone" && (!withMac || d.mac))
        .sort((a, b) => ipToNum(a.ip) - ipToNum(b.ip))
        .slice(0, 400),
    [devices, withMac],
  );
  return (
    <datalist id={id}>
      {list.map((d) => (
        <option key={d.key} value={withMac ? d.mac : d.ip}>
          {withMac ? `${displayName(d) || d.ip} — ${d.ip}` : displayName(d)}
        </option>
      ))}
    </datalist>
  );
}

/** Saisie de la cible commune aux outils qui visent un hôte. */
function TargetForm({ onRun, onStop, busy, running, children, runLabel }: {
  onRun: (target: ToolTarget) => void;
  onStop?: () => void;
  busy?: boolean;
  running?: boolean;
  children?: ReactNode;
  runLabel?: string;
}) {
  const text = useStore((s) => s.toolTarget);
  const [resolving, setResolving] = useState(false);
  const [error, setError] = useState("");
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (resolving || busy) return;
    setError("");
    setResolving(true);
    try {
      onRun(await api.resolveTarget(text));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setResolving(false);
    }
  };
  return (
    <form className="tool-form" onSubmit={submit}>
      <label className="field tool-target">
        <span className="field-label">{t("tools.target")}</span>
        <input
          type="text"
          className="mono"
          list="tool-devices"
          spellCheck={false}
          autoComplete="off"
          value={text}
          placeholder={t("tools.target.placeholder")}
          onChange={(e) => setState({ toolTarget: e.target.value })}
        />
        <DeviceOptions id="tool-devices" />
      </label>
      {children}
      <div className="tool-actions">
        {running && onStop ? (
          <Button icon={<Square size={14} />} onClick={onStop}>
            {t("tools.stop")}
          </Button>
        ) : (
          <Button type="submit" variant="primary" icon={<Play size={14} />} busy={resolving || busy} disabled={!text.trim()}>
            {runLabel ?? t("tools.run")}
          </Button>
        )}
      </div>
      {error && <p className="tool-error tool-form-error">{error}</p>}
    </form>
  );
}

function TargetLine({ target }: { target: ToolTarget }) {
  return (
    <p className="tool-target-line">
      <span className="mono">{target.ip}</span>
      {target.name && <strong>{target.name}</strong>}
      {target.known ? <Badge tone="ok">{t("tools.known")}</Badge> : <Badge>{t("tools.unknown")}</Badge>}
      {!target.onLink && <span className="dim small">{t("tools.offlink")}</span>}
    </p>
  );
}

// --- Ping et traceroute ----------------------------------------------------

function PingTool() {
  const [target, setTarget] = useState<ToolTarget | null>(null);
  return (
    <>
      <TargetForm onRun={setTarget} running={!!target} onStop={() => setTarget(null)} />
      {target && (
        <>
          <TargetLine target={target} />
          <PingPanel key={target.ip} ip={target.ip} />
        </>
      )}
    </>
  );
}

function TraceTool() {
  const [run, setRun] = useState<{ target: ToolTarget; n: number } | null>(null);
  return (
    <>
      <TargetForm onRun={(target) => setRun((r) => ({ target, n: (r?.n ?? 0) + 1 }))} />
      {run && (
        <>
          <TargetLine target={run.target} />
          <TracePanel key={run.n} ip={run.target.ip} />
        </>
      )}
    </>
  );
}

// --- Ports TCP -------------------------------------------------------------

const PORT_PRESETS: { key: string; spec: string }[] = [
  { key: "common", spec: "21,22,23,25,53,80,110,135,139,143,443,445,993,995,1433,3306,3389,5432,5900,8080,8443" },
  { key: "web", spec: "80,443,8000,8080,8443,8888" },
  { key: "admin", spec: "22,23,80,443,3389,5900,5985,8291,8443,9090,10000" },
  { key: "low", spec: "1-1024" },
  { key: "all", spec: "1-65535" },
];

const STATE_TONE = { open: "ok", closed: "neutral", filtered: "warn" } as const;

function PortsTool() {
  const [spec, setSpec] = useState(PORT_PRESETS[0].spec);
  const [target, setTarget] = useState<ToolTarget | null>(null);
  const [busy, setBusy] = useState(false);
  const [live, setLive] = useState<{ done: number; total: number; ports: PortState[] } | null>(null);
  const [result, setResult] = useState<PortCheck | null>(null);
  const [error, setError] = useState("");
  const current = useRef("");

  useEffect(
    () =>
      on("tool:ports", (e: { ip: string; done: number; total: number; ports: PortState[] }) => {
        if (e.ip === current.current) setLive({ done: e.done, total: e.total, ports: e.ports ?? [] });
      }),
    [],
  );
  useEffect(() => () => void (current.current && api.stopTool("ports:" + current.current).catch(() => undefined)), []);

  const start = async (tg: ToolTarget) => {
    setTarget(tg);
    setResult(null);
    setLive(null);
    setError("");
    setBusy(true);
    current.current = tg.ip;
    try {
      setResult(await api.checkPorts(tg.ip, spec));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
      current.current = "";
    }
  };
  const ports = (result?.ports ?? live?.ports ?? []).slice().sort((a, b) => a.port - b.port);

  return (
    <>
      <TargetForm onRun={start} running={busy} onStop={() => target && void api.stopTool("ports:" + target.ip)}>
        <label className="field tool-grow">
          <span className="field-label">{t("tools.ports.spec")}</span>
          <input type="text" className="mono" spellCheck={false} value={spec} placeholder="22,80,443,8000-8100" onChange={(e) => setSpec(e.target.value)} />
        </label>
      </TargetForm>
      <div className="chips tool-presets">
        {PORT_PRESETS.map((p) => (
          <button key={p.key} type="button" className={`chip${spec === p.spec ? " is-active" : ""}`} onClick={() => setSpec(p.spec)}>
            {t("tools.ports.preset." + p.key)}
          </button>
        ))}
      </div>
      {target && <TargetLine target={target} />}
      {error && <p className="tool-error">{error}</p>}
      {busy && (
        <p className="dim tool-running">
          <Spinner size={14} /> {live && live.done > 0 ? t("tools.ports.progress", { done: live.done, total: live.total }) : t("tools.ports.running")}
        </p>
      )}
      {result && (
        <p className="tool-summary">
          {result.detailed
            ? t("tools.ports.summary", { open: result.open, closed: result.closed, filtered: result.filtered })
            : tn("tools.ports.summary.open", result.open, { total: fmtNumber(result.total) })}
          <span className="dim"> · {t("tools.seconds", { n: result.seconds })}</span>
          {result.stopped && <span className="text-warn"> · {t("tools.stopped")}</span>}
        </p>
      )}
      {ports.length > 0 && (
        <table className="tool-table">
          <thead>
            <tr>
              <th>{t("tools.col.port")}</th>
              <th>{t("tools.col.service")}</th>
              <th>{t("tools.col.state")}</th>
              <th className="num">{t("tools.col.rtt")}</th>
            </tr>
          </thead>
          <tbody>
            {ports.map((p) => (
              <tr key={p.port}>
                <td className="mono">{p.port}</td>
                <td>{p.service || <span className="dim">—</span>}</td>
                <td>
                  <Badge tone={STATE_TONE[p.state]} title={t("tools.ports.state." + p.state + ".hint")}>
                    {t("tools.ports.state." + p.state)}
                  </Badge>
                </td>
                <td className="num mono dim">{p.rttMs ? fmtRtt(p.rttMs) : ""}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {result && ports.length === 0 && <Empty title={t("tools.ports.none")} body={t("tools.ports.none.body")} />}
      {result && !result.detailed && <p className="hint">{t("tools.ports.fast")}</p>}
    </>
  );
}

// --- Services UDP ----------------------------------------------------------

function udpNote(note?: string, value?: string): string {
  if (!note) return value ?? "";
  if (has("tools.udp.note." + note)) return t("tools.udp.note." + note, { v: value ?? "" });
  return value ?? "";
}

function UDPTool() {
  const [target, setTarget] = useState<ToolTarget | null>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<UDPScan | null>(null);
  const [error, setError] = useState("");
  const [catalog, setCatalog] = useState<UDPService[]>([]);

  useEffect(() => {
    api.udpServices().then((list) => setCatalog(list ?? [])).catch(() => undefined);
  }, []);

  const start = async (tg: ToolTarget) => {
    setTarget(tg);
    setResult(null);
    setError("");
    setBusy(true);
    try {
      setResult(await api.scanUDP(tg.ip));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <TargetForm onRun={start} busy={busy} />
      {target && <TargetLine target={target} />}
      {error && <p className="tool-error">{error}</p>}
      {busy && (
        <p className="dim tool-running">
          <Spinner size={14} /> {t("tools.udp.running", { n: catalog.length || 25 })}
        </p>
      )}
      {result && (
        <p className="tool-summary">
          {tn("tools.udp.summary", result.services.length, { asked: result.asked })}
          <span className="dim"> · {t("tools.seconds", { n: result.seconds })}</span>
        </p>
      )}
      {result && result.services.length > 0 && (
        <table className="tool-table">
          <thead>
            <tr>
              <th>{t("tools.col.port")}</th>
              <th>{t("tools.col.service")}</th>
              <th>{t("tools.col.answer")}</th>
            </tr>
          </thead>
          <tbody>
            {result.services.map((s) => (
              <tr key={s.port}>
                <td className="mono">{s.port}/udp</td>
                <td>
                  <strong>{s.name}</strong>
                  {has("tools.udp.svc." + s.id) && <span className="dim small tool-gloss">{t("tools.udp.svc." + s.id)}</span>}
                </td>
                <td>{udpNote(s.note, s.value) || <span className="dim">{t("tools.udp.answered")}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {result && result.services.length === 0 && <Empty title={t("tools.udp.none")} body={t("tools.udp.none.body")} />}
      <details className="tool-details">
        <summary>{t("tools.udp.catalog", { n: catalog.length })}</summary>
        <p className="hint">{t("tools.udp.how")}</p>
        <ul className="tool-catalog">
          {catalog.map((s) => (
            <li key={s.port}>
              <span className="mono dim">{s.port}</span> {s.name}
            </li>
          ))}
        </ul>
      </details>
    </>
  );
}

// --- DNS -------------------------------------------------------------------

function DNSTool() {
  const [query, setQuery] = useState("");
  const [server, setServer] = useState("");
  const [busy, setBusy] = useState(false);
  const [answer, setAnswer] = useState<DNSAnswer | null>(null);
  const [error, setError] = useState("");
  const networks = useStore((s) => s.networks);
  const servers = useMemo(() => [...new Set(networks.flatMap((n) => n.dns ?? []))].filter((s) => !s.includes(":")), [networks]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError("");
    setAnswer(null);
    setBusy(true);
    try {
      setAnswer(await api.lookupDNS(query, server));
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <form className="tool-form" onSubmit={submit}>
        <label className="field tool-grow">
          <span className="field-label">{t("tools.dns.query")}</span>
          <input type="text" className="mono" spellCheck={false} autoComplete="off" value={query} placeholder={t("tools.dns.query.placeholder")} onChange={(e) => setQuery(e.target.value)} />
        </label>
        <label className="field tool-target">
          <span className="field-label">{t("tools.dns.server")}</span>
          <input type="text" className="mono" list="tool-dns-servers" spellCheck={false} autoComplete="off" value={server} placeholder={t("tools.dns.server.placeholder")} onChange={(e) => setServer(e.target.value)} />
          <datalist id="tool-dns-servers">
            {servers.map((s) => (
              <option key={s} value={s} />
            ))}
          </datalist>
        </label>
        <div className="tool-actions">
          <Button type="submit" variant="primary" icon={<Play size={14} />} busy={busy} disabled={!query.trim()}>
            {t("tools.dns.run")}
          </Button>
        </div>
      </form>
      {error && <p className="tool-error">{error}</p>}
      {answer && (
        <p className="tool-summary">
          {answer.records.length ? tn("tools.dns.summary", answer.records.length) : t(answer.reverse ? "tools.dns.none.reverse" : "tools.dns.none")}
          <span className="dim">
            {" "}
            · {answer.server ? t("tools.dns.by", { s: answer.server }) : t("tools.dns.by.system")} · {fmtRtt(answer.ms)}
          </span>
        </p>
      )}
      {answer && answer.records.length > 0 && (
        <table className="tool-table">
          <thead>
            <tr>
              <th>{t("tools.col.type")}</th>
              <th>{t("tools.col.value")}</th>
            </tr>
          </thead>
          <tbody>
            {answer.records.map((r, i) => (
              <tr key={i}>
                <td>
                  <Badge tone={r.type === "A" || r.type === "AAAA" || r.type === "PTR" ? "accent" : "neutral"}>{r.type}</Badge>
                </td>
                <td className="mono tool-wrap">
                  <button type="button" className="link tool-copy" title={t("action.copy")} onClick={() => copyText(r.value)}>
                    {r.value}
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="hint">{t("tools.dns.hint")}</p>
    </>
  );
}

// --- Réveil ----------------------------------------------------------------

function WakeTool() {
  const devices = useStore((s) => s.devices);
  const [mac, setMac] = useState("");
  const [ip, setIp] = useState("");
  const [busy, setBusy] = useState<"" | "send" | "wait">("");
  const [seconds, setSeconds] = useState(0);
  const [result, setResult] = useState<WakeResult | null>(null);
  const [sent, setSent] = useState(false);
  const [error, setError] = useState("");
  const current = useRef("");

  useEffect(
    () =>
      on("tool:wake", (e: { ip: string; seconds: number }) => {
        if (e.ip === current.current) setSeconds(e.seconds);
      }),
    [],
  );
  useEffect(() => () => void (current.current && api.stopTool("wake:" + current.current).catch(() => undefined)), []);

  // Choisir une adresse MAC connue remplit l'adresse IP de l'appareil.
  const pickMac = (value: string) => {
    setMac(value);
    const d = [...devices.values()].find((x) => x.mac && x.mac.toLowerCase() === value.trim().toLowerCase());
    if (d) setIp(d.ip);
  };

  const send = async (wait: boolean) => {
    setError("");
    setResult(null);
    setSent(false);
    setSeconds(0);
    setBusy(wait ? "wait" : "send");
    current.current = wait ? ip.trim() : "";
    try {
      if (wait) setResult(await api.wakeAndWait(mac, ip));
      else {
        await api.wake(mac);
        setSent(true);
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy("");
      current.current = "";
    }
  };

  return (
    <>
      <form
        className="tool-form"
        onSubmit={(e) => {
          e.preventDefault();
          void send(!!ip.trim());
        }}
      >
        <label className="field tool-target">
          <span className="field-label">{t("tools.wake.mac")}</span>
          <input type="text" className="mono" list="tool-macs" spellCheck={false} autoComplete="off" value={mac} placeholder="AA:BB:CC:DD:EE:FF" onChange={(e) => pickMac(e.target.value)} />
          <DeviceOptions id="tool-macs" withMac />
        </label>
        <label className="field tool-target">
          <span className="field-label">{t("tools.wake.ip")}</span>
          <input type="text" className="mono" spellCheck={false} autoComplete="off" value={ip} placeholder={t("tools.wake.ip.placeholder")} onChange={(e) => setIp(e.target.value)} />
        </label>
        <div className="tool-actions">
          {busy === "wait" ? (
            <Button icon={<Square size={14} />} onClick={() => void api.stopTool("wake:" + ip.trim())}>
              {t("tools.stop")}
            </Button>
          ) : (
            <>
              <Button variant="primary" icon={<Power size={14} />} busy={busy === "send"} disabled={!mac.trim() || !ip.trim()} onClick={() => void send(true)}>
                {t("tools.wake.wait")}
              </Button>
              <Button busy={busy === "send"} disabled={!mac.trim()} onClick={() => void send(false)}>
                {t("tools.wake.send")}
              </Button>
            </>
          )}
        </div>
      </form>
      {error && <p className="tool-error">{error}</p>}
      {sent && <p className="tool-summary text-ok">{t("action.wol.sent")}</p>}
      {busy === "wait" && (
        <p className="dim tool-running">
          <Spinner size={14} /> {t("tools.wake.waiting", { n: seconds })}
        </p>
      )}
      {result && (
        <p className={`tool-summary ${result.up ? "text-ok" : "text-warn"}`}>
          {result.up
            ? t("tools.wake.up", { n: result.seconds, m: (result.method ?? "").toUpperCase() })
            : result.stopped
              ? t("tools.stopped")
              : t("tools.wake.down", { n: result.seconds })}
        </p>
      )}
      <p className="hint">{t("tools.wake.hint")}</p>
    </>
  );
}

// --- Plan d'adressage ------------------------------------------------------

function numToIp(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".");
}

const PLAN_GRID_MAX = 1024;

function PlanTool() {
  const networks = useStore((s) => s.networks);
  const targets = useStore((s) => s.scan.targets ?? "");
  const devices = useStore((s) => s.devices);
  const scanning = useStore((s) => s.scan.running);
  const initial = useMemo(() => {
    if (/^\d+\.\d+\.\d+\.\d+\/\d+$/.test(targets.trim())) return targets.trim();
    const n = networks.find((x) => x.isDefault) ?? networks[0];
    return n?.scanCidr || n?.cidr || "";
  }, [networks, targets]);
  const [cidr, setCidr] = useState("");
  const [plan, setPlan] = useState<AddressPlan | null>(null);
  const [error, setError] = useState("");
  const value = cidr || initial;

  const load = async (c: string) => {
    if (!c.trim()) return;
    try {
      setPlan(await api.addressPlan(c));
      setError("");
    } catch (e) {
      setPlan(null);
      setError(errorText(e));
    }
  };
  // Le plan suit le scan : il se redessine quand la liste change.
  const count = devices.size;
  useEffect(() => {
    void load(value);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [initial, count, scanning]);

  const used = useMemo(() => new Map((plan?.used ?? []).map((u) => [u.ip, u])), [plan]);
  const firstNum = plan ? ipToNum(plan.first) : 0;
  const select = (ip: string) => {
    const d = [...devices.values()].find((x) => x.ip === ip && x.status !== "gone");
    if (d) setState({ view: "devices", selectedKey: d.key });
  };

  return (
    <>
      <form
        className="tool-form"
        onSubmit={(e) => {
          e.preventDefault();
          void load(value);
        }}
      >
        <label className="field tool-target">
          <span className="field-label">{t("tools.plan.cidr")}</span>
          <input type="text" className="mono" spellCheck={false} autoComplete="off" value={value} placeholder="192.168.1.0/24" onChange={(e) => setCidr(e.target.value)} />
        </label>
        <div className="tool-actions">
          <Button type="submit" variant="primary" icon={<Play size={14} />}>
            {t("tools.plan.run")}
          </Button>
        </div>
      </form>
      {error && <p className="tool-error">{error}</p>}
      {plan && (
        <>
          <dl className="stats tool-stats">
            <div>
              <dt>{t("tools.plan.hosts")}</dt>
              <dd>{fmtNumber(plan.hosts)}</dd>
            </div>
            <div>
              <dt>{t("tools.plan.used")}</dt>
              <dd>{fmtNumber(plan.used.length)}</dd>
            </div>
            <div>
              <dt>{t("tools.plan.free")}</dt>
              <dd className="text-ok">{fmtNumber(plan.free)}</dd>
            </div>
            <div>
              <dt>{t("tools.plan.fill")}</dt>
              <dd>{plan.hosts ? Math.round((plan.used.length / plan.hosts) * 100) : 0} %</dd>
            </div>
          </dl>
          {plan.used.length === 0 && <p className="hint">{t("tools.plan.empty")}</p>}
          {plan.hosts <= PLAN_GRID_MAX ? (
            <>
              <div className="plan-grid" role="list">
                {Array.from({ length: plan.hosts }).map((_, i) => {
                  const ip = numToIp(firstNum + i);
                  const u = used.get(ip);
                  const last = ip.slice(ip.lastIndexOf(".") + 1);
                  if (!u) return <span key={ip} role="listitem" className="plan-cell" title={`${ip} — ${t("tools.plan.cell.free")}`}>{last}</span>;
                  const cls = u.role === "gateway" ? " is-gateway" : u.role === "self" ? " is-self" : u.online ? " is-used" : " is-offline";
                  return (
                    <button key={ip} type="button" role="listitem" className={`plan-cell${cls}`} title={`${ip}${u.name ? " — " + u.name : ""}${u.online ? "" : " — " + t("tools.plan.cell.offline")}`} onClick={() => select(ip)}>
                      {last}
                    </button>
                  );
                })}
              </div>
              <p className="plan-legend">
                <span><i className="plan-cell is-used" /> {t("tools.plan.legend.used")}</span>
                <span><i className="plan-cell is-offline" /> {t("tools.plan.legend.offline")}</span>
                <span><i className="plan-cell is-gateway" /> {t("tools.plan.legend.gateway")}</span>
                <span><i className="plan-cell is-self" /> {t("tools.plan.legend.self")}</span>
                <span><i className="plan-cell" /> {t("tools.plan.legend.free")}</span>
              </p>
            </>
          ) : (
            <p className="hint">{t("tools.plan.toobig", { n: PLAN_GRID_MAX })}</p>
          )}
          <h4 className="tool-subtitle">{t("tools.plan.ranges")}</h4>
          <ul className="plan-ranges">
            {plan.ranges.slice(0, 12).map((r) => (
              <li key={r.from}>
                <button type="button" className="link mono tool-copy" title={t("action.copy")} onClick={() => copyText(r.from === r.to ? r.from : `${r.from}-${r.to}`)}>
                  {r.from === r.to ? r.from : `${r.from} → ${r.to}`}
                </button>
                <span className="dim">{tn("tools.plan.range.count", r.count)}</span>
              </li>
            ))}
          </ul>
          <p className="hint">{t("tools.plan.hint")}</p>
        </>
      )}
    </>
  );
}

// --- Calcul de sous-réseau -------------------------------------------------

function SubnetTool() {
  const networks = useStore((s) => s.networks);
  const initial = useMemo(() => {
    const n = networks.find((x) => x.isDefault) ?? networks[0];
    return n ? `${n.ip}/${n.prefixLen}` : "192.168.1.37/26";
  }, [networks]);
  const [input, setInput] = useState("");
  const [subnet, setSubnet] = useState<Subnet | null>(null);
  const [error, setError] = useState("");
  const value = input || initial;

  // Le calcul suit la saisie : rien à lancer.
  useEffect(() => {
    let alive = true;
    const timer = setTimeout(() => {
      api
        .subnetCalc(value)
        .then((s) => {
          if (!alive) return;
          setSubnet(s);
          setError("");
        })
        .catch((e) => alive && setError(errorText(e)));
    }, 200);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [value]);

  return (
    <>
      <div className="tool-form">
        <label className="field tool-grow">
          <span className="field-label">{t("tools.subnet.input")}</span>
          <input type="text" className="mono" spellCheck={false} autoComplete="off" value={value} placeholder="192.168.1.37/26" onChange={(e) => setInput(e.target.value)} />
        </label>
      </div>
      {error && <p className="tool-error">{error}</p>}
      {subnet && (
        <div className={error ? "is-stale" : ""}>
          <dl className="kvs tool-kvs">
            <KV label={t("tools.subnet.network")} mono copy={subnet.cidr}>{subnet.cidr}</KV>
            <KV label={t("tools.subnet.mask")} mono copy={subnet.mask}>{subnet.mask}</KV>
            <KV label={t("tools.subnet.wildcard")} mono copy={subnet.wildcard}>{subnet.wildcard}</KV>
            <KV label={t("tools.subnet.range")} mono copy={`${subnet.first}-${subnet.last}`}>{`${subnet.first} → ${subnet.last}`}</KV>
            <KV label={t("tools.subnet.broadcast")} mono copy={subnet.broadcast}>{subnet.broadcast}</KV>
            <KV label={t("tools.subnet.hosts")}>
              {fmtNumber(subnet.hosts)}
              <span className="dim"> · {t("tools.subnet.total", { n: fmtNumber(subnet.total) })}</span>
            </KV>
            <KV label={t("tools.subnet.scope")}>{t("tools.subnet.scope." + subnet.scope)}</KV>
            <KV label={t("tools.subnet.halves")}>
              {subnet.halves?.length ? (
                <span className="tool-links">
                  {subnet.halves.map((h) => (
                    <button key={h} type="button" className="link mono" onClick={() => setInput(h)}>
                      {h}
                    </button>
                  ))}
                </span>
              ) : null}
            </KV>
            <KV label={t("tools.subnet.parent")}>
              {subnet.parent ? (
                <button type="button" className="link mono" onClick={() => setInput(subnet.parent!)}>
                  {subnet.parent}
                </button>
              ) : null}
            </KV>
          </dl>
        </div>
      )}
      <p className="hint">{t("tools.subnet.hint")}</p>
    </>
  );
}

// --- Adresse MAC -----------------------------------------------------------

function MACTool() {
  const [mac, setMac] = useState("");
  const [result, setResult] = useState<MACLookup | null>(null);
  const [error, setError] = useState("");

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    try {
      setResult(await api.lookupMAC(mac));
      setError("");
    } catch (err) {
      setResult(null);
      setError(errorText(err));
    }
  };
  const info = result?.info;
  const kind = !info
    ? ""
    : info.redundancy
      ? t("tools.mac.kind.router", { p: info.redundancy === "VRRP" ? t("tools.mac.vrrp") : info.redundancy, g: info.group ?? 0 })
      : info.kind === "virtual"
        ? t("mac.virtual.full", { v: info.virtual ?? "" })
        : info.kind === "random"
          ? t("mac.random.full")
          : info.kind === "special"
            ? info.note || t("mac.special")
            : t("tools.mac.kind.universal");

  return (
    <>
      <form className="tool-form" onSubmit={submit}>
        <label className="field tool-grow">
          <span className="field-label">{t("tools.mac.input")}</span>
          <input type="text" className="mono" spellCheck={false} autoComplete="off" value={mac} placeholder="B8:27:EB:12:34:56" onChange={(e) => setMac(e.target.value)} />
        </label>
        <div className="tool-actions">
          <Button type="submit" variant="primary" icon={<Play size={14} />} disabled={!mac.trim()}>
            {t("tools.mac.run")}
          </Button>
        </div>
      </form>
      {error && <p className="tool-error">{error}</p>}
      {result && info && (
        <>
          <dl className="kvs tool-kvs">
            <KV label={result.partial ? t("tools.mac.prefix") : "MAC"} mono copy={result.mac}>{result.mac}</KV>
            <KV label={t("tools.mac.vendor")}>{info.vendor || <span className="dim">{t("mac.novendor")}</span>}</KV>
            <KV label={t("tools.mac.kind")}>{kind}</KV>
          </dl>
          {info.kind === "random" && !result.partial && <p className="hint">{t("tools.mac.random.hint")}</p>}
          {(result.devices ?? []).length > 0 && (
            <>
              <h4 className="tool-subtitle">{t("tools.mac.devices")}</h4>
              <ul className="plan-ranges">
                {result.devices!.map((d) => (
                  <li key={d.ip}>
                    <span className="mono">{d.ip}</span>
                    <strong>{d.name}</strong>
                    <span className="mono dim">{d.mac}</span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
      <p className="hint">{t("tools.mac.hint")}</p>
    </>
  );
}

const PANELS: Record<ToolId, () => JSX.Element> = {
  ping: PingTool,
  trace: TraceTool,
  ports: PortsTool,
  udp: UDPTool,
  dns: DNSTool,
  wake: WakeTool,
  plan: PlanTool,
  subnet: SubnetTool,
  mac: MACTool,
};

export function ToolsView() {
  const tool = useStore((s) => s.tool);
  const Panel = PANELS[tool] ?? PingTool;
  return (
    <div className="view">
      <header className="view-head">
        <div>
          <h1>{t("tools.title")}</h1>
          <p className="dim">{t("tools.subtitle")}</p>
        </div>
      </header>
      <div className="view-scroll tools">
        <nav className="tool-list" aria-label={t("tools.title")}>
          {TOOLS.map((x) => (
            <button key={x.id} type="button" className={`tool-item${tool === x.id ? " is-active" : ""}`} aria-current={tool === x.id ? "page" : undefined} onClick={() => setState({ tool: x.id })}>
              <span className="tool-icon">{x.icon}</span>
              <span className="stack">
                <span className="tool-name">{t("tools." + x.id)}</span>
                <span className="tool-desc">{t("tools." + x.id + ".desc")}</span>
              </span>
            </button>
          ))}
        </nav>
        <section className="card tool-panel" key={tool}>
          <header className="card-head">
            <h3>{t("tools." + tool)}</h3>
          </header>
          <p className="card-note dim">{t("tools." + tool + ".intro")}</p>
          <Panel />
        </section>
      </div>
    </div>
  );
}
