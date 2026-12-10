// Vue Terminal : sessions SSH et Telnet dans des onglets. Lanterne n'y tape
// rien d'elle-même et ne garde aucun mot de passe.
import { useEffect, useMemo, useRef, useState } from "react";
import type { FormEvent } from "react";
import {
  ClipboardPaste, Copy, Eraser, ExternalLink, FolderOpen, KeyRound, Plug, Plus, RotateCw, Save, ShieldAlert, ShieldQuestion, SquareTerminal,
  TriangleAlert, X,
} from "lucide-react";
import { api } from "../api";
import { setState, useStore } from "../store";
import type { TermTab } from "../store";
import { fmtAgo, t } from "../i18n";
import type { HostKeyInfo, TermProtocol, TermRecent, TermSpec } from "../types";
import { displayName, ipToNum, run } from "../lib/util";
import {
  attachTerminal, clearTerminal, closeTerminal, copySelection, openExternal, openTerminal, pasteInto, reconnectTerminal, saveTerminal,
} from "../lib/terminals";
import { Badge, Button, Dot, Segmented, Toggle } from "../components/ui";

const errorText = (e: any): string => e?.message ?? String(e);
const defaultPort = (p: TermProtocol) => (p === "ssh" ? 22 : 23);

type Ask =
  | { kind: "hostkey"; key: HostKeyInfo }
  | { kind: "auth" }
  | { kind: "legacy" }
  | { kind: "passphrase" };

function address(x: { user?: string; host: string; port: number; protocol: TermProtocol }) {
  const port = x.port && x.port !== defaultPort(x.protocol) ? `:${x.port}` : "";
  return `${x.user ? x.user + "@" : ""}${x.host}${port}`;
}

/** Clé d'hôte à approuver : première connexion, ou clé qui a changé. */
function HostKeyAsk({ info, busy, onTrust, onCancel }: { info: HostKeyInfo; busy: boolean; onTrust: () => void; onCancel: () => void }) {
  return (
    <div className={`callout ${info.changed ? "callout-danger" : "callout-warn"} term-ask`} role="alertdialog" aria-label={t("term.hostkey.title")}>
      {info.changed ? <ShieldAlert size={18} /> : <ShieldQuestion size={18} />}
      <div>
        <strong>{t(info.changed ? "term.hostkey.changed" : "term.hostkey.title", { host: info.host })}</strong>
        <p>{t(info.changed ? "term.hostkey.changed.body" : "term.hostkey.body")}</p>
        <dl className="term-fp">
          <dt>{t("term.hostkey.presented")}</dt>
          <dd className="mono">
            {info.fingerprint} <span className="dim">({info.type})</span>
          </dd>
          {info.changed &&
            (info.known ?? []).map((fp) => (
              <div key={fp} className="term-fp-row">
                <dt>{t("term.hostkey.known")}</dt>
                <dd className="mono">{fp}</dd>
              </div>
            ))}
        </dl>
        <div className="tool-actions">
          {info.changed ? (
            <>
              <Button variant="primary" onClick={onCancel}>
                {t("term.hostkey.refuse")}
              </Button>
              <Button variant="danger" busy={busy} onClick={onTrust}>
                {t("term.hostkey.replace")}
              </Button>
            </>
          ) : (
            <>
              <Button variant="primary" busy={busy} onClick={onTrust}>
                {t("term.hostkey.trust")}
              </Button>
              <Button onClick={onCancel}>{t("action.cancel")}</Button>
            </>
          )}
        </div>
      </div>
    </div>
  );
}

function ConnectPane() {
  const draft = useStore((s) => s.termDraft);
  const devices = useStore((s) => s.devices);
  const demo = useStore((s) => !!s.caps?.demo);
  const mac = useStore((s) => s.caps?.os === "darwin");
  const [protocol, setProtocol] = useState<TermProtocol>("ssh");
  const [host, setHost] = useState("");
  const [port, setPort] = useState("");
  const [user, setUser] = useState(() => localStorage.getItem("lanterne.sshUser") ?? "");
  const [password, setPassword] = useState("");
  const [keyPath, setKeyPath] = useState("");
  const [keyPass, setKeyPass] = useState("");
  const [legacy, setLegacy] = useState(false);
  const [name, setName] = useState("");
  const [more, setMore] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [ask, setAsk] = useState<Ask | null>(null);
  const [recent, setRecent] = useState<TermRecent[]>([]);
  const [keys, setKeys] = useState<string[]>([]);
  const hostRef = useRef<HTMLInputElement>(null);
  const userRef = useRef<HTMLInputElement>(null);
  const passRef = useRef<HTMLInputElement>(null);
  const keyPassRef = useRef<HTMLInputElement>(null);

  const loadRecent = () => api.termRecent().then((r) => setRecent(r ?? [])).catch(() => {});
  useEffect(() => {
    void loadRecent();
    api.termKeys().then((k) => setKeys(k ?? [])).catch(() => {});
  }, []);

  // Une action sur un appareil (menu, fiche) préremplit le formulaire.
  useEffect(() => {
    if (!draft) return;
    setProtocol(draft.protocol);
    setHost(draft.host);
    setPort(draft.port && draft.port !== defaultPort(draft.protocol) ? String(draft.port) : "");
    setName(draft.name ?? "");
    setPassword("");
    setAsk(null);
    setError("");
    setState({ termDraft: null });
    window.setTimeout(() => (draft.protocol === "ssh" && !userRef.current?.value ? userRef.current : passRef.current ?? hostRef.current)?.focus(), 0);
  }, [draft]);

  const known = useMemo(
    () => [...devices.values()].filter((d) => d.status !== "gone").sort((a, b) => ipToNum(a.ip) - ipToNum(b.ip)).slice(0, 400),
    [devices],
  );

  const portNumber = Number(port) || defaultPort(protocol);
  const spec = (over: Partial<TermSpec> = {}): TermSpec => ({
    protocol,
    host: host.trim(),
    port: portNumber,
    user: protocol === "ssh" ? user.trim() : "",
    password: protocol === "ssh" ? password : "",
    keyPath: protocol === "ssh" ? keyPath.trim() : "",
    keyPass: protocol === "ssh" ? keyPass : "",
    legacy: protocol === "ssh" && legacy,
    // Le nom ne sert de titre que s'il désigne toujours l'hôte saisi.
    name: name || displayName(known.find((d) => d.ip === host.trim()) ?? ({} as any)) || "",
    ...over,
  });

  const connect = async (over: Partial<TermSpec> = {}) => {
    if (busy) return;
    const s = spec(over);
    setError("");
    setAsk(null);
    setBusy(true);
    try {
      const res = await openTerminal(s);
      switch (res.status) {
        case "ok":
          if (s.protocol === "ssh") localStorage.setItem("lanterne.sshUser", s.user);
          setPassword("");
          setKeyPass("");
          break;
        case "hostkey":
          if (res.hostKey) setAsk({ kind: "hostkey", key: res.hostKey });
          break;
        case "auth":
          setAsk({ kind: "auth" });
          window.setTimeout(() => passRef.current?.select(), 0);
          break;
        case "legacy":
          setAsk({ kind: "legacy" });
          break;
        case "passphrase":
          setMore(true);
          setAsk({ kind: "passphrase" });
          window.setTimeout(() => keyPassRef.current?.focus(), 0);
          break;
      }
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const trust = async (info: HostKeyInfo) => {
    setBusy(true);
    try {
      await api.termTrust(info.host, info.key, info.changed);
    } catch (e) {
      setError(errorText(e));
      setBusy(false);
      return;
    }
    setBusy(false);
    await connect();
  };

  const submit = (e: FormEvent) => {
    e.preventDefault();
    void connect();
  };

  const useRecent = (r: TermRecent) => {
    setProtocol(r.protocol);
    setHost(r.host);
    setPort(r.port !== defaultPort(r.protocol) ? String(r.port) : "");
    setUser(r.user ?? "");
    setName(r.name ?? "");
    setKeyPath(r.keyPath ?? "");
    setLegacy(!!r.legacy);
    setMore(!!r.keyPath || !!r.legacy);
    setPassword("");
    setAsk(null);
    setError("");
    window.setTimeout(() => (r.protocol === "ssh" && !r.keyPath ? passRef.current : hostRef.current)?.focus(), 0);
  };

  const forget = async (r: TermRecent) => {
    await run(api.termForgetRecent(r));
    void loadRecent();
  };

  const browse = async () => {
    const path = await run(api.pickKeyFile());
    if (path) setKeyPath(path);
  };

  const ready = !!host.trim() && (protocol === "telnet" || !!user.trim());

  return (
    <div className="view-scroll term-connect">
      <section className="card term-card">
        <div className="card-head">
          <h3>
            <Plug size={16} /> {t("term.connect.title")}
          </h3>
          {demo && <Badge tone="violet">{t("term.demo")}</Badge>}
        </div>
        <p className="dim card-note">{t(demo ? "term.connect.demo" : "term.connect.intro")}</p>
        <form onSubmit={submit}>
          <div className="term-form">
            <div className="field">
              <span className="field-label">{t("term.protocol")}</span>
              <Segmented<TermProtocol>
                label={t("term.protocol")}
                value={protocol}
                options={[
                  { value: "ssh", label: "SSH" },
                  { value: "telnet", label: "Telnet" },
                ]}
                onChange={(p) => {
                  setProtocol(p);
                  setAsk(null);
                }}
              />
            </div>
            <label className="field term-host-field">
              <span className="field-label">{t("term.host")}</span>
              <input
                ref={hostRef}
                type="text"
                className="mono"
                list="term-devices"
                spellCheck={false}
                autoComplete="off"
                autoFocus
                value={host}
                placeholder="192.168.1.1"
                onChange={(e) => {
                  setHost(e.target.value);
                  setName("");
                  setAsk(null);
                }}
              />
              <datalist id="term-devices">
                {known.map((d) => (
                  <option key={d.key} value={d.ip}>
                    {displayName(d)}
                  </option>
                ))}
              </datalist>
            </label>
            <label className="field term-port-field">
              <span className="field-label">{t("term.port")}</span>
              <input type="text" inputMode="numeric" className="mono" value={port} placeholder={String(defaultPort(protocol))} onChange={(e) => setPort(e.target.value.replace(/\D/g, "").slice(0, 5))} />
            </label>
            {protocol === "ssh" && (
              <>
                <label className="field">
                  <span className="field-label">{t("term.user")}</span>
                  <input ref={userRef} type="text" spellCheck={false} autoComplete="off" value={user} placeholder="admin" onChange={(e) => setUser(e.target.value)} />
                </label>
                <label className="field">
                  <span className="field-label">{t("term.password")}</span>
                  <input ref={passRef} type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} />
                </label>
              </>
            )}
          </div>

          {protocol === "ssh" && (
            <details className="term-more" open={more} onToggle={(e) => setMore((e.target as HTMLDetailsElement).open)}>
              <summary>
                <KeyRound size={14} /> {t("term.more")}
              </summary>
              <div className="term-form">
                <label className="field term-key-field">
                  <span className="field-label">{t("term.key")}</span>
                  <span className="term-key-row">
                    <input type="text" className="mono" list="term-keys" spellCheck={false} autoComplete="off" value={keyPath} placeholder={t("term.key.placeholder")} onChange={(e) => setKeyPath(e.target.value)} />
                    <Button icon={<FolderOpen size={14} />} onClick={browse}>
                      {t("term.key.browse")}
                    </Button>
                  </span>
                  <datalist id="term-keys">
                    {keys.map((k) => (
                      <option key={k} value={k} />
                    ))}
                  </datalist>
                </label>
                <label className="field">
                  <span className="field-label">{t("term.keypass")}</span>
                  <input ref={keyPassRef} type="password" autoComplete="off" value={keyPass} disabled={!keyPath.trim()} onChange={(e) => setKeyPass(e.target.value)} />
                </label>
              </div>
              <Toggle checked={legacy} onChange={setLegacy} label={t("term.legacy")} hint={t("term.legacy.hint")} />
            </details>
          )}

          {protocol === "telnet" && (
            <p className="term-clear">
              <TriangleAlert size={14} /> {t("term.telnet.warning")}
            </p>
          )}

          {ask?.kind === "hostkey" && <HostKeyAsk info={ask.key} busy={busy} onTrust={() => trust(ask.key)} onCancel={() => setAsk(null)} />}
          {ask?.kind === "auth" && <p className="tool-error">{t(password || keyPath ? "term.auth.refused" : "term.auth.needed")}</p>}
          {ask?.kind === "passphrase" && <p className="tool-error">{t(keyPass ? "term.passphrase.wrong" : "term.passphrase.needed")}</p>}
          {ask?.kind === "legacy" && (
            <div className="callout callout-warn term-ask">
              <TriangleAlert size={18} />
              <div>
                <strong>{t("term.legacy.ask")}</strong>
                <p>{t("term.legacy.ask.body")}</p>
                <div className="tool-actions">
                  <Button
                    variant="primary"
                    busy={busy}
                    onClick={() => {
                      setLegacy(true);
                      setMore(true);
                      void connect({ legacy: true });
                    }}
                  >
                    {t("term.legacy.retry")}
                  </Button>
                  <Button onClick={() => setAsk(null)}>{t("action.cancel")}</Button>
                </div>
              </div>
            </div>
          )}
          {error && <p className="tool-error">{error}</p>}

          {ask?.kind !== "hostkey" && ask?.kind !== "legacy" && (
            <div className="tool-actions term-submit">
              <Button type="submit" variant="primary" icon={<SquareTerminal size={15} />} busy={busy} disabled={!ready}>
                {t("term.connect")}
              </Button>
              {!demo && !(mac && protocol === "telnet") && (
                <Button
                  icon={<ExternalLink size={14} />}
                  disabled={!host.trim()}
                  title={t("term.external.hint")}
                  onClick={() => openExternal({ protocol, host: host.trim(), port: portNumber, user: protocol === "ssh" ? user.trim() : "" })}
                >
                  {t("term.external")}
                </Button>
              )}
            </div>
          )}
        </form>
        <p className="hint term-privacy">{t("term.privacy")}</p>
      </section>

      {recent.length > 0 && (
        <section className="card term-card">
          <div className="card-head">
            <h3>{t("term.recent")}</h3>
          </div>
          <ul className="term-recent">
            {recent.map((r) => (
              <li key={`${r.protocol}|${r.host}|${r.port}|${r.user ?? ""}`}>
                <button type="button" className="term-recent-main" onClick={() => useRecent(r)}>
                  <Badge tone={r.protocol === "ssh" ? "accent" : "neutral"}>{r.protocol === "ssh" ? "SSH" : "Telnet"}</Badge>
                  <span className="term-recent-name truncate">{r.name || r.host}</span>
                  <span className="mono dim truncate">{address(r)}</span>
                  <span className="dim small term-recent-when">{fmtAgo(r.last)}</span>
                </button>
                <Button variant="ghost" size="sm" icon={<X size={14} />} title={t("term.recent.forget")} onClick={() => forget(r)} />
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function SessionPane({ tab }: { tab: TermTab }) {
  const host = useRef<HTMLDivElement>(null);
  const [busy, setBusy] = useState(false);
  const mac = useStore((s) => s.caps?.os === "darwin");
  useEffect(() => (host.current ? attachTerminal(tab.id, host.current) : undefined), [tab.id]);

  const reconnect = async () => {
    setBusy(true);
    await reconnectTerminal(tab.id);
    setBusy(false);
  };

  return (
    <>
      <div className="term-bar">
        <div className="term-bar-info">
          <Dot tone={tab.status === "open" ? "ok" : tab.error ? "danger" : "off"} />
          <span className="mono truncate">{address(tab)}</span>
          <Badge tone={tab.protocol === "ssh" ? "accent" : "neutral"}>{tab.protocol === "ssh" ? "SSH" : "Telnet"}</Badge>
          {tab.demo && <Badge tone="violet">{t("term.demo")}</Badge>}
          {tab.legacy && <Badge tone="warn" title={t("term.legacy.hint")}>{t("term.legacy.badge")}</Badge>}
          {tab.protocol === "telnet" && !tab.demo && <Badge tone="warn" title={t("term.telnet.warning")}>{t("term.clear")}</Badge>}
          {tab.status === "closed" && <span className={tab.error ? "text-danger" : "dim"}>{tab.error ?? t("term.ended")}</span>}
        </div>
        <div className="term-bar-actions">
          {tab.status === "closed" && (
            <Button size="sm" variant="primary" icon={<RotateCw size={14} />} busy={busy} onClick={reconnect}>
              {t("term.reconnect")}
            </Button>
          )}
          <Button size="sm" variant="ghost" icon={<Copy size={15} />} title={t("term.copy")} onClick={() => copySelection(tab.id)} />
          <Button size="sm" variant="ghost" icon={<ClipboardPaste size={15} />} title={t("term.paste")} disabled={tab.status !== "open"} onClick={() => pasteInto(tab.id)} />
          <Button size="sm" variant="ghost" icon={<Eraser size={15} />} title={t("term.clear.screen")} onClick={() => clearTerminal(tab.id)} />
          <Button size="sm" variant="ghost" icon={<Save size={15} />} title={t("term.save")} onClick={() => saveTerminal(tab.id)} />
          {!tab.demo && !(mac && tab.protocol === "telnet") && (
            <Button size="sm" variant="ghost" icon={<ExternalLink size={15} />} title={t("term.external.hint")} onClick={() => openExternal(tab)} />
          )}
        </div>
      </div>
      <div className="term-host" ref={host} />
    </>
  );
}

export function TerminalView() {
  const tabs = useStore((s) => s.terms);
  const active = useStore((s) => s.termActive);
  const current = tabs.find((x) => x.id === active);

  return (
    <div className="view terminal-view">
      <div className="term-tabs" role="tablist" aria-label={t("nav.terminal")}>
        {tabs.map((tab) => (
          <div key={tab.id} className={`term-tab${tab.id === active ? " is-active" : ""}${tab.status === "closed" ? " is-closed" : ""}`}>
            <button type="button" role="tab" aria-selected={tab.id === active} className="term-tab-main" onClick={() => setState({ termActive: tab.id })} title={address(tab)}>
              <Dot tone={tab.status === "open" ? "ok" : tab.error ? "danger" : "off"} />
              <span className="truncate">{tab.title}</span>
            </button>
            <button type="button" className="term-tab-close" aria-label={t("term.close")} title={t("term.close")} onClick={() => closeTerminal(tab.id)}>
              <X size={13} />
            </button>
          </div>
        ))}
        <button type="button" role="tab" aria-selected={!current} className={`term-tab term-tab-new${!current ? " is-active" : ""}`} onClick={() => setState({ termActive: "" })}>
          <Plus size={14} />
          <span>{t("term.new")}</span>
        </button>
      </div>
      {current ? <SessionPane key={current.id} tab={current} /> : <ConnectPane />}
    </div>
  );
}
