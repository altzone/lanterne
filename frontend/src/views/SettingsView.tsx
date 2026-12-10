// Vue Réglages.
import { useEffect, useState } from "react";
import { CircleCheck, ExternalLink, Info, Plus, RefreshCw, Trash2, TriangleAlert, X } from "lucide-react";
import { api } from "../api";
import { setState, toast, useStore } from "../store";
import { t } from "../i18n";
import type { Capabilities, SNMPv3Cred, Settings } from "../types";
import { dataProblemText, run } from "../lib/util";
import { applySettings } from "../App";
import { Button, Field, Modal, Segmented, Toggle } from "../components/ui";
import { Diagnostics } from "../components/Diagnostics";
import { KnowledgeCard } from "../components/Knowledge";

const AUTH = ["", "MD5", "SHA", "SHA224", "SHA256", "SHA384", "SHA512"];
const PRIV = ["", "DES", "AES", "AES192", "AES256", "AES192C", "AES256C"];

function num(v: string, fallback: number): number {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? n : fallback;
}

function Card({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="card settings-card">
      <header className="card-head">
        <h3>{title}</h3>
      </header>
      <div className="settings-body">{children}</div>
    </section>
  );
}

// État de Npcap : utilisable, absent, ou présent mais inutilisable (et pourquoi).
function CaptureNote({ state, detail }: { state: string; detail: string }) {
  if (state === "ok") {
    return (
      <p className="note-line is-ok">
        <CircleCheck size={14} /> {t("set.capture.found")}
      </p>
    );
  }
  if (state === "missing") {
    return (
      <p className="note-line">
        <Info size={14} /> {t("set.capture.missing")}
      </p>
    );
  }
  return (
    <p className="note-line">
      <TriangleAlert size={14} /> {t(`set.capture.${state}`, { detail })}
    </p>
  );
}

function captureStateOf(caps: Capabilities | null | undefined): string {
  return caps?.captureState ?? (caps?.capture ? "ok" : "missing");
}

// Outils facultatifs absents : un bouton par outil vers sa page officielle,
// et de quoi vérifier de nouveau après l'installation, sans relancer.
function ToolsInstall({ caps }: { caps: Capabilities | null | undefined }) {
  const [busy, setBusy] = useState(false);
  const nmap = !!caps?.nmapPath;
  // Sous macOS, pas de Npcap : seul Nmap s'installe.
  const mac = caps?.os === "darwin";
  const capture = captureStateOf(caps);
  if (nmap && (mac || capture !== "missing")) return null;
  const recheck = async () => {
    setBusy(true);
    const next = await api.capabilities().catch(() => undefined);
    setBusy(false);
    if (!next) return;
    setState({ caps: next });
    const state = captureStateOf(next);
    if (mac) {
      toast("info", t("set.tools.status.nmap", { nmap: t(next.nmapPath ? "set.tools.yes" : "set.tools.no") }));
      return;
    }
    toast(
      "info",
      t("set.tools.status", {
        nmap: t(next.nmapPath ? "set.tools.yes" : "set.tools.no"),
        npcap: t(state === "ok" ? "set.tools.yes" : state === "missing" ? "set.tools.no" : "set.tools.blocked"),
      }),
    );
  };
  return (
    <>
      <div className="tool-actions">
        {!nmap && (
          <Button icon={<ExternalLink size={15} />} onClick={() => run(api.openToolPage("nmap"))}>
            {t("set.nmap.get")}
          </Button>
        )}
        {capture === "missing" && !mac && (
          <Button icon={<ExternalLink size={15} />} onClick={() => run(api.openToolPage("npcap"))}>
            {t("set.capture.get")}
          </Button>
        )}
        <Button variant="ghost" icon={<RefreshCw size={15} />} busy={busy} onClick={recheck}>
          {t("set.tools.recheck")}
        </Button>
      </div>
      <p className="hint">{t("set.tools.hint")}</p>
    </>
  );
}

const RESET_ITEMS = ["settings", "devices", "history", "kb", "terminal", "logs"] as const;

// Remise à zéro de tout ce que Lanterne a enregistré, après confirmation.
// L'interface est ensuite rechargée : elle repart comme au premier lancement.
function ResetData() {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const restart = () => {
    try {
      localStorage.clear();
      sessionStorage.clear();
    } catch {
      // stockage du navigateur indisponible : rien à effacer
    }
    window.location.reload();
  };
  const erase = async () => {
    setBusy(true);
    try {
      await api.resetData();
    } catch (e: any) {
      // Ce qui pouvait l'être est effacé : le dire, puis recharger.
      setError(e?.message ?? String(e));
      setBusy(false);
      return;
    }
    restart();
  };
  // Après un échec, fermer la fenêtre recharge : l'application est déjà
  // repartie de zéro.
  const close = () => (error ? restart() : !busy && setOpen(false));
  return (
    <>
      <div className="setting-row">
        <span className="dim">{t("set.reset.hint")}</span>
        <Button variant="danger" icon={<Trash2 size={15} />} onClick={() => setOpen(true)}>
          {t("set.reset")}
        </Button>
      </div>
      {open && (
        <Modal
          title={t("set.reset.title")}
          onClose={close}
          width={520}
          footer={
            error ? (
              <Button variant="primary" onClick={restart}>
                {t("action.close")}
              </Button>
            ) : (
              <>
                <Button onClick={close} disabled={busy}>
                  {t("action.cancel")}
                </Button>
                <Button variant="danger" icon={<Trash2 size={15} />} busy={busy} onClick={erase}>
                  {t("set.reset.confirm")}
                </Button>
              </>
            )
          }
        >
          {error ? (
            <>
              <p className="text-danger">{t("set.reset.failed")}</p>
              <p className="mono small selectable">{error}</p>
            </>
          ) : (
            <>
              <p>{t("set.reset.body")}</p>
              <ul className="reset-list">
                {RESET_ITEMS.map((k) => (
                  <li key={k}>{t(`set.reset.item.${k}`)}</li>
                ))}
              </ul>
              <p className="dim">{t("set.reset.note")}</p>
            </>
          )}
        </Modal>
      )}
    </>
  );
}

function Communities({ value, onChange }: { value: string[]; onChange: (v: string[]) => void }) {
  const [draft, setDraft] = useState("");
  const add = () => {
    const v = draft.trim();
    if (v && !value.includes(v)) onChange([...value, v]);
    setDraft("");
  };
  return (
    <div className="tag-input">
      {value.map((c) => (
        <span key={c} className="tag">
          <span className="mono">{c}</span>
          <button type="button" aria-label={t("action.delete")} onClick={() => onChange(value.filter((x) => x !== c))}>
            <X size={12} />
          </button>
        </span>
      ))}
      <input
        type="text"
        className="mono"
        value={draft}
        spellCheck={false}
        placeholder="public"
        onChange={(e) => setDraft(e.target.value)}
        onBlur={add}
        onKeyDown={(e) => {
          if (e.key === "Enter" || e.key === ",") {
            e.preventDefault();
            add();
          }
        }}
      />
    </div>
  );
}

function V3List({ value, onChange }: { value: SNMPv3Cred[]; onChange: (v: SNMPv3Cred[]) => void }) {
  const set = (i: number, patch: Partial<SNMPv3Cred>) => onChange(value.map((c, n) => (n === i ? { ...c, ...patch } : c)));
  return (
    <div className="v3-list">
      {value.map((c, i) => (
        <div key={i} className="v3-row">
          <Field label={t("set.snmp.v3.user")}>
            <input type="text" spellCheck={false} value={c.user} onChange={(e) => set(i, { user: e.target.value })} />
          </Field>
          <Field label={t("set.snmp.v3.auth")}>
            <select value={c.authProto ?? ""} onChange={(e) => set(i, { authProto: e.target.value })}>
              {AUTH.map((a) => (
                <option key={a} value={a}>
                  {a || t("set.snmp.v3.none")}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("set.snmp.v3.pass")}>
            <input type="password" autoComplete="off" disabled={!c.authProto} value={c.authPass ?? ""} onChange={(e) => set(i, { authPass: e.target.value })} />
          </Field>
          <Field label={t("set.snmp.v3.priv")}>
            <select value={c.privProto ?? ""} disabled={!c.authProto} onChange={(e) => set(i, { privProto: e.target.value })}>
              {PRIV.map((a) => (
                <option key={a} value={a}>
                  {a || t("set.snmp.v3.none")}
                </option>
              ))}
            </select>
          </Field>
          <Field label={t("set.snmp.v3.pass")}>
            <input type="password" autoComplete="off" disabled={!c.privProto} value={c.privPass ?? ""} onChange={(e) => set(i, { privPass: e.target.value })} />
          </Field>
          <Button variant="ghost" size="sm" icon={<Trash2 size={14} />} title={t("action.delete")} onClick={() => onChange(value.filter((_, n) => n !== i))} />
        </div>
      ))}
      <Button size="sm" icon={<Plus size={14} />} onClick={() => onChange([...value, { user: "", authProto: "SHA", privProto: "AES" }])}>
        {t("set.snmp.v3.add")}
      </Button>
    </div>
  );
}

export function SettingsView() {
  const stored = useStore((s) => s.settings)!;
  const caps = useStore((s) => s.caps);
  const protocols = useStore((s) => s.protocols);
  const [s, setS] = useState<Settings>(stored);
  const [busy, setBusy] = useState(false);

  useEffect(() => setS(stored), [stored]);
  const dirty = JSON.stringify(s) !== JSON.stringify(stored);

  const save = async (next: Settings = s) => {
    setBusy(true);
    const saved = await run(api.saveSettings(next), t("set.saved"));
    setBusy(false);
    if (saved) {
      applySettings(saved);
    } else {
      // L'enregistrement peut avoir réussi en partie (mots de passe que
      // Windows n'a pas pu chiffrer) : on relit ce que l'application a retenu.
      const kept = await api.settings().catch(() => undefined);
      if (kept) applySettings(kept);
    }
    setState({ caps: await api.capabilities().catch(() => caps) });
  };

  // Langue et thème s'appliquent tout de suite.
  const instant = (patch: Partial<Settings>) => {
    const next = { ...s, ...patch };
    setS(next);
    void save({ ...stored, ...patch });
  };

  const shares = s.shares ?? { enabled: false, useSession: false, tryGuest: false, testAccess: false };
  const setShares = (patch: Partial<Settings["shares"]>) => setS({ ...s, shares: { ...shares, ...patch } });
  const sessionOK = !!caps?.shareSession;
  const mac = caps?.os === "darwin";

  const disabled = new Set(s.discovery.disabled ?? []);
  const toggleProto = (id: string) => {
    const next = new Set(disabled);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    setS({ ...s, discovery: { ...s.discovery, disabled: Array.from(next).sort() } });
  };

  return (
    <div className="view view-narrow">
      <header className="view-head">
        <h1>{t("nav.settings")}</h1>
        <div className="view-head-actions">
          {dirty && (
            <Button variant="ghost" onClick={() => setS(stored)}>
              {t("action.cancel")}
            </Button>
          )}
          <Button variant="primary" disabled={!dirty} busy={busy} onClick={() => save()}>
            {t("detail.save")}
          </Button>
        </div>
      </header>
      <div className="view-scroll settings">
        <Card title={t("set.general")}>
          <div className="setting-row">
            <span>{t("set.language")}</span>
            <Segmented
              label={t("set.language")}
              value={s.language as "auto" | "fr" | "en"}
              onChange={(language) => instant({ language })}
              options={[
                { value: "auto", label: "Auto", title: t("set.language.auto") },
                { value: "fr", label: "Français" },
                { value: "en", label: "English" },
              ]}
            />
          </div>
          <div className="setting-row">
            <span>{t("set.theme")}</span>
            <Segmented
              label={t("set.theme")}
              value={s.theme as "auto" | "light" | "dark"}
              onChange={(theme) => instant({ theme })}
              options={[
                { value: "auto", label: "Auto", title: t("set.theme.auto") },
                { value: "light", label: t("set.theme.light") },
                { value: "dark", label: t("set.theme.dark") },
              ]}
            />
          </div>
        </Card>

        <Card title={t("set.scan")}>
          <div className="setting-row">
            <span>{t("set.profile")}</span>
            <Segmented
              label={t("set.profile")}
              value={s.profile as "quick" | "standard" | "deep"}
              onChange={(profile) => setS({ ...s, profile })}
              options={[
                { value: "quick", label: t("scan.profile.quick"), title: t("scan.profile.quick.hint") },
                { value: "standard", label: t("scan.profile.standard"), title: t("scan.profile.standard.hint") },
                { value: "deep", label: t("scan.profile.deep"), title: t("scan.profile.deep.hint") },
              ]}
            />
          </div>
          <Field label={t("set.customports")} hint={t("set.customports.hint")} wide>
            <input type="text" className="mono" spellCheck={false} value={s.customPorts} onChange={(e) => setS({ ...s, customPorts: e.target.value })} />
          </Field>
          <div className="form-grid">
            <Field label={t("set.pingtimeout")}>
              <input type="number" min={100} max={10000} step={100} value={s.pingTimeoutMs} onChange={(e) => setS({ ...s, pingTimeoutMs: num(e.target.value, s.pingTimeoutMs) })} />
            </Field>
            <Field label={t("set.connecttimeout")}>
              <input type="number" min={100} max={10000} step={100} value={s.connectTimeoutMs} onChange={(e) => setS({ ...s, connectTimeoutMs: num(e.target.value, s.connectTimeoutMs) })} />
            </Field>
            <Field label={t("set.concurrency")}>
              <input type="number" min={1} max={128} value={s.hostConcurrency} onChange={(e) => setS({ ...s, hostConcurrency: num(e.target.value, s.hostConcurrency) })} />
            </Field>
          </div>
        </Card>

        <Card title={t("set.discovery")}>
          <Toggle checked={s.discovery.enabled} onChange={(v) => setS({ ...s, discovery: { ...s.discovery, enabled: v } })} label={t("set.discovery.enabled")} />
          <div className="proto-grid">
            {protocols.map((p) => {
              const off = disabled.has(p.id);
              const unavailable = p.needsCapture && !caps?.capture;
              return (
                <button
                  key={p.id}
                  type="button"
                  className={`proto-toggle${off ? "" : " is-on"}${unavailable ? " is-off" : ""}`}
                  aria-pressed={!off}
                  disabled={!s.discovery.enabled}
                  title={unavailable ? t("feed.needscapture") : p.transport}
                  onClick={() => toggleProto(p.id)}
                >
                  {p.name}
                </button>
              );
            })}
          </div>
          <div className="form-grid">
            <Field label={t("set.discovery.duration")}>
              <input type="number" min={2} max={60} value={s.discovery.durationSec} onChange={(e) => setS({ ...s, discovery: { ...s.discovery, durationSec: num(e.target.value, s.discovery.durationSec) } })} />
            </Field>
          </div>
          {!mac && (
            <Toggle checked={s.discovery.useCapture} onChange={(v) => setS({ ...s, discovery: { ...s.discovery, useCapture: v } })} label={t("set.discovery.capture")} />
          )}
          <Toggle
            checked={s.discovery.gateway}
            onChange={(v) => setS({ ...s, discovery: { ...s.discovery, gateway: v } })}
            label={t("set.discovery.gateway")}
            hint={t("set.discovery.gateway.hint")}
          />
        </Card>

        <Card title={t("set.shares")}>
          <Toggle checked={shares.enabled} onChange={(v) => setShares({ enabled: v })} label={t("set.shares.enabled")} hint={t("set.shares.enabled.hint")} />
          {!mac && (
            <Toggle
              checked={shares.useSession && sessionOK}
              disabled={!shares.enabled || !sessionOK}
              onChange={(v) => setShares({ useSession: v })}
              label={t("set.shares.session")}
              hint={sessionOK ? t("set.shares.session.hint") : t("set.shares.session.unavailable")}
            />
          )}
          <Toggle checked={shares.tryGuest} disabled={!shares.enabled} onChange={(v) => setShares({ tryGuest: v })} label={t("set.shares.guest")} hint={t("set.shares.guest.hint")} />
          <Toggle checked={shares.testAccess} disabled={!shares.enabled} onChange={(v) => setShares({ testAccess: v })} label={t("set.shares.test")} hint={t("set.shares.test.hint")} />
          <div className="field field-wide">
            <span className="field-label">{t("set.shares.account")}</span>
            <div className="form-grid form-grid-3">
              <Field label={t("set.shares.domain")}>
                <input type="text" spellCheck={false} autoComplete="off" disabled={!shares.enabled} value={shares.domain ?? ""} onChange={(e) => setShares({ domain: e.target.value })} />
              </Field>
              <Field label={t("set.shares.user")}>
                <input type="text" spellCheck={false} autoComplete="off" disabled={!shares.enabled} value={shares.user ?? ""} onChange={(e) => setShares({ user: e.target.value })} />
              </Field>
              <Field label={t("set.shares.password")}>
                <input type="password" autoComplete="new-password" disabled={!shares.enabled || !shares.user} value={shares.password ?? ""} onChange={(e) => setShares({ password: e.target.value })} />
              </Field>
            </div>
          </div>
          <p className="note-line">
            <Info size={14} /> {caps?.secrets ? t("set.shares.storage") : caps?.os === "windows" || caps?.os === "darwin" ? t("set.secrets.unsaved") : t("set.shares.storage.plain")}
          </p>
          {caps?.secretsUnreadable && (
            <p className="note-line">
              <TriangleAlert size={14} /> {t("set.secrets.unreadable")}
            </p>
          )}
        </Card>

        <Card title={t("set.snmp")}>
          <Toggle checked={s.snmp.enabled} onChange={(v) => setS({ ...s, snmp: { ...s.snmp, enabled: v } })} label={t("set.snmp.enabled")} />
          <Toggle checked={s.snmp.topology} disabled={!s.snmp.enabled} onChange={(v) => setS({ ...s, snmp: { ...s.snmp, topology: v } })} label={t("set.snmp.topology")} />
          <div className="field field-wide">
            <span className="field-label">{t("set.snmp.communities")}</span>
            <Communities value={s.snmp.communities ?? []} onChange={(communities) => setS({ ...s, snmp: { ...s.snmp, communities } })} />
            <span className="hint">{t("set.snmp.communities.hint")}</span>
          </div>
          <div className="field field-wide">
            <span className="field-label">{t("set.snmp.v3")}</span>
            <V3List value={s.snmp.v3 ?? []} onChange={(v3) => setS({ ...s, snmp: { ...s.snmp, v3 } })} />
          </div>
          <div className="form-grid">
            <Field label={t("set.snmp.port")}>
              <input type="number" min={1} max={65535} value={s.snmp.port} onChange={(e) => setS({ ...s, snmp: { ...s.snmp, port: num(e.target.value, s.snmp.port) } })} />
            </Field>
            <Field label={t("set.snmp.timeout")}>
              <input type="number" min={200} max={10000} step={100} value={s.snmp.timeoutMs} onChange={(e) => setS({ ...s, snmp: { ...s.snmp, timeoutMs: num(e.target.value, s.snmp.timeoutMs) } })} />
            </Field>
          </div>
          <p className="note-line">
            <Info size={14} /> {caps?.secrets ? t("set.snmp.storage") : caps?.os === "windows" || caps?.os === "darwin" ? t("set.secrets.unsaved") : t("set.snmp.storage.plain")}
          </p>
          {caps?.secretsUnreadable && (
            <p className="note-line">
              <TriangleAlert size={14} /> {t("set.secrets.unreadable")}
            </p>
          )}
        </Card>

        <Card title={t("set.tls")}>
          <Toggle checked={s.tls.enabled} onChange={(v) => setS({ ...s, tls: { ...s.tls, enabled: v } })} label={t("set.tls.enabled")} />
          <Toggle checked={s.tls.deep} disabled={!s.tls.enabled} onChange={(v) => setS({ ...s, tls: { ...s.tls, deep: v } })} label={t("set.tls.deep")} />
          <div className="form-grid">
            <Field label={t("set.tls.expiry")}>
              <input type="number" min={1} max={365} value={s.tls.expiryDays} onChange={(e) => setS({ ...s, tls: { ...s.tls, expiryDays: num(e.target.value, s.tls.expiryDays) } })} />
            </Field>
          </div>
        </Card>

        <Card title={t("set.tools")}>
          <p className={`note-line${caps?.nmapPath ? " is-ok" : ""}`}>
            {caps?.nmapPath ? <CircleCheck size={14} /> : <Info size={14} />}
            {caps?.nmapPath ? t("set.nmap.found", { v: caps.nmapVersion ?? "" }) : t("set.nmap.missing")}
          </p>
          <Toggle checked={s.nmap.enabled} onChange={(v) => setS({ ...s, nmap: { ...s.nmap, enabled: v } })} label={t("set.nmap.enabled")} />
          <Field label={t("set.nmap.path")} wide>
            <input type="text" className="mono" spellCheck={false} value={s.nmap.path ?? ""} placeholder={caps?.nmapPath ?? ""} onChange={(e) => setS({ ...s, nmap: { ...s.nmap, path: e.target.value } })} />
          </Field>
          <CaptureNote state={captureStateOf(caps)} detail={caps?.captureDetail ?? ""} />
          <ToolsInstall caps={caps} />
        </Card>

        <Card title={t("set.data")}>
          <div className="form-grid">
            <Field label={t("set.history.keep")}>
              <input type="number" min={1} max={500} value={s.historyKeep} onChange={(e) => setS({ ...s, historyKeep: num(e.target.value, s.historyKeep) })} />
            </Field>
          </div>
          {caps?.configDir && (
            <div className="setting-row">
              <span>{t("set.data.dir")}</span>
              <span className="mono dim selectable">{caps.configDir}</span>
            </div>
          )}
          {(caps?.dataProblems ?? []).map((p) => (
            <p className="note-line" key={p.file}>
              <TriangleAlert size={14} /> {dataProblemText(p)}
            </p>
          ))}
          <div>
            <Button
              onClick={async () => {
                await run(api.loadDemo());
                setState({ view: "devices", selectedKey: null, caps: await api.capabilities().catch(() => caps) });
              }}
            >
              {t("set.demo")}
            </Button>
          </div>
          <ResetData />
        </Card>

        <Card title={t("set.kb")}>
          <KnowledgeCard />
        </Card>

        <Card title={t("set.diag")}>
          <Diagnostics />
        </Card>

        <p className="about dim">
          {t("set.about.body", { v: caps?.version ?? "", n: (caps?.ouiEntries ?? 0).toLocaleString(), p: caps?.protocolsCount ?? protocols.length })}
        </p>
      </div>
    </div>
  );
}
