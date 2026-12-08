// Onglet Aperçu : identité, réseau, noms, fiche personnelle.
import { useEffect, useState } from "react";
import { EyeOff, Info } from "lucide-react";
import { api } from "../../api";
import { getState } from "../../store";
import { fmtAgo, fmtDateTime, fmtRtt, has, t, typeLabel } from "../../i18n";
import type { Device, DeviceMeta } from "../../types";
import { changeLabel, copyText, macKind, macWhyKey, run, splitReason } from "../../lib/util";
import { Badge, Button, KV, Meter, Section, Toggle } from "../ui";

const TYPES = [
  "router", "firewall", "switch", "ap", "computer", "server", "hypervisor", "vm", "phone", "tablet", "printer", "nas",
  "camera", "tv", "speaker", "console", "iot", "voip", "ups", "industrial",
];

function reasonText(reason: string): { family: string; detail: string } {
  const { family, detail } = splitReason(reason);
  const label = has("reason." + family) ? t("reason." + family) : family;
  const key = `reason.${family}.${detail}`;
  return { family: label, detail: has(key) ? t(key) : detail };
}

function MetaForm({ d }: { d: Device }) {
  const [meta, setMeta] = useState<DeviceMeta>(d.meta ?? {});
  const [busy, setBusy] = useState(false);
  useEffect(() => setMeta(d.meta ?? {}), [d.id, d.meta]);
  const dirty = JSON.stringify(meta) !== JSON.stringify(d.meta ?? {});

  const save = async () => {
    setBusy(true);
    await run(api.setMeta(d.id, meta), t("detail.saved"));
    setBusy(false);
  };
  const forget = async () => {
    if (window.confirm(t("detail.forget.confirm"))) await run(api.forget(d.id, d.key));
  };
  // Une correction enregistrée peut être généralisée au constructeur ou au modèle.
  const saved = d.meta?.typeOverride ?? "";
  const canVendor = d.macInfo?.kind === "universal" && !!d.macInfo.vendor && !!d.vendor;
  // Portées déjà généralisées pour ce type, le temps que la fiche reste ouverte.
  const [learned, setLearned] = useState<string[]>([]);
  useEffect(() => setLearned([]), [d.id, saved]);
  const learn = async (scope: "vendor" | "model") => {
    if ((await run(api.learnType(d.key, scope, saved), t("learn.done"))) !== undefined) setLearned((l) => [...l, scope]);
  };

  return (
    <form
      className="meta-form"
      onSubmit={(e) => {
        e.preventDefault();
        void save();
      }}
    >
      <label className="field">
        <span className="field-label">{t("detail.customname")}</span>
        <input type="text" value={meta.customName ?? ""} placeholder={d.name || ""} onChange={(e) => setMeta({ ...meta, customName: e.target.value })} />
      </label>
      <label className="field">
        <span className="field-label">{t("detail.typeoverride")}</span>
        <select value={meta.typeOverride ?? ""} onChange={(e) => setMeta({ ...meta, typeOverride: e.target.value })}>
          <option value="">{t("type.auto")}</option>
          {TYPES.map((x) => (
            <option key={x} value={x}>
              {typeLabel(x)}
            </option>
          ))}
        </select>
      </label>
      {saved && !dirty && (canVendor || d.model) && (
        <p className="learn field-wide">
          <span className="dim">{t("learn.intro")}</span>
          {canVendor && (
            <button type="button" className="link" disabled={learned.includes("vendor")} onClick={() => void learn("vendor")}>
              {learned.includes("vendor") && "✓ "}
              {t("learn.vendor", { v: d.vendor ?? "" })}
            </button>
          )}
          {d.model && (
            <button type="button" className="link" disabled={learned.includes("model")} onClick={() => void learn("model")}>
              {learned.includes("model") && "✓ "}
              {t("learn.model", { m: d.model })}
            </button>
          )}
        </p>
      )}
      <label className="field field-wide">
        <span className="field-label">{t("detail.notes")}</span>
        <textarea rows={2} value={meta.notes ?? ""} placeholder={t("detail.notes.placeholder")} onChange={(e) => setMeta({ ...meta, notes: e.target.value })} />
      </label>
      <div className="meta-foot">
        <Toggle checked={!!meta.trusted} onChange={(v) => setMeta({ ...meta, trusted: v })} label={t("detail.trusted")} />
        <span className="grow" />
        <button type="button" className="link link-danger" onClick={forget}>
          {t("detail.forget")}
        </button>
        <Button type="submit" variant="primary" size="sm" disabled={!dirty} busy={busy}>
          {t("detail.save")}
        </Button>
      </div>
    </form>
  );
}

export function Overview({ d }: { d: Device }) {
  const mi = d.macInfo;
  const why = macWhyKey(d);
  const kind = macKind(d);
  const lang = getState().lang;
  const derived = mi?.note?.startsWith("derived:") ? mi.note.slice(8) : "";
  const reasons = (d.typeReasons ?? []).map(reasonText);
  const os = [d.os, d.osDetail && d.osDetail !== d.os ? d.osDetail : ""].filter(Boolean).join(" · ");

  return (
    <>
      <Section title={t("detail.identity")}>
        <dl className="kvs">
          <KV label={t("col.name")} copy={d.name}>{d.name}</KV>
          <KV label={t("col.type")}>
            <span className="type-line">
              <span>{typeLabel(d.type || "unknown")}</span>
              {d.type !== "unknown" && d.typeConfidence > 0 && (
                <span className="confidence" title={t("detail.confidence", { n: d.typeConfidence })}>
                  <Meter percent={d.typeConfidence} tone={d.typeConfidence >= 70 ? "ok" : d.typeConfidence >= 45 ? "accent" : "neutral"} label={t("detail.confidence", { n: d.typeConfidence })} />
                  <span className="dim">{d.typeConfidence} %</span>
                </span>
              )}
            </span>
          </KV>
          <KV label={t("col.vendor")}>{d.vendor}</KV>
          <KV label={t("col.model")}>{d.model}</KV>
          <KV label={t("col.os")}>{os}</KV>
          <KV label={t("detail.serial")} mono copy={d.serial}>{d.serial}</KV>
          <KV label={t("detail.firmware")}>{d.firmware}</KV>
        </dl>
        {reasons.length > 0 && (
          <details className="reasons">
            <summary>{t("detail.why")}</summary>
            <ul>
              {reasons.map((r, i) => (
                <li key={i}>
                  <span className="reason-family">{r.family}</span>
                  <span>{r.detail}</span>
                </li>
              ))}
            </ul>
          </details>
        )}
        <p className="fp-row">
          <button
            type="button"
            className="link"
            title={t("fp.hint")}
            onClick={async () => {
              const text = await run(api.fingerprint(d.key));
              if (text) await copyText(text, t("fp.copied"));
            }}
          >
            {t("fp.copy")}
          </button>
        </p>
      </Section>

      <Section title={t("detail.network")}>
        <dl className="kvs">
          <KV label={t("col.ip")} mono copy={d.ip}>{d.ip}</KV>
          {(d.ipv6 ?? []).length > 0 && (
            <KV label="IPv6" mono>
              <span className="stack">{d.ipv6!.map((x) => <span key={x}>{x}</span>)}</span>
            </KV>
          )}
          <KV label={t("col.mac")} copy={d.mac}>
            {d.mac ? (
              <span className="stack">
                <span className="mono">{d.mac}</span>
                {mi?.kind === "universal" && <span className="dim small">{mi.vendor ? `${t("mac.universal")} : ${mi.vendor}` : t("mac.novendor")}</span>}
                {mi?.kind === "virtual" && <span className="dim small">{t("mac.virtual.full", { v: mi.virtual ?? "" })}</span>}
                {mi?.kind === "special" && (
                  <span className="dim small">
                    {mi.redundancy ? t("mac.router.full", { p: mi.redundancy === "VRRP" ? t("tools.mac.vrrp") : mi.redundancy, g: mi.group ?? 0 }) : mi.note || t("mac.special")}
                  </span>
                )}
              </span>
            ) : (
              <span className="stack">
                <span className="dim">{t(why ?? "mac.unknown")}</span>
                {why && <span className="dim small">{t(`${why}.help`)}</span>}
              </span>
            )}
          </KV>
        </dl>
        {kind === "private" && (
          <div className="callout callout-violet">
            <EyeOff size={16} aria-hidden />
            <div>
              <strong>{t("mac.random.full")}</strong>
              <p>{t("mac.random.help")}</p>
              {derived && <p>{t("mac.derived", { v: derived })}</p>}
            </div>
          </div>
        )}
        {kind === "local" && (
          <div className="callout callout-neutral">
            <Info size={16} aria-hidden />
            <div>
              <strong>{t("mac.local.full")}</strong>
              <p>{t("mac.local.help")}</p>
              {derived && <p>{t("mac.derived", { v: derived })}</p>}
            </div>
          </div>
        )}
        <dl className="kvs">
          <KV label={t("col.rtt")}>{d.rttMs ? `${fmtRtt(d.rttMs)}${d.ttl ? ` · TTL ${d.ttl}` : ""}` : d.ttl ? `TTL ${d.ttl}` : ""}</KV>
          {d.attachment && (
            <KV label={t("detail.attachment")}>
              <span className="stack">
                <span>
                  {d.attachment.switchName || d.attachment.switchIp} · <strong>{d.attachment.ifName || `#${d.attachment.ifIndex}`}</strong>
                  {d.attachment.vlan ? ` · VLAN ${d.attachment.vlan}` : ""}
                </span>
                {(d.attachment.macCount ?? 0) > 1 && <span className="dim">{t("detail.attachment.macs", { n: d.attachment.macCount! })}</span>}
              </span>
            </KV>
          )}
          <KV label={t("detail.firstseen")}>
            <span title={fmtDateTime(d.firstSeen)}>{fmtAgo(d.firstSeen)}</span>
          </KV>
          <KV label={t("detail.lastseen")}>
            <span title={fmtDateTime(d.lastSeen)}>{fmtAgo(d.lastSeen)}</span>
          </KV>
          {(d.sources ?? []).length > 0 && (
            <KV label={t("detail.sources")}>
              <span className="tags">{d.sources!.map((s) => <Badge key={s}>{s}</Badge>)}</span>
            </KV>
          )}
        </dl>
      </Section>

      {(d.changes ?? []).length > 0 && (
        <Section title={t("detail.changes")}>
          <ul className="plain-list">
            {d.changes!.map((c) => (
              <li key={c}>{changeLabel(c, lang)}</li>
            ))}
          </ul>
        </Section>
      )}

      {(d.names ?? []).length > 1 && (
        <Section title={t("detail.names")}>
          <dl className="kvs">
            {d.names!.map((n) => (
              <KV key={n.source + n.name} label={n.source}>{n.name}</KV>
            ))}
          </dl>
        </Section>
      )}

      <Section title={t("detail.notes")}>
        <MetaForm d={d} />
      </Section>
    </>
  );
}
