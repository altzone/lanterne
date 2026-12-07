// Onglet SSL/TLS : certificats, protocoles et constats.
import { useState } from "react";
import { CircleAlert, CircleCheck, Info, TriangleAlert } from "lucide-react";
import { api } from "../../api";
import { upsertDevices } from "../../store";
import { coded, fmtDate, issueLabel, t } from "../../i18n";
import type { CertInfo, Device, TLSIssue, TLSReport } from "../../types";
import { run } from "../../lib/util";
import { Badge, Button, Empty, KV } from "../ui";

export function gradeTone(grade?: string): "ok" | "warn" | "danger" | "neutral" {
  if (!grade) return "neutral";
  const g = grade[0].toUpperCase();
  if (g === "A") return "ok";
  if (g === "B" || g === "C") return "warn";
  return "danger";
}

export function daysLabel(cert?: CertInfo): string {
  if (!cert) return "";
  return cert.daysLeft < 0 ? t("tls.days.expired", { n: -cert.daysLeft }) : t("tls.days.left", { n: cert.daysLeft });
}

export function daysTone(cert?: CertInfo, threshold = 30): "ok" | "warn" | "danger" {
  if (!cert) return "ok";
  if (cert.daysLeft < 0 || cert.expired) return "danger";
  if (cert.daysLeft <= threshold) return "warn";
  return "ok";
}

export function IssueLine({ issue }: { issue: TLSIssue }) {
  const icon = issue.severity === "critical" ? <CircleAlert size={14} /> : issue.severity === "warning" ? <TriangleAlert size={14} /> : <Info size={14} />;
  return (
    <li className={`issue issue-${issue.severity}`}>
      {icon}
      <span>
        <strong>{issueLabel(issue.code)}</strong>
        {issue.detail && <span className="dim"> — {issue.detail}</span>}
      </span>
    </li>
  );
}

function Report({ d, r }: { d: Device; r: TLSReport }) {
  const [busy, setBusy] = useState(false);
  const c = r.cert;

  const deep = async () => {
    setBusy(true);
    const names = [r.serverName, ...(d.names ?? []).map((n) => n.name)].filter((x): x is string => !!x);
    const rep = await run(api.auditTLS(d.ip, r.port, Array.from(new Set(names))));
    setBusy(false);
    if (rep) upsertDevices([{ ...d, tls: (d.tls ?? []).map((x) => (x.port === r.port ? rep : x)) }]);
  };

  return (
    <article className="tls-card">
      <header>
        <span className={`grade grade-${gradeTone(r.grade)}`} title={t("tls.grade")}>{r.grade || "?"}</span>
        <div className="tls-head">
          <strong>
            <span className="mono">:{r.port}</span>
            {r.startTls ? ` · STARTTLS ${r.startTls}` : ""}
          </strong>
          <span className="dim">{[r.negotiatedVersion, r.negotiatedCipher].filter(Boolean).join(" · ")}</span>
        </div>
        {d.status !== "gone" && (
          <Button size="sm" busy={busy} onClick={deep} title={t("tls.deep")}>
            {busy ? t("tls.deep.running") : t("tls.deep")}
          </Button>
        )}
      </header>

      {r.error && !c && <p className="text-danger">{coded("tlserr", r.error)}</p>}

      {(r.issues ?? []).length > 0 ? (
        <ul className="issues">
          {r.issues!.map((i, n) => (
            <IssueLine key={i.code + n} issue={i} />
          ))}
        </ul>
      ) : (
        c && (
          <p className="tls-ok">
            <CircleCheck size={14} /> {t("tls.noissue")}
          </p>
        )
      )}

      {c && (
        <dl className="kvs">
          <KV label={t("tls.subject")}>{c.commonName || c.subject}</KV>
          <KV label={t("tls.issuer")}>
            {c.selfSigned ? <Badge tone="warn">{t("issue.self_signed")}</Badge> : c.issuerCn || c.issuer}
          </KV>
          <KV label={t("tls.validity")}>
            <span className="stack">
              <span>
                {fmtDate(c.notBefore)} → {fmtDate(c.notAfter)}
              </span>
              <span className={`text-${daysTone(c)}`}>{daysLabel(c)}</span>
            </span>
          </KV>
          {(c.sans ?? []).length > 0 && (
            <KV label={t("tls.sans")}>
              <span className="tags">
                {c.sans!.slice(0, 12).map((s) => (
                  <Badge key={s}>{s}</Badge>
                ))}
                {c.sans!.length > 12 && <span className="dim">+{c.sans!.length - 12}</span>}
              </span>
            </KV>
          )}
          <KV label={t("tls.key")}>{[c.keyType, c.keyBits ? `${c.keyBits} bits` : ""].filter(Boolean).join(" · ")}</KV>
          <KV label={t("tls.signature")}>{c.sigAlg}</KV>
          <KV label={t("tls.trust")}>
            {r.trusted ? (
              <span className="text-ok">{t("tls.trusted")}</span>
            ) : (
              <span className="stack">
                <span className="text-warn">{t("tls.untrusted")}</span>
                {r.trustError && <span className="dim small">{coded("trust", r.trustError)}</span>}
              </span>
            )}
          </KV>
          <KV label={t("tls.fingerprint")} mono copy={c.sha256}>
            {c.sha256}
          </KV>
        </dl>
      )}

      {(r.versions ?? []).length > 0 && (
        <div className="tls-versions">
          <span className="dim">{t("tls.protocols")}</span>
          {r.versions!.map((v) => {
            const old = /SSL|1\.0|1\.1/.test(v.name);
            const cls = !v.tested ? "untested" : v.supported ? (old ? "bad" : "good") : "off";
            return (
              <span key={v.name} className={`proto proto-${cls}`} title={!v.tested ? t("tls.notdeep") : undefined}>
                {v.name}
              </span>
            );
          })}
        </div>
      )}
      {(r.weakCiphers ?? []).length > 0 && (
        <details className="weak">
          <summary>
            {t("tls.weak")} ({r.weakCiphers!.length})
          </summary>
          <ul className="mono">
            {r.weakCiphers!.map((x) => (
              <li key={x}>{x}</li>
            ))}
          </ul>
        </details>
      )}
    </article>
  );
}

export function TLSTab({ d }: { d: Device }) {
  const reports = d.tls ?? [];
  if (reports.length === 0) return <Empty title={t("detail.notls")} />;
  return (
    <div className="tls-list">
      {reports.map((r) => (
        <Report key={r.port} d={d} r={r} />
      ))}
    </div>
  );
}
