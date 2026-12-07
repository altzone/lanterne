// Vue Certificats : tous les services SSL/TLS, les plus urgents d'abord.
import { useMemo } from "react";
import { ShieldCheck } from "lucide-react";
import { selectDevice, useStore } from "../store";
import { coded, fmtDate, issueLabel, t } from "../i18n";
import type { Device, TLSReport } from "../types";
import { displayName, ipToNum, reportSeverity } from "../lib/util";
import { Badge, Empty } from "../components/ui";
import { daysLabel, daysTone, gradeTone } from "../components/detail/TLSTab";
import { TypeIcon } from "../components/Icons";

interface Row {
  d: Device;
  r: TLSReport;
  sev: number;
}

export function CertsView() {
  const devices = useStore((s) => s.devices);
  const threshold = useStore((s) => s.settings?.tls.expiryDays ?? 30);

  const rows = useMemo(() => {
    const out: Row[] = [];
    for (const d of devices.values()) {
      for (const r of d.tls ?? []) {
        const s = reportSeverity(r);
        out.push({ d, r, sev: s === "critical" ? 0 : s === "warning" ? 1 : 2 });
      }
    }
    return out.sort((a, b) => a.sev - b.sev || (a.r.cert?.daysLeft ?? 1e9) - (b.r.cert?.daysLeft ?? 1e9) || ipToNum(a.d.ip) - ipToNum(b.d.ip) || a.r.port - b.r.port);
  }, [devices]);

  if (rows.length === 0) {
    return (
      <div className="view view-center">
        <Empty icon={<ShieldCheck size={40} strokeWidth={1.5} />} title={t("tls.empty.title")} body={t("tls.empty.body")} />
      </div>
    );
  }

  const crit = rows.filter((r) => r.sev === 0).length;
  const warn = rows.filter((r) => r.sev === 1).length;

  return (
    <div className="view">
      <header className="view-head">
        <h1>{t("nav.certs")}</h1>
        <p className="dim">{t("tls.summary", { n: rows.length, c: crit, w: warn })}</p>
      </header>
      <div className="view-scroll">
        <table className="grid-table certs">
          <thead>
            <tr>
              <th className="w-grade">{t("tls.grade")}</th>
              <th>{t("tls.host")}</th>
              <th>{t("tls.subject")}</th>
              <th>{t("tls.issuer")}</th>
              <th>{t("tls.expires")}</th>
              <th>{t("tls.issues")}</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(({ d, r }) => {
              const c = r.cert;
              const issues = (r.issues ?? []).filter((i) => i.severity !== "info");
              return (
                <tr key={d.key + r.port} tabIndex={0} onClick={() => selectDevice(d.key, "tls")} onKeyDown={(e) => e.key === "Enter" && selectDevice(d.key, "tls")}>
                  <td className="w-grade">
                    <span className={`grade grade-${gradeTone(r.grade)}`}>{r.grade || "?"}</span>
                  </td>
                  <td>
                    <span className="cell-name">
                      <TypeIcon type={d.type} />
                      <span className="stack">
                        <span className="name">{displayName(d) || d.ip}</span>
                        <span className="mono dim small">
                          {d.ip}:{r.port}
                        </span>
                      </span>
                    </span>
                  </td>
                  <td>{c ? c.commonName || c.subject : <span className="text-danger">{coded("tlserr", r.error) || "—"}</span>}</td>
                  <td>{c ? c.selfSigned ? <Badge tone="warn">{t("issue.self_signed")}</Badge> : c.issuerCn || c.issuer : "—"}</td>
                  <td>
                    {c ? (
                      <span className="stack">
                        <span>{fmtDate(c.notAfter)}</span>
                        <span className={`small text-${daysTone(c, threshold)}`}>{daysLabel(c)}</span>
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td>
                    {issues.length === 0 ? (
                      <span className="text-ok small">{t("tls.noissue")}</span>
                    ) : (
                      <span className="tags">
                        {issues.slice(0, 3).map((i, n) => (
                          <Badge key={i.code + n} tone={i.severity === "critical" ? "danger" : "warn"}>
                            {issueLabel(i.code)}
                          </Badge>
                        ))}
                        {issues.length > 3 && <span className="dim small">+{issues.length - 3}</span>}
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}
