// Carte « Diagnostic » des réglages : vérifie un à un les mécanismes dont le
// scan dépend sur ce poste et produit un rapport à transmettre.
import { useEffect, useState } from "react";
import { Circle, CircleCheck, CircleX, ClipboardCopy, Info, Save, Stethoscope, TriangleAlert } from "lucide-react";
import { api, on } from "../api";
import { has, t } from "../i18n";
import { getState } from "../store";
import type { DiagCheck, DiagReport } from "../types";
import { copyText, run } from "../lib/util";
import { Button, Spinner } from "./ui";

function StatusIcon({ status }: { status?: string }) {
  switch (status) {
    case "ok":
      return <CircleCheck size={15} className="diag-ok" />;
    case "warn":
      return <TriangleAlert size={15} className="diag-warn" />;
    case "fail":
      return <CircleX size={15} className="diag-fail" />;
    case "info":
      return <Info size={15} className="diag-info" />;
    case "running":
      return <Spinner size={15} />;
  }
  return <Circle size={15} className="diag-pending" />;
}

function fmtMs(ms: number): string {
  if (ms < 1) return "";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toLocaleString(getState().lang === "en" ? "en-GB" : "fr-FR", { maximumFractionDigits: 1 })} s`;
}

export function Diagnostics() {
  const [running, setRunning] = useState(false);
  const [ids, setIds] = useState<string[]>([]);
  const [checks, setChecks] = useState<Record<string, DiagCheck>>({});
  const [current, setCurrent] = useState<string | null>(null);
  const [report, setReport] = useState<DiagReport | null>(null);

  useEffect(() => {
    const offStart = on("diag:start", (id: string) => setCurrent(id));
    const offCheck = on("diag:check", (c: DiagCheck) => setChecks((m) => ({ ...m, [c.id]: c })));
    return () => {
      offStart();
      offCheck();
    };
  }, []);

  const start = async () => {
    setRunning(true);
    setChecks({});
    setReport(null);
    setCurrent(null);
    setIds((await run(api.diagnosticChecks())) ?? []);
    const rep = await run(api.runDiagnostics());
    if (rep) {
      setReport(rep);
      setIds(rep.checks.map((c) => c.id));
      setChecks(Object.fromEntries(rep.checks.map((c) => [c.id, c])));
    }
    setCurrent(null);
    setRunning(false);
  };

  const count = (status: string) => (report?.checks ?? []).filter((c) => c.status === status).length;

  return (
    <>
      <p className="hint">{t("diag.intro")}</p>
      <div className="diag-actions">
        <Button variant="primary" icon={<Stethoscope size={15} />} busy={running} onClick={start}>
          {running ? t("diag.running") : report ? t("diag.again") : t("diag.run")}
        </Button>
        {report && (
          <>
            <Button icon={<Save size={15} />} onClick={() => run(api.saveDiagnostics())}>
              {t("diag.save")}
            </Button>
            <Button icon={<ClipboardCopy size={15} />} onClick={() => copyText(report.text)}>
              {t("diag.copy")}
            </Button>
          </>
        )}
      </div>

      {ids.length > 0 && (
        <ul className="diag-list">
          {ids.map((id) => {
            const c = checks[id];
            const status = c?.status ?? (running && current === id ? "running" : undefined);
            return (
              <li key={id} className={"diag-row" + (c ? "" : " is-pending")}>
                <StatusIcon status={status} />
                <div className="diag-main">
                  <span className="diag-label">{has("diag.c." + id) ? t("diag.c." + id) : id}</span>
                  {c && <span className="diag-detail selectable">{c.detail}</span>}
                </div>
                <span className="diag-ms dim">{c ? fmtMs(c.ms) : ""}</span>
              </li>
            );
          })}
        </ul>
      )}

      {report && (
        <p className="diag-summary">
          {t("diag.summary", { ok: count("ok"), warn: count("warn"), fail: count("fail") })}
          <span className="dim"> · {report.system}</span>
        </p>
      )}
      {report && getState().lang === "en" && <p className="hint">{t("diag.detail.lang")}</p>}
    </>
  );
}
