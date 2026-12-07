// Barre d'état : avancement du scan, surveillance, écoute.
import { Activity, FlaskConical, Radio } from "lucide-react";
import { useStore } from "../store";
import { fmtAgo, fmtDuration, t, tn } from "../i18n";
import { Spinner } from "./ui";

export function StatusBar() {
  const scan = useStore((s) => s.scan);
  const count = useStore((s) => s.devices.size);
  const monitor = useStore((s) => s.monitor);
  const listening = useStore((s) => s.listening);
  const demo = useStore((s) => s.caps?.demo);

  let left;
  if (scan.running) {
    left = (
      <>
        <Spinner size={13} />
        <strong>{scan.monitor ? t("scan.monitor") : t("phase." + scan.phase)}</strong>
        <span className="sep">·</span>
        <span>{t("scan.progress", { probed: scan.probed, total: scan.total, found: scan.found, analyzed: scan.analyzed })}</span>
      </>
    );
  } else if (scan.phase === "error") {
    left = <span className="text-danger">{scan.error || t("phase.error")}</span>;
  } else if (count > 0) {
    left = (
      <>
        <strong>{t("phase." + (scan.phase === "cancelled" ? "cancelled" : scan.phase === "done" ? "done" : "idle"))}</strong>
        <span className="sep">·</span>
        <span>{scan.durationMs ? tn("scan.summary", count, { d: fmtDuration(scan.durationMs) }) : tn("list.count", count)}</span>
        {scan.targets && (
          <>
            <span className="sep">·</span>
            <span className="mono">{scan.targets}</span>
          </>
        )}
        {scan.finishedAt && !scan.finishedAt.startsWith("0001") && (
          <>
            <span className="sep">·</span>
            <span>{fmtAgo(scan.finishedAt)}</span>
          </>
        )}
      </>
    );
  } else {
    left = <span>{t("phase.idle")}</span>;
  }

  return (
    <footer className="statusbar">
      <div className="statusbar-left">{left}</div>
      <div className="statusbar-right">
        {demo && (
          <span className="status-chip">
            <FlaskConical size={13} /> {t("common.demo")}
          </span>
        )}
        {listening && (
          <span className="status-chip is-on">
            <Radio size={13} /> {t("feed.listen")}
          </span>
        )}
        {monitor.running && (
          <span className="status-chip is-on">
            <Activity size={13} /> {t("nav.monitor")}
          </span>
        )}
      </div>
    </footer>
  );
}
