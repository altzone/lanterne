// Bandeau affiché au lancement quand Lanterne s'est arrêté brutalement la
// fois précédente. Le résumé (cause et pile fautive, quelques lignes) se
// copie ; le rapport complet, trop long pour un message, s'enregistre dans
// un fichier.
import { useEffect, useState } from "react";
import { ClipboardCopy, Save, TriangleAlert, X } from "lucide-react";
import { api } from "../api";
import { t } from "../i18n";
import type { CrashReport } from "../types";
import { toast } from "../store";
import { copyText } from "../lib/util";
import { Button } from "./ui";

export function CrashNotice() {
  const [report, setReport] = useState<CrashReport | null>(null);

  useEffect(() => {
    api
      .crashReport()
      .then((r) => setReport(r?.previous ? r : null))
      .catch(() => undefined);
  }, []);

  if (!report) return null;
  const dismiss = () => {
    setReport(null);
    api.dismissCrashReport().catch(() => undefined);
  };
  const save = async () => {
    try {
      const path = await api.saveCrashReport();
      if (path) toast("success", t("crash.saved"), path);
    } catch (e: any) {
      toast("error", t("common.error"), e?.message ?? String(e));
    }
  };
  return (
    <div className="crash-notice" role="alert">
      <TriangleAlert size={16} />
      <div className="crash-notice-text">
        <strong>{t("crash.title")}</strong>
        <span>{t("crash.body")}</span>
      </div>
      <Button size="sm" variant="primary" icon={<ClipboardCopy size={14} />} onClick={() => copyText(report.text)}>
        {t("crash.copy")}
      </Button>
      <Button size="sm" icon={<Save size={14} />} onClick={save}>
        {t("crash.save")}
      </Button>
      <Button size="sm" variant="ghost" icon={<X size={14} />} title={t("crash.dismiss")} onClick={dismiss} />
    </div>
  );
}
