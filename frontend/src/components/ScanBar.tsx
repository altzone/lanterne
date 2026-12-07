// Barre de scan : réseau, plage, profil, lancement.
import { Play, Square } from "lucide-react";
import { api } from "../api";
import { setState, useStore } from "../store";
import { t, tn } from "../i18n";
import { networkLabel, run, scanTarget } from "../lib/util";
import { Button, Segmented } from "./ui";

export function ScanBar() {
  const networks = useStore((s) => s.networks);
  const form = useStore((s) => s.form);
  const scan = useStore((s) => s.scan);
  const net = networks.find((n) => n.name === form.iface);
  const running = scan.running;
  const pct = Math.round((scan.progress || 0) * 100);

  const submit = () => {
    if (running || !form.targets.trim()) return;
    void run(api.startScan({ targets: form.targets.trim(), interface: form.iface, profile: form.profile }));
  };

  return (
    <header className="scanbar">
      <div className="scanbar-row">
        <label className="scan-field scan-net">
          <span className="scan-label">{t("scan.network")}</span>
          <select
            value={form.iface}
            disabled={running}
            onChange={(e) => {
              const n = networks.find((x) => x.name === e.target.value);
              setState({ form: { ...form, iface: e.target.value, targets: n ? scanTarget(n) : form.targets } });
            }}
          >
            {networks.length === 0 && <option value="">—</option>}
            {networks.map((n) => (
              <option key={n.name + n.ip} value={n.name}>
                {networkLabel(n)}
              </option>
            ))}
          </select>
        </label>
        <label className="scan-field scan-targets">
          <span className="scan-label">{t("scan.targets")}</span>
          <input
            type="text"
            className="mono"
            spellCheck={false}
            value={form.targets}
            disabled={running}
            placeholder={t("scan.targets.hint")}
            onChange={(e) => setState({ form: { ...form, targets: e.target.value } })}
            onKeyDown={(e) => e.key === "Enter" && submit()}
          />
          {net && scanTarget(net) === form.targets.trim() && <span className="scan-count">{tn("scan.hosts", net.hosts)}</span>}
        </label>
        <Segmented
          label="Profil"
          value={form.profile as "quick" | "standard" | "deep"}
          onChange={(profile) => setState({ form: { ...form, profile } })}
          options={[
            { value: "quick", label: t("scan.profile.quick"), title: t("scan.profile.quick.hint") },
            { value: "standard", label: t("scan.profile.standard"), title: t("scan.profile.standard.hint") },
            { value: "deep", label: t("scan.profile.deep"), title: t("scan.profile.deep.hint") },
          ]}
        />
        {running ? (
          <Button variant="danger" icon={<Square size={14} />} onClick={() => run(api.stopScan())}>
            {t("scan.stop")}
          </Button>
        ) : (
          <Button variant="primary" icon={<Play size={14} />} disabled={!form.targets.trim()} onClick={submit}>
            {t("scan.start")}
          </Button>
        )}
      </div>
      <div className={`scan-progress${running ? " is-running" : ""}`} role="progressbar" aria-valuenow={pct} aria-valuemin={0} aria-valuemax={100} aria-hidden={!running}>
        <div className="scan-progress-fill" style={{ width: running ? `${Math.max(2, pct)}%` : "0%" }} />
      </div>
    </header>
  );
}
