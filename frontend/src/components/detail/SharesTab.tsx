// Onglet Partages : dossiers et imprimantes partagés par l'appareil.
import { useState } from "react";
import { Cable, Copy, Folder, FolderOpen, HardDrive, History, Printer, TriangleAlert } from "lucide-react";
import { api } from "../../api";
import { useStore } from "../../store";
import { code, shareError, t, tn } from "../../i18n";
import type { Device, Share } from "../../types";
import { copyText, isOpenShare, openShares, run, sharePath } from "../../lib/util";
import { Badge, Button, Empty, Section } from "../ui";

export function ShareIcon({ share, size = 15 }: { share: Share; size?: number }) {
  switch (share.kind) {
    case "printer":
      return <Printer size={size} aria-hidden />;
    case "timemachine":
      return <History size={size} aria-hidden />;
    case "ipc":
    case "device":
      return <Cable size={size} aria-hidden />;
    default:
      return share.hidden ? <HardDrive size={size} aria-hidden /> : <Folder size={size} aria-hidden />;
  }
}

export function AccessBadge({ d, share }: { d: Device; share: Share }) {
  if (share.kind === "ipc" || share.kind === "device") return null;
  if (isOpenShare(d.shares, share)) return <Badge tone="warn">{t("shares.filter.open")}</Badge>;
  if (share.access === "read") return <Badge tone="ok">{t("share.access.read")}</Badge>;
  if (share.access === "denied") return <Badge tone="neutral">{t("share.access.denied")}</Badge>;
  return null;
}

/**
 * Boutons d'un partage : ouvrir (dossier SMB sous Windows) et copier le chemin.
 * L'Explorateur présente la session Windows à l'hôte qu'il ouvre : le bouton
 * n'est proposé que pour un appareil présent, jamais dans la démonstration,
 * et pas pour une imprimante, que Windows installerait.
 */
export function ShareActions({ d, share }: { d: Device; share: Share }) {
  // L'Explorateur sous Windows, le Finder sous macOS.
  const desktop = useStore((s) => s.caps?.os === "windows" || s.caps?.os === "darwin");
  const demo = useStore((s) => !!s.caps?.demo);
  const folder = share.kind === "disk" || share.kind === "timemachine";
  const openable = share.protocol === "smb" && folder && d.online && d.status !== "gone" && !demo;
  return (
    <span className="share-actions">
      {openable && (desktop || !api.inWails) && (
        <Button variant="ghost" size="sm" icon={<FolderOpen size={14} />} title={t("share.open")} onClick={() => run(api.openShare(d.ip, share.name))} />
      )}
      <Button variant="ghost" size="sm" icon={<Copy size={14} />} title={t("share.copy")} onClick={() => copyText(sharePath(d.ip, share))} />
    </span>
  );
}

function Row({ d, share }: { d: Device; share: Share }) {
  return (
    <li className={`share${share.hidden ? " is-hidden" : ""}`}>
      <span className="share-icon">
        <ShareIcon share={share} />
      </span>
      <div className="share-main">
        <div className="share-line">
          <strong className="selectable">{share.name}</strong>
          <span className="share-proto">{code("share.proto", share.protocol)}</span>
          {share.kind !== "disk" && <span className="dim">{code("share.kind", share.kind)}</span>}
        </div>
        {share.comment && <div className="share-sub dim">{share.comment}</div>}
      </div>
      <AccessBadge d={d} share={share} />
      <ShareActions d={d} share={share} />
    </li>
  );
}

export function SharesTab({ d }: { d: Device }) {
  const [showHidden, setShowHidden] = useState(false);
  const scan = d.shares;
  const all = scan?.shares ?? [];
  if (!scan || (all.length === 0 && !(scan.errors ?? []).length)) return <Empty title={t("share.none")} />;

  const visible = all.filter((s) => !s.hidden);
  const hidden = all.filter((s) => s.hidden);
  const open = openShares(d);

  return (
    <>
      {open.length > 0 && (
        <div className="callout callout-warn">
          <TriangleAlert size={16} />
          <div>
            <strong>{t("share.open.title")}</strong>
            <p>{t("share.open.body", { list: open.map((s) => s.name).join(", ") })}</p>
          </div>
        </div>
      )}
      {scan.auth && (
        <p className="share-via dim">
          {t("share.via." + scan.auth)}
          {scan.user ? <span className="mono"> · {scan.user}</span> : null}
          {scan.machine ? <span> · {scan.machine}</span> : null}
        </p>
      )}
      <ul className="share-list">
        {visible.map((s) => (
          <Row key={s.protocol + s.name} d={d} share={s} />
        ))}
        {showHidden && hidden.map((s) => <Row key={s.protocol + s.name} d={d} share={s} />)}
      </ul>
      {hidden.length > 0 && (
        <button type="button" className="link" onClick={() => setShowHidden(!showHidden)}>
          {t("shares.admin")} ({hidden.length})
        </button>
      )}
      {(scan.errors ?? []).length > 0 && (
        <Section title={t("share.errors")}>
          <ul className="plain-list small dim">
            {scan.errors!.map((e, i) => (
              <li key={i}>{shareError(e)}</li>
            ))}
          </ul>
        </Section>
      )}
      <p className="share-foot dim small">
        {tn("share.count", all.length)}
        {hidden.length > 0 ? ` (${tn("share.hiddencount", hidden.length)})` : ""}
      </p>
    </>
  );
}
