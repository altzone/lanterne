// Vue Partages : tous les dossiers et imprimantes partagés sur le réseau.
import { useMemo, useState } from "react";
import { FolderTree, Search, TriangleAlert, X } from "lucide-react";
import { selectDevice, useStore } from "../store";
import { code, t, tn } from "../i18n";
import type { Device, Share } from "../types";
import { displayName, ipToNum, isOpenShare } from "../lib/util";
import { Button, Empty, Toggle } from "../components/ui";
import { TypeIcon } from "../components/Icons";
import { AccessBadge, ShareActions, ShareIcon } from "../components/detail/SharesTab";

type Filter = "all" | "open" | "disks" | "printers";

interface Row {
  d: Device;
  share: Share;
  open: boolean;
}

export function SharesView() {
  const devices = useStore((s) => s.devices);
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [admin, setAdmin] = useState(false);

  const rows = useMemo(() => {
    const out: Row[] = [];
    for (const d of devices.values()) {
      for (const share of d.shares?.shares ?? []) out.push({ d, share, open: isOpenShare(d.shares, share) });
    }
    return out.sort(
      (a, b) => Number(b.open) - Number(a.open) || ipToNum(a.d.ip) - ipToNum(b.d.ip) || Number(!!a.share.hidden) - Number(!!b.share.hidden) || a.share.name.localeCompare(b.share.name),
    );
  }, [devices]);

  if (rows.length === 0) {
    return (
      <div className="view view-center">
        <Empty icon={<FolderTree size={40} strokeWidth={1.5} />} title={t("shares.empty.title")} body={t("shares.empty.body")} />
      </div>
    );
  }

  const counts = {
    all: rows.filter((r) => admin || !r.share.hidden).length,
    open: rows.filter((r) => r.open).length,
    disks: rows.filter((r) => (admin || !r.share.hidden) && (r.share.kind === "disk" || r.share.kind === "timemachine")).length,
    printers: rows.filter((r) => r.share.kind === "printer").length,
    admin: rows.filter((r) => r.share.hidden).length,
  };
  const hosts = new Set(rows.map((r) => r.d.key)).size;
  const words = query.toLowerCase().split(/\s+/).filter(Boolean);

  const shown = rows.filter((r) => {
    if (!admin && r.share.hidden) return false;
    if (filter === "open" && !r.open) return false;
    if (filter === "disks" && r.share.kind !== "disk" && r.share.kind !== "timemachine") return false;
    if (filter === "printers" && r.share.kind !== "printer") return false;
    if (words.length) {
      const hay = [r.share.name, r.share.comment, r.share.protocol, displayName(r.d), r.d.ip, r.d.shares?.user].filter(Boolean).join(" ").toLowerCase();
      for (const w of words) if (!hay.includes(w)) return false;
    }
    return true;
  });

  const chips: { id: Filter; label: string; n: number; tone?: string }[] = [
    { id: "all", label: t("list.all"), n: counts.all },
    { id: "open", label: t("shares.filter.open"), n: counts.open, tone: "warn" },
    { id: "disks", label: t("shares.filter.disks"), n: counts.disks },
    { id: "printers", label: t("shares.filter.printers"), n: counts.printers },
  ];

  return (
    <div className="view">
      <header className="view-head">
        <div>
          <h1>{t("nav.shares")}</h1>
          <p className="dim">{tn("shares.summary", rows.length, { h: hosts })}</p>
        </div>
      </header>
      {counts.open > 0 && (
        <div className="view-banner">
          <div className="callout callout-warn">
            <TriangleAlert size={16} />
            <div>
              <strong>{t("share.open.title")}</strong>
              <p>
                {t("share.open.body", {
                  list: rows
                    .filter((r) => r.open)
                    .map((r) => `${r.share.name} (${displayName(r.d) || r.d.ip})`)
                    .join(", "),
                })}
              </p>
            </div>
          </div>
        </div>
      )}
      <div className="filterbar filterbar-view">
        <div className="search">
          <Search size={15} aria-hidden />
          <input
            type="search"
            value={query}
            placeholder={t("shares.search")}
            aria-label={t("shares.search")}
            spellCheck={false}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={(e) => e.key === "Escape" && setQuery("")}
          />
          {query && (
            <button type="button" className="search-clear" aria-label={t("list.clearfilters")} onClick={() => setQuery("")}>
              <X size={14} />
            </button>
          )}
        </div>
        <div className="chips" role="group">
          {chips.map((c) =>
            c.id !== "all" && c.n === 0 ? null : (
              <button
                key={c.id}
                type="button"
                className={`chip${filter === c.id ? " is-active" : ""}${c.tone ? ` chip-${c.tone}` : ""}`}
                aria-pressed={filter === c.id}
                onClick={() => setFilter(filter === c.id ? "all" : c.id)}
              >
                {c.label}
                <span className="chip-count">{c.n}</span>
              </button>
            ),
          )}
        </div>
        {counts.admin > 0 && (
          <div className="filterbar-right">
            <Toggle checked={admin} onChange={setAdmin} label={`${t("shares.admin")} (${counts.admin})`} />
          </div>
        )}
      </div>
      <div className="view-scroll">
        {shown.length === 0 ? (
          <div className="view-center">
            <Empty title={t("shares.nomatch")}>
              <Button
                onClick={() => {
                  setQuery("");
                  setFilter("all");
                }}
              >
                {t("list.clearfilters")}
              </Button>
            </Empty>
          </div>
        ) : (
          <table className="grid-table shares">
            <thead>
              <tr>
                <th>{t("shares.col.share")}</th>
                <th>{t("shares.col.host")}</th>
                <th>{t("shares.col.comment")}</th>
                <th>{t("shares.col.access")}</th>
                <th>{t("shares.col.via")}</th>
                <th className="w-actions" />
              </tr>
            </thead>
            <tbody>
              {shown.map(({ d, share }) => (
                <tr
                  key={d.key + share.protocol + share.name}
                  tabIndex={0}
                  className={share.hidden ? "is-dim" : ""}
                  onClick={() => selectDevice(d.key, "shares")}
                  onKeyDown={(e) => e.key === "Enter" && selectDevice(d.key, "shares")}
                >
                  <td>
                    <span className="cell-name">
                      <span className="share-icon">
                        <ShareIcon share={share} size={16} />
                      </span>
                      <span className="stack">
                        <span className="name selectable">{share.name}</span>
                        <span className="dim small">
                          {[code("share.proto", share.protocol), share.kind !== "disk" ? code("share.kind", share.kind) : "", share.hidden ? t("share.hidden") : ""].filter(Boolean).join(" · ")}
                        </span>
                      </span>
                    </span>
                  </td>
                  <td>
                    <span className="cell-name">
                      <TypeIcon type={d.type} />
                      <span className="stack">
                        <span className="name">{displayName(d) || d.ip}</span>
                        <span className="mono dim small">{d.ip}</span>
                      </span>
                    </span>
                  </td>
                  <td className="dim">{share.comment || "—"}</td>
                  <td>
                    <AccessBadge d={d} share={share} />
                  </td>
                  <td>
                    {d.shares?.auth ? (
                      <span className="stack">
                        <span>{share.protocol === "adisk" ? t("share.auth.announced") : t("share.auth." + d.shares.auth)}</span>
                        {d.shares.user && share.protocol !== "adisk" && <span className="mono dim small">{d.shares.user}</span>}
                      </span>
                    ) : (
                      "—"
                    )}
                  </td>
                  <td className="w-actions" onClick={(e) => e.stopPropagation()}>
                    <ShareActions d={d} share={share} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
