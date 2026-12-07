// Vue principale : filtres, tableau et panneau de détail.
import { useEffect, useMemo, useRef, useState } from "react";
import { Check, Columns3, Download, ListFilter, Search, X } from "lucide-react";
import { api } from "../api";
import { getState, selectDevice, setState, toast, useStore } from "../store";
import { t, typeLabel } from "../i18n";
import type { Device } from "../types";
import { run, searchText, tlsSeverity } from "../lib/util";
import { applySettings } from "../App";
import { allColumns, DeviceTable } from "../components/DeviceTable";
import type { SortState } from "../components/DeviceTable";
import { DetailPanel } from "../components/DetailPanel";
import { Button, Empty, MenuButton } from "../components/ui";
import type { MenuItem } from "../components/ui";
import { Logo, TypeIcon } from "../components/Icons";

type StatusFilter = "all" | "online" | "new" | "gone" | "issues";

function matchStatus(d: Device, f: StatusFilter): boolean {
  switch (f) {
    case "online":
      return d.online && d.status !== "gone";
    case "new":
      return d.status === "new";
    case "gone":
      return d.status === "gone" || !d.online;
    case "issues":
      return tlsSeverity(d) !== "";
    default:
      return true;
  }
}

async function exportAs(format: string, keys: string[]) {
  const path = await run(api.exportData(format, keys, getState().lang));
  if (path) toast("success", t("list.exported"), path);
}

export function DevicesView() {
  const devices = useStore((s) => s.devices);
  const selectedKey = useStore((s) => s.selectedKey);
  const settings = useStore((s) => s.settings);
  const scanning = useStore((s) => s.scan.running);

  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<StatusFilter>("all");
  const [type, setType] = useState<string>("");
  const [sort, setSort] = useState<SortState>({ id: "ip", dir: 1 });
  const searchRef = useRef<HTMLInputElement>(null);

  const all = useMemo(() => Array.from(devices.values()), [devices]);

  // Index de recherche : recalculé seulement quand les fiches changent.
  const index = useMemo(() => {
    const m = new Map<string, string>();
    for (const d of all) m.set(d.key, searchText(d));
    return m;
  }, [all]);

  const counts = useMemo(() => {
    const c = { all: all.length, online: 0, new: 0, gone: 0, issues: 0 };
    const types = new Map<string, number>();
    for (const d of all) {
      if (matchStatus(d, "online")) c.online++;
      if (matchStatus(d, "new")) c.new++;
      if (matchStatus(d, "gone")) c.gone++;
      if (matchStatus(d, "issues")) c.issues++;
      types.set(d.type || "unknown", (types.get(d.type || "unknown") ?? 0) + 1);
    }
    return { c, types };
  }, [all]);

  const filtered = useMemo(() => {
    const words = query.toLowerCase().split(/\s+/).filter(Boolean);
    return all.filter((d) => {
      if (!matchStatus(d, status)) return false;
      if (type && (d.type || "unknown") !== type) return false;
      if (words.length) {
        const hay = index.get(d.key) ?? "";
        for (const w of words) if (!hay.includes(w)) return false;
      }
      return true;
    });
  }, [all, index, query, status, type]);

  // Colonnes : choix enregistré, sinon défaut (port de switch si connu).
  const hasAttachment = useMemo(() => all.some((d) => d.attachment), [all]);
  const saved = settings?.ui?.columns as string[] | undefined;
  const columns = useMemo(() => {
    const cols = allColumns();
    if (Array.isArray(saved) && saved.length) return cols.filter((c) => saved.includes(c.id));
    return cols.filter((c) => !c.optional || (c.id === "switch" && hasAttachment));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [saved?.join(","), hasAttachment, getState().lang]);

  const toggleColumn = async (id: string) => {
    if (!settings) return;
    const current = columns.map((c) => c.id);
    const next = current.includes(id) ? current.filter((c) => c !== id) : allColumns().map((c) => c.id).filter((c) => c === id || current.includes(c));
    if (next.length === 0) return;
    const savedSettings = await run(api.saveSettings({ ...settings, ui: { ...(settings.ui ?? {}), columns: next } }));
    if (savedSettings) applySettings(savedSettings);
  };

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "f") {
        e.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  const selected = selectedKey ? devices.get(selectedKey) ?? null : null;
  const filtering = query !== "" || status !== "all" || type !== "";
  const clear = () => {
    setQuery("");
    setStatus("all");
    setType("");
  };

  const typeItems: MenuItem[] = [
    { label: t("list.all"), icon: !type ? <Check size={15} /> : undefined, onSelect: () => setType("") },
    { separator: true },
    ...Array.from(counts.types.entries())
      .sort((a, b) => b[1] - a[1])
      .map(([id, n]) => ({
        label: typeLabel(id),
        hint: String(n),
        icon: type === id ? <Check size={15} /> : <TypeIcon type={id} size={15} />,
        onSelect: () => setType(type === id ? "" : id),
      })),
  ];

  const columnItems: MenuItem[] = allColumns().map((c) => ({
    label: c.label,
    icon: columns.some((x) => x.id === c.id) ? <Check size={15} /> : undefined,
    onSelect: () => void toggleColumn(c.id),
  }));

  const keys = filtering ? filtered.map((d) => d.key) : [];
  const exportItems: MenuItem[] = [
    { label: t("list.export.csv"), onSelect: () => void exportAs("csv", keys) },
    { label: t("list.export.html"), onSelect: () => void exportAs("html", keys) },
    { label: t("list.export.json"), onSelect: () => void exportAs("json", keys) },
  ];

  const chips: { id: StatusFilter; label: string; n: number; tone?: string }[] = [
    { id: "all", label: t("list.all"), n: counts.c.all },
    { id: "online", label: t("list.online"), n: counts.c.online },
    { id: "new", label: t("list.new"), n: counts.c.new, tone: "ok" },
    { id: "gone", label: t("list.gone"), n: counts.c.gone },
    { id: "issues", label: t("list.issues"), n: counts.c.issues, tone: "warn" },
  ];

  if (all.length === 0) {
    return (
      <div className="view view-center">
        <Empty icon={<Logo size={44} />} title={scanning ? t("phase.discovery") : t("list.empty.title")} body={scanning ? undefined : t("list.empty.body")}>
          {!scanning && (
            <Button variant="ghost" onClick={() => run(api.loadDemo()).then(async () => setState({ caps: await api.capabilities() }))}>
              {t("list.empty.demo")}
            </Button>
          )}
        </Empty>
      </div>
    );
  }

  return (
    <div className="devices">
      <div className="devices-main">
        <div className="filterbar">
          <div className="search">
            <Search size={15} aria-hidden />
            <input
              ref={searchRef}
              type="search"
              value={query}
              placeholder={t("list.search")}
              aria-label={t("list.search")}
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
                  className={`chip${status === c.id ? " is-active" : ""}${c.tone ? ` chip-${c.tone}` : ""}`}
                  aria-pressed={status === c.id}
                  onClick={() => setStatus(status === c.id ? "all" : c.id)}
                >
                  {c.label}
                  <span className="chip-count">{c.n}</span>
                </button>
              ),
            )}
          </div>
          <div className="filterbar-right">
            <MenuButton items={typeItems} icon={<ListFilter size={15} />} size="sm" variant="ghost" align="right">
              {type ? typeLabel(type) : t("col.type")}
            </MenuButton>
            <MenuButton items={columnItems} icon={<Columns3 size={15} />} size="sm" variant="ghost" align="right" title={t("list.columns")} />
            <MenuButton items={exportItems} icon={<Download size={15} />} size="sm" align="right">
              {t("list.export")}
            </MenuButton>
          </div>
        </div>
        {filtered.length === 0 ? (
          <div className="view-center">
            <Empty title={t("list.nomatch")}>
              <Button onClick={clear}>{t("list.clearfilters")}</Button>
            </Empty>
          </div>
        ) : (
          <DeviceTable devices={filtered} columns={columns} selectedKey={selectedKey} onSelect={(k) => selectDevice(k)} sort={sort} onSort={setSort} />
        )}
        {filtering && filtered.length > 0 && (
          <div className="filter-note">
            {t("list.count.filtered", { n: filtered.length, total: all.length })}
            <button type="button" className="link" onClick={clear}>
              {t("list.clearfilters")}
            </button>
          </div>
        )}
      </div>
      {selected && <DetailPanel device={selected} onClose={() => selectDevice(null)} />}
    </div>
  );
}
