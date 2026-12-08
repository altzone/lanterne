// Tableau des appareils : tri, colonnes, défilement virtuel, clavier.
import { useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { ArrowDown, ArrowUp, Lock, TriangleAlert } from "lucide-react";
import type { ReactNode } from "react";
import type { Device } from "../types";
import { fmtAgo, fmtRtt, t, typeLabel } from "../i18n";
import { displayName, ipToNum, macKind, macWhyKey, tlsSeverity } from "../lib/util";
import { deviceMenu } from "../lib/actions";
import { TypeIcon } from "./Icons";
import { Badge, Dot, Menu } from "./ui";

export interface Column {
  id: string;
  label: string;
  width: string;
  /** Largeur minimale en pixels et priorité (les plus hautes disparaissent d'abord quand la place manque). */
  min: number;
  prio: number;
  align?: "right";
  sort: (a: Device, b: Device) => number;
  render: (d: Device) => ReactNode;
  optional?: boolean;
}

const text = (a?: string, b?: string) => {
  if (!a && !b) return 0;
  if (!a) return 1;
  if (!b) return -1;
  return a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });
};
const byIP = (a: Device, b: Device) => ipToNum(a.ip) - ipToNum(b.ip);

function MacCell({ d }: { d: Device }) {
  if (!d.mac) {
    const why = macWhyKey(d);
    return (
      <span className="faint" title={why ? `${t(why)}. ${t(`${why}.help`)}` : undefined}>
        —
      </span>
    );
  }
  const kind = macKind(d);
  return (
    <span className="cell-mac">
      <span className="mono">{d.mac}</span>
      {kind === "private" && (
        <Badge tone="violet" title={t("mac.random.full")}>
          {t("mac.random")}
        </Badge>
      )}
      {kind === "local" && <Badge title={t("mac.local.full")}>{t("mac.local")}</Badge>}
      {kind === "virtual" && (
        <Badge tone="info" title={t("mac.virtual.full", { v: d.macInfo?.virtual ?? "" })}>
          {t("mac.virtual")}
        </Badge>
      )}
      {kind === "special" && d.macInfo?.redundancy && (
        <Badge tone="violet" title={t("mac.router.full", { p: d.macInfo.redundancy === "VRRP" ? t("tools.mac.vrrp") : d.macInfo.redundancy, g: d.macInfo.group ?? 0 })}>
          {d.macInfo.redundancy} {d.macInfo.group ?? 0}
        </Badge>
      )}
      {kind === "special" && !d.macInfo?.redundancy && <Badge>{t("mac.special")}</Badge>}
    </span>
  );
}

function PortsCell({ d }: { d: Device }) {
  const ports = d.ports ?? [];
  if (ports.length === 0) return <span className="faint">—</span>;
  const sev = tlsSeverity(d);
  const shown = ports.slice(0, 6);
  return (
    <span className="cell-ports">
      {sev === "critical" && <TriangleAlert size={13} className="text-danger" aria-label={t("list.issues")} />}
      {sev === "warning" && <TriangleAlert size={13} className="text-warn" aria-label={t("list.issues")} />}
      {shown.map((p) => (
        <span key={p.proto + p.port} className="port" title={[p.service, p.product, p.version].filter(Boolean).join(" · ") || undefined}>
          {p.port}
          {p.tls && <Lock size={9} aria-hidden />}
        </span>
      ))}
      {ports.length > shown.length && <span className="port more">+{ports.length - shown.length}</span>}
    </span>
  );
}

function NameCell({ d }: { d: Device }) {
  const name = displayName(d);
  return (
    <span className="cell-name">
      <TypeIcon type={d.type} />
      {name ? <span className="name">{name}</span> : <span className="name faint">{d.vendor ? `${typeLabel(d.type)} ${d.vendor}` : typeLabel(d.type)}</span>}
      {d.isGateway && <Badge tone="accent">{t("badge.gateway")}</Badge>}
      {d.isSelf && <Badge tone="info">{t("badge.self")}</Badge>}
      {d.status === "new" && <Badge tone="ok">{t("status.new")}</Badge>}
      {d.status === "changed" && <Badge tone="warn" title={(d.changes ?? []).join("\n")}>{t("status.changed")}</Badge>}
      {d.status === "gone" && <Badge tone="danger">{t("status.gone")}</Badge>}
    </span>
  );
}

export function allColumns(): Column[] {
  return [
    { id: "name", label: t("col.name"), width: "minmax(180px, 1.7fr)", min: 180, prio: 0, sort: (a, b) => text(displayName(a), displayName(b)) || byIP(a, b), render: (d) => <NameCell d={d} /> },
    { id: "ip", label: t("col.ip"), width: "126px", min: 126, prio: 0, sort: byIP, render: (d) => <span className="mono">{d.ip}</span> },
    { id: "mac", label: t("col.mac"), width: "206px", min: 206, prio: 1, sort: (a, b) => text(a.mac, b.mac) || byIP(a, b), render: (d) => <MacCell d={d} /> },
    { id: "vendor", label: t("col.vendor"), width: "minmax(104px, 1fr)", min: 104, prio: 3, sort: (a, b) => text(a.vendor, b.vendor) || byIP(a, b), render: (d) => (d.vendor ? <span className="truncate">{d.vendor}</span> : <span className="faint">—</span>) },
    {
      id: "type", label: t("col.type"), width: "120px", min: 120, prio: 2,
      sort: (a, b) => text(typeLabel(a.type), typeLabel(b.type)) || byIP(a, b),
      render: (d) => (d.type && d.type !== "unknown" ? <span title={t("detail.confidence", { n: d.typeConfidence })}>{typeLabel(d.type)}</span> : <span className="faint">{typeLabel("unknown")}</span>),
    },
    { id: "os", label: t("col.os"), width: "minmax(96px, 0.9fr)", min: 96, prio: 5, sort: (a, b) => text(a.os, b.os) || byIP(a, b), render: (d) => (d.os ? <span className="truncate" title={d.osDetail}>{d.os}</span> : <span className="faint">—</span>) },
    { id: "model", label: t("col.model"), width: "minmax(120px, 1fr)", min: 120, prio: 8, optional: true, sort: (a, b) => text(a.model, b.model) || byIP(a, b), render: (d) => (d.model ? <span className="truncate">{d.model}</span> : <span className="faint">—</span>) },
    { id: "ports", label: t("col.ports"), width: "minmax(146px, 1.3fr)", min: 146, prio: 4, sort: (a, b) => (b.ports?.length ?? 0) - (a.ports?.length ?? 0) || byIP(a, b), render: (d) => <PortsCell d={d} /> },
    {
      id: "switch", label: t("col.switch"), width: "minmax(124px, 1fr)", min: 124, prio: 7, optional: true,
      sort: (a, b) => text(a.attachment ? `${a.attachment.switchName} ${a.attachment.ifName}` : "", b.attachment ? `${b.attachment.switchName} ${b.attachment.ifName}` : "") || byIP(a, b),
      render: (d) => (d.attachment ? <span className="truncate">{d.attachment.switchName || d.attachment.switchIp} <span className="dim">· {d.attachment.ifName || d.attachment.ifIndex}</span></span> : <span className="faint">—</span>),
    },
    { id: "seen", label: t("col.seen"), width: "120px", min: 120, prio: 9, optional: true, sort: (a, b) => text(a.firstSeen, b.firstSeen), render: (d) => <span className="dim">{fmtAgo(d.firstSeen)}</span> },
    { id: "rtt", label: t("col.rtt"), width: "74px", min: 74, prio: 6, align: "right", sort: (a, b) => (a.rttMs || 1e9) - (b.rttMs || 1e9) || byIP(a, b), render: (d) => <span className="mono dim">{fmtRtt(d.rttMs)}</span> },
  ];
}

const ROW = 34;

export interface SortState {
  id: string;
  dir: 1 | -1;
}

export function DeviceTable({ devices, columns, selectedKey, onSelect, sort, onSort }: {
  devices: Device[];
  columns: Column[];
  selectedKey: string | null;
  onSelect: (key: string | null) => void;
  sort: SortState;
  onSort: (s: SortState) => void;
}) {
  const viewport = useRef<HTMLDivElement>(null);
  const [scrollTop, setScrollTop] = useState(0);
  const [height, setHeight] = useState(600);
  const [width, setWidth] = useState(1200);
  const [menu, setMenu] = useState<{ x: number; y: number; device: Device } | null>(null);

  const rows = useMemo(() => {
    const col = columns.find((c) => c.id === sort.id) ?? allColumns()[1];
    return [...devices].sort((a, b) => col.sort(a, b) * sort.dir);
  }, [devices, columns, sort]);

  useLayoutEffect(() => {
    const el = viewport.current;
    if (!el) return;
    const measure = () => {
      setHeight(el.clientHeight);
      setWidth(el.clientWidth);
    };
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    measure();
    return () => ro.disconnect();
  }, []);

  // Quand la place manque, les colonnes les moins importantes s'effacent.
  const visible = useMemo(() => {
    let cols = columns;
    const total = (list: Column[]) => 30 + list.reduce((sum, c) => sum + c.min, 0);
    while (cols.length > 2 && total(cols) > width) {
      const worst = cols.reduce((a, b) => (b.prio > a.prio ? b : a));
      cols = cols.filter((c) => c !== worst);
    }
    return cols;
  }, [columns, width]);

  const template = "30px " + visible.map((c) => c.width).join(" ");
  const start = Math.max(0, Math.floor(scrollTop / ROW) - 8);
  const end = Math.min(rows.length, Math.ceil((scrollTop + height) / ROW) + 8);

  const ensureVisible = (index: number) => {
    const el = viewport.current;
    if (!el) return;
    const top = index * ROW;
    if (top < el.scrollTop) el.scrollTop = top;
    else if (top + ROW > el.scrollTop + el.clientHeight - 32) el.scrollTop = top + ROW - el.clientHeight + 32;
  };

  const onKey = (e: React.KeyboardEvent) => {
    if (rows.length === 0) return;
    const i = rows.findIndex((d) => d.key === selectedKey);
    let n = i;
    if (e.key === "ArrowDown") n = Math.min(rows.length - 1, i + 1);
    else if (e.key === "ArrowUp") n = Math.max(0, i - 1);
    else if (e.key === "Home") n = 0;
    else if (e.key === "End") n = rows.length - 1;
    else if (e.key === "PageDown") n = Math.min(rows.length - 1, Math.max(0, i) + Math.floor(height / ROW) - 1);
    else if (e.key === "PageUp") n = Math.max(0, i - Math.floor(height / ROW) + 1);
    else if (e.key === "Escape") {
      onSelect(null);
      return;
    } else return;
    e.preventDefault();
    if (n < 0) n = 0;
    onSelect(rows[n].key);
    ensureVisible(n);
  };

  // Garde la sélection visible quand elle vient d'ailleurs (recherche, autre vue).
  useEffect(() => {
    if (!selectedKey) return;
    const i = rows.findIndex((d) => d.key === selectedKey);
    if (i >= 0) ensureVisible(i);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedKey]);

  return (
    <div className="table" role="grid" aria-rowcount={rows.length} style={{ ["--cols" as any]: template }}>
      <div
        ref={viewport}
        className="table-viewport"
        tabIndex={0}
        onKeyDown={onKey}
        onScroll={(e) => setScrollTop(e.currentTarget.scrollTop)}
      >
        <div className="thead" role="row">
          <div className="th" />
          {visible.map((c) => {
            const active = sort.id === c.id;
            return (
              <button
                key={c.id}
                type="button"
                role="columnheader"
                aria-sort={active ? (sort.dir === 1 ? "ascending" : "descending") : "none"}
                className={`th${c.align === "right" ? " right" : ""}${active ? " is-sorted" : ""}`}
                onClick={() => onSort({ id: c.id, dir: active && sort.dir === 1 ? -1 : 1 })}
              >
                <span>{c.label}</span>
                {active && (sort.dir === 1 ? <ArrowUp size={12} /> : <ArrowDown size={12} />)}
              </button>
            );
          })}
        </div>
        <div className="tbody" style={{ height: rows.length * ROW }}>
          {rows.slice(start, end).map((d, i) => {
            const index = start + i;
            const gone = d.status === "gone";
            return (
              <div
                key={d.key}
                role="row"
                aria-selected={d.key === selectedKey}
                aria-rowindex={index + 1}
                className={`trow${d.key === selectedKey ? " is-selected" : ""}${gone || !d.online ? " is-offline" : ""}`}
                style={{ top: index * ROW }}
                onClick={() => onSelect(d.key === selectedKey ? null : d.key)}
                onContextMenu={(e) => {
                  e.preventDefault();
                  onSelect(d.key);
                  setMenu({ x: e.clientX, y: e.clientY, device: d });
                }}
              >
                <div className="td td-status" role="gridcell">
                  <Dot tone={gone || !d.online ? "off" : "ok"} title={gone || !d.online ? t("status.offline") : t("status.online")} />
                </div>
                {visible.map((c) => (
                  <div key={c.id} role="gridcell" className={`td${c.align === "right" ? " right" : ""}`}>
                    {c.render(d)}
                  </div>
                ))}
              </div>
            );
          })}
        </div>
      </div>
      {menu && <Menu x={menu.x} y={menu.y} items={deviceMenu(menu.device)} onClose={() => setMenu(null)} />}
    </div>
  );
}
