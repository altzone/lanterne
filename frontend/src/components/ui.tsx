// Briques d'interface réutilisées partout.
import { useEffect, useLayoutEffect, useRef, useState } from "react";
import type { ReactNode } from "react";
import { Copy, LoaderCircle, X } from "lucide-react";
import { copyText } from "../lib/util";
import { t } from "../i18n";

type Tone = "neutral" | "accent" | "ok" | "warn" | "danger" | "info" | "violet";

export function Button(props: {
  children?: ReactNode;
  variant?: "primary" | "default" | "ghost" | "danger";
  size?: "sm" | "md";
  icon?: ReactNode;
  title?: string;
  disabled?: boolean;
  busy?: boolean;
  active?: boolean;
  onClick?: (e: React.MouseEvent<HTMLButtonElement>) => void;
  type?: "button" | "submit";
  className?: string;
}) {
  const { variant = "default", size = "md", icon, busy, active, children, className, ...rest } = props;
  const cls = ["btn", `btn-${variant}`, size === "sm" ? "btn-sm" : "", !children ? "btn-icon" : "", active ? "is-active" : "", className ?? ""]
    .filter(Boolean)
    .join(" ");
  return (
    <button type={props.type ?? "button"} className={cls} {...rest} disabled={props.disabled || busy} aria-label={!children ? props.title : undefined}>
      {busy ? <Spinner size={14} /> : icon}
      {children && <span>{children}</span>}
    </button>
  );
}

export function Spinner({ size = 16 }: { size?: number }) {
  return <LoaderCircle size={size} className="spin" aria-hidden />;
}

export function Badge({ tone = "neutral", children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {children}
    </span>
  );
}

export function Dot({ tone, title }: { tone: "ok" | "off" | "warn" | "danger" | "accent"; title?: string }) {
  return <span className={`dot dot-${tone}`} title={title} role={title ? "img" : undefined} aria-label={title} />;
}

export function Toggle({ checked, onChange, label, hint, disabled }: {
  checked: boolean;
  onChange: (v: boolean) => void;
  label: ReactNode;
  hint?: ReactNode;
  disabled?: boolean;
}) {
  return (
    <label className={`toggle${disabled ? " is-disabled" : ""}`}>
      <input type="checkbox" role="switch" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)} />
      <span className="toggle-track" aria-hidden>
        <span className="toggle-thumb" />
      </span>
      <span className="toggle-text">
        <span>{label}</span>
        {hint && <span className="hint">{hint}</span>}
      </span>
    </label>
  );
}

export function Segmented<T extends string>({ value, options, onChange, label }: {
  value: T;
  options: { value: T; label: string; title?: string }[];
  onChange: (v: T) => void;
  label?: string;
}) {
  return (
    <div className="segmented" role="radiogroup" aria-label={label}>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          role="radio"
          aria-checked={o.value === value}
          className={o.value === value ? "is-active" : ""}
          title={o.title}
          onClick={() => onChange(o.value)}
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Empty({ icon, title, body, children }: { icon?: ReactNode; title: string; body?: string; children?: ReactNode }) {
  return (
    <div className="empty">
      {icon && <div className="empty-icon">{icon}</div>}
      <h3>{title}</h3>
      {body && <p>{body}</p>}
      {children && <div className="empty-actions">{children}</div>}
    </div>
  );
}

/** Ligne libellé / valeur. */
export function KV({ label, children, mono, copy }: { label: string; children: ReactNode; mono?: boolean; copy?: string }) {
  if (children === undefined || children === null || children === "" || children === false) return null;
  return (
    <div className="kv">
      <dt>{label}</dt>
      <dd className={mono ? "mono" : ""}>
        <span className="kv-value">{children}</span>
        {copy && (
          <button type="button" className="copy" title={t("action.copy")} aria-label={t("action.copy")} onClick={() => copyText(copy)}>
            <Copy size={12} />
          </button>
        )}
      </dd>
    </div>
  );
}

export function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="section">
      <header className="section-head">
        <h4>{title}</h4>
        {aside && <div className="section-aside">{aside}</div>}
      </header>
      {children}
    </section>
  );
}

export function Meter({ percent, tone = "accent", label }: { percent: number; tone?: Tone; label?: string }) {
  const p = Math.max(0, Math.min(100, percent));
  return (
    <div className="meter" role="meter" aria-valuenow={Math.round(p)} aria-valuemin={0} aria-valuemax={100} aria-label={label}>
      <div className={`meter-fill tone-${tone}`} style={{ width: `${p}%` }} />
    </div>
  );
}

export function Tabs<T extends string>({ tabs, value, onChange }: {
  tabs: { id: T; label: string; count?: number; alert?: "critical" | "warning" | "" | "info" }[];
  value: T;
  onChange: (v: T) => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [edge, setEdge] = useState({ left: false, right: false });

  // Quand les onglets débordent, la rangée défile ; un fondu signale la suite.
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const update = () => {
      const left = el.scrollLeft > 2;
      const right = el.scrollLeft + el.clientWidth < el.scrollWidth - 2;
      setEdge((e) => (e.left === left && e.right === right ? e : { left, right }));
    };
    update();
    el.addEventListener("scroll", update, { passive: true });
    const ro = new ResizeObserver(update);
    ro.observe(el);
    return () => {
      el.removeEventListener("scroll", update);
      ro.disconnect();
    };
  }, [tabs.length]);

  useEffect(() => {
    ref.current?.querySelector<HTMLElement>('[aria-selected="true"]')?.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [value, tabs.length]);

  return (
    <div
      ref={ref}
      className={`tabs${edge.left ? " more-left" : ""}${edge.right ? " more-right" : ""}`}
      role="tablist"
      onWheel={(e) => {
        if (e.deltaY && !e.deltaX && ref.current) ref.current.scrollLeft += e.deltaY;
      }}
    >
      {tabs.map((tab) => (
        <button
          key={tab.id}
          type="button"
          role="tab"
          aria-selected={tab.id === value}
          className={tab.id === value ? "is-active" : ""}
          onClick={() => onChange(tab.id)}
        >
          {tab.label}
          {tab.count !== undefined && tab.count > 0 && <span className="tab-count">{tab.count}</span>}
          {tab.alert === "critical" && <Dot tone="danger" />}
          {tab.alert === "warning" && <Dot tone="warn" />}
        </button>
      ))}
    </div>
  );
}

export interface MenuItem {
  label?: string;
  icon?: ReactNode;
  onSelect?: () => void;
  danger?: boolean;
  disabled?: boolean;
  separator?: boolean;
  hint?: string;
}

/** Menu flottant positionné à l'écran (menu contextuel ou déroulant). */
export function Menu({ x, y, items, onClose, align = "left" }: {
  x: number;
  y: number;
  items: MenuItem[];
  onClose: () => void;
  align?: "left" | "right";
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });

  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    let left = align === "right" ? x - r.width : x;
    let top = y;
    if (left + r.width > window.innerWidth - 8) left = window.innerWidth - r.width - 8;
    if (top + r.height > window.innerHeight - 8) top = Math.max(8, window.innerHeight - r.height - 8);
    setPos({ left: Math.max(8, left), top });
    el.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
  }, [x, y, align]);

  useEffect(() => {
    const down = (e: MouseEvent) => {
      if (!ref.current?.contains(e.target as Node)) onClose();
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (e.key === "ArrowDown" || e.key === "ArrowUp") {
        e.preventDefault();
        const btns = Array.from(ref.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? []);
        const i = btns.indexOf(document.activeElement as HTMLButtonElement);
        const n = e.key === "ArrowDown" ? (i + 1) % btns.length : (i - 1 + btns.length) % btns.length;
        btns[n]?.focus();
      }
    };
    window.addEventListener("mousedown", down, true);
    window.addEventListener("keydown", key);
    window.addEventListener("blur", onClose);
    return () => {
      window.removeEventListener("mousedown", down, true);
      window.removeEventListener("keydown", key);
      window.removeEventListener("blur", onClose);
    };
  }, [onClose]);

  return (
    <div ref={ref} className="menu" role="menu" style={pos}>
      {items.map((it, i) =>
        it.separator ? (
          <div key={i} className="menu-sep" role="separator" />
        ) : (
          <button
            key={i}
            type="button"
            role="menuitem"
            className={it.danger ? "is-danger" : ""}
            disabled={it.disabled}
            onClick={() => {
              onClose();
              it.onSelect?.();
            }}
          >
            <span className="menu-icon">{it.icon}</span>
            <span className="menu-label">{it.label}</span>
            {it.hint && <span className="menu-hint">{it.hint}</span>}
          </button>
        ),
      )}
    </div>
  );
}

/** Bouton ouvrant un menu déroulant. */
export function MenuButton({ items, children, icon, title, variant = "default", size = "md", align = "left" }: {
  items: MenuItem[];
  children?: ReactNode;
  icon?: ReactNode;
  title?: string;
  variant?: "primary" | "default" | "ghost";
  size?: "sm" | "md";
  align?: "left" | "right";
}) {
  const [at, setAt] = useState<{ x: number; y: number } | null>(null);
  return (
    <>
      <Button
        variant={variant}
        size={size}
        icon={icon}
        title={title}
        active={!!at}
        onClick={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          setAt(at ? null : { x: align === "right" ? r.right : r.left, y: r.bottom + 4 });
        }}
      >
        {children}
      </Button>
      {at && <Menu x={at.x} y={at.y} items={items} align={align} onClose={() => setAt(null)} />}
    </>
  );
}

export function Modal({ title, onClose, children, width = 520, footer }: {
  title: string;
  onClose: () => void;
  children: ReactNode;
  width?: number;
  footer?: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", key);
    ref.current?.focus();
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} className="modal" role="dialog" aria-modal="true" aria-label={title} tabIndex={-1} style={{ width }}>
        <header className="modal-head">
          <h3>{title}</h3>
          <Button variant="ghost" size="sm" icon={<X size={16} />} title={t("action.close")} onClick={onClose} />
        </header>
        <div className="modal-body">{children}</div>
        {footer && <footer className="modal-foot">{footer}</footer>}
      </div>
    </div>
  );
}

export function Field({ label, hint, children, wide }: { label: string; hint?: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <label className={`field${wide ? " field-wide" : ""}`}>
      <span className="field-label">{label}</span>
      {children}
      {hint && <span className="hint">{hint}</span>}
    </label>
  );
}
