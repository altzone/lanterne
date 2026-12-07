// Icônes : types d'appareils et logo.
import {
  BatteryCharging, Box, Cctv, CircleHelp, Factory, Gamepad2, HardDrive, Laptop, Layers, Lightbulb, Network,
  Phone, Printer, Router, Server, Shield, Smartphone, Speaker, Tablet, Tv, Wifi,
} from "lucide-react";
import type { LucideIcon } from "lucide-react";

const icons: Record<string, LucideIcon> = {
  router: Router,
  firewall: Shield,
  switch: Network,
  ap: Wifi,
  computer: Laptop,
  server: Server,
  hypervisor: Layers,
  vm: Box,
  phone: Smartphone,
  tablet: Tablet,
  printer: Printer,
  nas: HardDrive,
  camera: Cctv,
  tv: Tv,
  speaker: Speaker,
  console: Gamepad2,
  iot: Lightbulb,
  voip: Phone,
  ups: BatteryCharging,
  industrial: Factory,
};

const INFRA = new Set(["router", "firewall", "switch", "ap"]);

export function TypeIcon({ type, size = 16 }: { type: string; size?: number }) {
  const Icon = icons[type] ?? CircleHelp;
  const cls = INFRA.has(type) ? "ticon infra" : type === "unknown" || !icons[type] ? "ticon faint" : "ticon";
  return <Icon size={size} strokeWidth={1.75} className={cls} aria-hidden />;
}

/** Logo : une lanterne stylisée. */
export function Logo({ size = 22 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden>
      <path d="M9 3.5h6" stroke="var(--accent)" strokeWidth="1.8" strokeLinecap="round" />
      <path d="M12 1.6v1.9" stroke="var(--accent)" strokeWidth="1.8" strokeLinecap="round" />
      <path d="M8 6.2h8l1.6 3.2v7.2L16 19.8H8l-1.6-3.2V9.4L8 6.2Z" stroke="var(--accent)" strokeWidth="1.8" strokeLinejoin="round" />
      <path d="M12 9.6c1.5 1.5 2.1 2.7 2.1 3.9a2.1 2.1 0 0 1-4.2 0c0-1.2.6-2.4 2.1-3.9Z" fill="var(--accent)" />
      <path d="M9 22.2h6" stroke="var(--accent)" strokeWidth="1.8" strokeLinecap="round" />
    </svg>
  );
}
