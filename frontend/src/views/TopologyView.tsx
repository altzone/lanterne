// Vue Topologie : qui est branché sur quel port de quel commutateur.
import { useMemo } from "react";
import { ArrowRight, Waypoints } from "lucide-react";
import { selectDevice, useStore } from "../store";
import { t, tn, typeLabel } from "../i18n";
import type { Device, Neighbor } from "../types";
import { displayName, ipToNum } from "../lib/util";
import { Badge, Empty } from "../components/ui";
import { TypeIcon } from "../components/Icons";

interface PortGroup {
  ifName: string;
  ifIndex: number;
  vlan?: number;
  devices: Device[];
}

interface SwitchNode {
  ip: string;
  device?: Device;
  name: string;
  ports: PortGroup[];
  count: number;
}

interface Link {
  from: Device;
  n: Neighbor;
  to?: Device;
}

const natural = (a: string, b: string) => a.localeCompare(b, undefined, { numeric: true, sensitivity: "base" });

function DeviceChip({ d }: { d: Device }) {
  return (
    <button type="button" className="dev-chip" onClick={() => selectDevice(d.key, "overview")} title={[d.ip, d.mac, d.vendor].filter(Boolean).join(" · ")}>
      <TypeIcon type={d.type} size={15} />
      <span className="name truncate">{displayName(d) || (d.vendor ? `${typeLabel(d.type)} ${d.vendor}` : d.ip)}</span>
      <span className="mono dim">{d.ip}</span>
    </button>
  );
}

export function TopologyView() {
  const devices = useStore((s) => s.devices);

  const { switches, links, unplaced } = useMemo(() => {
    const all = Array.from(devices.values()).filter((d) => d.status !== "gone");
    const byIP = new Map(all.map((d) => [d.ip, d]));
    const byName = new Map<string, Device>();
    const byMAC = new Map<string, Device>();
    for (const d of all) {
      if (d.mac) byMAC.set(d.mac.toUpperCase(), d);
      for (const n of d.names ?? []) byName.set(n.name.toLowerCase().split(".")[0], d);
    }

    const nodes = new Map<string, SwitchNode>();
    for (const d of all) {
      const a = d.attachment;
      if (!a) continue;
      let node = nodes.get(a.switchIp);
      if (!node) {
        const sw = byIP.get(a.switchIp);
        node = { ip: a.switchIp, device: sw, name: (sw && displayName(sw)) || a.switchName || a.switchIp, ports: [], count: 0 };
        nodes.set(a.switchIp, node);
      }
      const ifName = a.ifName || `#${a.ifIndex}`;
      let port = node.ports.find((p) => p.ifName === ifName);
      if (!port) {
        port = { ifName, ifIndex: a.ifIndex, vlan: a.vlan, devices: [] };
        node.ports.push(port);
      }
      port.devices.push(d);
      node.count++;
    }
    for (const n of nodes.values()) {
      n.ports.sort((a, b) => natural(a.ifName, b.ifName));
      for (const p of n.ports) p.devices.sort((a, b) => ipToNum(a.ip) - ipToNum(b.ip));
    }

    const linkList: Link[] = [];
    const seen = new Set<string>();
    for (const d of all) {
      const ns = [...(d.snmp?.topology?.neighbors ?? []), ...(d.neighbors ?? [])];
      for (const n of ns) {
        const to =
          (n.mgmtIps ?? []).map((ip) => byIP.get(ip)).find(Boolean) ??
          (n.mac ? byMAC.get(n.mac.toUpperCase()) : undefined) ??
          (n.chassisId ? byMAC.get(n.chassisId.toUpperCase()) : undefined) ??
          (n.sysName ? byName.get(n.sysName.toLowerCase().split(".")[0]) : undefined);
        const a = d.ip + "|" + (n.localPort ?? "");
        const b = (to?.ip ?? n.sysName ?? n.chassisId ?? "") + "|" + (n.portId ?? "");
        const key = [a, b].sort().join("~");
        if (seen.has(key) || to?.key === d.key) continue;
        seen.add(key);
        linkList.push({ from: d, n, to });
      }
    }
    linkList.sort((a, b) => ipToNum(a.from.ip) - ipToNum(b.from.ip) || natural(a.n.localPort ?? "", b.n.localPort ?? ""));

    const placed = new Set<string>();
    for (const n of nodes.values()) {
      if (n.device) placed.add(n.device.key);
      for (const p of n.ports) for (const d of p.devices) placed.add(d.key);
    }
    const rest = all.filter((d) => !placed.has(d.key)).sort((a, b) => ipToNum(a.ip) - ipToNum(b.ip));
    const list = Array.from(nodes.values()).sort((a, b) => b.count - a.count || ipToNum(a.ip) - ipToNum(b.ip));
    return { switches: list, links: linkList, unplaced: rest };
  }, [devices]);

  if (switches.length === 0 && links.length === 0) {
    return (
      <div className="view view-center">
        <Empty icon={<Waypoints size={40} strokeWidth={1.5} />} title={t("topo.empty.title")} body={t("topo.empty.body")} />
      </div>
    );
  }

  return (
    <div className="view">
      <header className="view-head">
        <h1>{t("nav.topology")}</h1>
      </header>
      <div className="view-scroll topo">
        {links.length > 0 && (
          <section className="card">
            <header className="card-head">
              <h3>{t("snmp.neighbors")}</h3>
              <span className="dim">{links.length}</span>
            </header>
            <ul className="links">
              {links.map((l, i) => (
                <li key={i}>
                  <DeviceChip d={l.from} />
                  <span className="link-port mono">{l.n.localPort || "?"}</span>
                  <ArrowRight size={14} className="faint" aria-hidden />
                  <span className="link-port mono">{l.n.portId || l.n.portDescr || "?"}</span>
                  {l.to ? (
                    <DeviceChip d={l.to} />
                  ) : (
                    <span className="dev-chip is-static">
                      <span className="name truncate">{l.n.sysName || l.n.chassisId || "—"}</span>
                      {l.n.platform && <span className="dim truncate">{l.n.platform}</span>}
                    </span>
                  )}
                  <Badge>{l.n.protocol.toUpperCase()}</Badge>
                </li>
              ))}
            </ul>
          </section>
        )}

        {switches.map((sw) => (
          <section key={sw.ip} className="card">
            <header className="card-head">
              <button type="button" className="card-title" onClick={() => sw.device && selectDevice(sw.device.key, "snmp")} disabled={!sw.device}>
                <TypeIcon type={sw.device?.type ?? "switch"} size={18} />
                <h3>{sw.name}</h3>
                <span className="mono dim">{sw.ip}</span>
                {sw.device?.model && <span className="dim">{sw.device.model}</span>}
              </button>
              <span className="dim">
                {tn("topo.attached", sw.count)} · {tn("topo.ports", sw.ports.length)}
              </span>
            </header>
            {sw.device?.attachment && (
              <p className="uplink dim">
                ↑ {sw.device.attachment.switchName || sw.device.attachment.switchIp} · {sw.device.attachment.ifName}
              </p>
            )}
            <ul className="port-list">
              {sw.ports.map((p) => (
                <li key={p.ifName}>
                  <span className="port-name mono" title={`ifIndex ${p.ifIndex}`}>{p.ifName}</span>
                  <span className="port-vlan">{p.vlan ? <Badge>VLAN {p.vlan}</Badge> : null}</span>
                  <span className="port-devices">
                    {p.devices.map((d) => (
                      <DeviceChip key={d.key} d={d} />
                    ))}
                  </span>
                </li>
              ))}
            </ul>
          </section>
        ))}

        {unplaced.length > 0 && (
          <section className="card">
            <header className="card-head">
              <h3>{t("topo.unplaced")}</h3>
              <span className="dim">{unplaced.length}</span>
            </header>
            <p className="dim card-note">{t("topo.unplaced.hint")}</p>
            <div className="chip-cloud">
              {unplaced.map((d) => (
                <DeviceChip key={d.key} d={d} />
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
