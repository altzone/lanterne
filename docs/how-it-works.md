# How Lanterne works

[Français](fonctionnement.md) · **English**

The details behind what the [README](../README.en.md) summarises.

- [How a device is recognised from one scan to the next](#how-a-device-is-recognised-from-one-scan-to-the-next)
- [When the MAC address is missing](#when-the-mac-address-is-missing)
- [Monitoring](#monitoring)
- [Your data](#your-data)
- [What Lanterne sends on the network](#what-lanterne-sends-on-the-network)
- [Shares and credentials](#shares-and-credentials)
- [Optional tools: Npcap and Nmap](#optional-tools-npcap-and-nmap)
- [Diagnostics and crash report](#diagnostics-and-crash-report)

## How a device is recognised from one scan to the next

A device is tracked by the MAC address of its network card, or by its IP address when the MAC is unknown.

- **It gets a new IP address** (new DHCP lease): it is the same device, flagged "changed". Its name, notes and corrected type follow it.
- **An IP address is taken over by another device**: the record starts from scratch, nothing is inherited from the previous device, and the newcomer is flagged "new".
- **Several addresses answer with the same MAC** (devices behind a Wi-Fi repeater, a virtual machine bridged on a Wi-Fi card, aliases): each address has its own record and its own annotations.
- **Random MAC address**: a phone that changes its MAC is a new device, for Lanterne as for the router.

## When the MAC address is missing

Any device on the same network as the computer has a MAC address, and Lanterne should be able to read it. Three methods take turns:

1. the ARP request of the sweep, asked twice: on Wi-Fi, a sleeping device easily misses the first one;
2. an ARP request sent to the device alone, when it made itself known some other way (mDNS or SSDP announcement, answer to a probe);
3. the Windows neighbour table, read again after the port scan and at the end of the scan: to talk to the device, Windows had to learn its address.

The "Detected by" line of the device panel tells which one worked: `arp` (the device answered Lanterne) or `neighbor` (only Windows knew).

Two cases remain where the address is missing, and the panel says which:

- **not on this computer's network**: the device is reached through a router or a VPN. A MAC address does not cross a router; this is a limit of the network, not of Lanterne. With SNMP enabled on the router, its ARP table sometimes provides it anyway;
- **not obtained during this scan**: the device announced itself but answered no request, and Windows did not have to talk to it. Another scan usually finds it.

When the MAC of a device that was tracked by its IP address appears, its record keeps its name, notes and corrected type.

## Monitoring

Monitoring runs a scan at regular intervals and sends a Windows notification when a device appears, disappears or changes.

It remembers the network it was started on (its address range and its router's network card). It skips its passes, silently, when the computer is no longer on that network or is on another network that uses the same addresses; the reason is shown on the Monitoring screen. If every device stops answering at once, the computer's own connection is blamed, not each device. After replacing the router, stop monitoring and start it again.

Monitoring passes have their own limit in the history and never push out the scans you started by hand.

## Your data

Everything is in the data folder (Settings → Data shows where, usually `%AppData%\Lanterne`): `settings.json` (settings), `devices.json` (known devices, names and notes), `connaissances.json` (learned rules), `terminal.json` (approved host keys and recent terminal connections, never a password), `scans/` (history).

- Each file is replaced in one step, after being fully written next to it: a power cut never leaves a half-written file. The previous version is kept under the same name followed by `.bak`.
- A file that cannot be read at startup is never overwritten: it is set aside (`.corrompu`), the previous version is used if there is one, and Lanterne says so at startup and in Settings → Data.
- To start over: Settings → Data → **Reset all data**. After confirmation, Lanterne stops whatever is running (scan, monitoring, listening, terminal sessions), erases the settings and saved passwords, the known devices, the history, the learned rules, the terminal's host keys and recent connections and the error logs, with their `.bak` and `.corrompu` copies, then reloads as on a first launch. Files you exported are not touched. Only `crash.log` (a header line as long as nothing crashes) and `webview/`, the cache of the Windows display component, which holds nothing from your scans, remain in the folder; to remove them too, close Lanterne and delete the folder.

Exports (CSV, JSON, HTML report) never carry the SNMP community or the account name used to query the devices.

## What Lanterne sends on the network

Lanterne only **reads**. It writes to no share, changes no router setting and sends nothing outside the scanned network. Only the tools and the terminal target the address you type, wherever it is; in the terminal, nothing goes to the device that you did not type or paste.

- SNMP requests are reads (`GET`, `GETNEXT`, `GETBULK`).
- Over UPnP, only read actions without arguments are called, plus reading port forwards by index. If a gateway returns a secret (password, Wi-Fi key), its value is not kept.
- Port 9100 of printers is never queried with PJL: on a receipt printer, the request would come out on paper.
- The light UDP scan sends each service a read request in its own protocol, without authentication. For SNMP, that is a read with the `public` community and an SNMPv3 engine ID request.
- No telemetry, no automatic update, no call to the Internet decided by Lanterne.

The full privacy policy is in [confidentialite.md](confidentialite.md) (French and English).

## The toolbox

The *Tools* view gathers what an administrator does on an address, known from the scan or typed by hand.

- **Ping.** Three methods. **ICMP** echo is the regular ping; many devices ignore it (Windows firewall, phones, smart devices). An **ARP** request cannot be ignored by any device on the same network, and returns its MAC address; it does not cross routers. A **TCP** connection crosses routers: a port that accepts or refuses proves the host is up, and the time measured is the handshake's. In *Auto* mode, Lanterne keeps the first method that answers, in that order, and retries all three after three losses in a row.
- **TCP ports.** Up to 64 ports, each port gets its verdict: *open* (connection accepted), *closed* (connection refused: the host is up, nothing listens) or *filtered* (no answer: firewall, or absent host). Beyond that, only open ports are listed.
- **UDP services.** A UDP port only answers a question it understands: an empty sweep only yields maybes. Lanterne sends twenty-five known services the smallest valid request of their protocol and keeps only the answers. A service that demands a key before answering (WireGuard, OpenVPN protected by `tls-auth`) stays invisible.
- **DNS.** Questions go to the computer's DNS server, or to the one you enter.
- **Wake and wait.** The Wake-on-LAN packet leaves, then the device is watched (ICMP, ARP, TCP) for three minutes at most.
- **Address plan.** “Free” means nothing answered at that address during the displayed scan.
- **Subnet calculator** and **MAC address**: local computations, with no exchange at all.

## The terminal

The *Terminal* view opens **SSH** and **Telnet** sessions in tabs; the SSH or Telnet entry of a device's menu leads there, form prefilled.

- **Host key.** On the first SSH connection, Lanterne shows the SHA-256 fingerprint of the device's key and opens nothing until you approve it. It is then checked on every connection. If it changes, the connection stops and both fingerprints are shown: expected after a reinstall or a replacement, otherwise a sign that another machine answers at that address. Replacing the key takes an explicit action.
- **Authentication.** Password (`password` and `keyboard-interactive` methods, the latter used by much network equipment) or a private key in OpenSSH or PEM format, with or without a passphrase. A PuTTY key (`.ppk`) must first be exported to OpenSSH format with PuTTYgen. The Windows SSH agent is not consulted.
- **What is kept.** Approved host keys and the list of the last twelve connections (protocol, address, port, user name, key path), in `terminal.json`. **No password or passphrase is ever saved**: they stay in memory for as long as the tab lives, for the *Reconnect* button, and vanish with it.
- **Old equipment.** By default only current SSH algorithms are offered. A device that shares none of them is reported, and *old equipment* mode adds those retired for their weakness (SHA-1 key exchanges and signatures, CBC ciphers, DSA keys). Keep it for a network you trust.
- **Telnet** sends everything in clear text, password included; the tab says so. Lanterne negotiates the terminal type and the window size, nothing else.
- **Keyboard.** `Ctrl+Shift+C` copies the selection (so does `Ctrl+C` when text is selected), `Ctrl+V` and `Shift+Insert` paste; right-click copies the selection or, with none, pastes. Scrollback keeps 10,000 lines, and a session's text can be saved to a file.
- **Outside Lanterne.** The same button opens the session in PuTTY if installed, otherwise in the Windows OpenSSH client (SSH only).

## Redundant routers and routing

When several routers share the gateway address, it carries a reserved MAC address that is enough to name the protocol and the group: `00:00:5E:00:01:xx` for **VRRP** and **CARP** (both use the same addresses), `00:00:0C:07:AC:xx` and `00:00:0C:9F:Fx:xx` for **HSRP** v1 and v2, `00:07:B4:00:xx:yy` for **GLBP**. The device list shows it as a badge.

**HSRP** and **GLBP** announce themselves over UDP multicast: during a scan and in the *Discovery* view, Lanterne listens to them and records on each router its group, state (Active, Standby…), priority and virtual address. **RIP** is listened to likewise, and queried: the answer lists the advertised routes.

VRRP, OSPF, EIGRP and IS-IS do not use UDP: without administrator rights, Windows does not let them be heard. On the link, VRRP and CARP are therefore recognised from the MAC address alone.

What the link does not let you hear, the router tells when it answers **SNMP**. During a standard or deep scan, Lanterne reads the standard tables on devices that route (`ipForwarding`) and shows them in the *Routing* tab of the device sheet:

- **VRRP** (VRRP-MIB and VRRPV3-MIB) and, on Cisco equipment, **HSRP** (CISCO-HSRP-MIB): group, interface, state, priority, preemption, virtual addresses and MAC, active and standby router;
- **OSPF** (OSPF-MIB): router ID, role (ABR, ASBR), areas, interfaces with cost and designated router, neighbours with the adjacency state;
- **BGP** (BGP4-MIB): local AS, peers, remote AS, session state and age;
- the IPv4 **routing table** (`ipCidrRouteTable`, failing that `inetCidrRouteTable` then `ipRouteTable`): destination, next hop, interface, origin. Reading stops at 256 routes, so as not to pull a full Internet table.

These are ordinary SNMP reads: Lanterne forms no adjacency, advertises no route and writes nothing to the router. States are shown in the protocols' own terms (Full, Established, Master…).

## Shares and credentials

To list shares, Lanterne introduces itself to hosts that expose SMB, in this order: your Windows session, the account entered in the settings if there is one, then the guest account and the anonymous session.

- **Windows session** (on by default): like File Explorer, Windows authenticates with your account. Lanterne only does so with private addresses. On a network you do not control (hotel, trade show, a customer's network), turn this setting off: a malicious host could receive NTLM authentication proof in your name.
- **Domain account**: in a domain, every computer has the password checked by the same controller, and an outdated password presented to thirty computers would lock the account. When the account in the settings names a domain (`DOMAIN\name`, `name@domain`) or this computer is a domain member, Lanterne therefore presents it to one host at a time until one accepts it, and stops presenting it for the rest of the scan after three refusals. The hosts concerned say so in their panel.
- **Shares open to everyone**: when the list was obtained with your session or your account, Lanterne asks for it again without an identity (guest, then anonymous) to spot what can be read without a password. A server that maps unknown accounts to "guest" is shown as such.
- **Open in Explorer**: File Explorer also presents your session to the host. The button therefore only opens a shared folder found on a device seen by a scan since Lanterne was started, at a private address — never a printer, nor an address from the demo or from a scan reopened from the history, where another device may be answering today.
- **Account in the settings**: its password, like the SNMPv3 ones, is encrypted by Windows (DPAPI). Only your account, on this computer, can read it back. If Windows cannot encrypt (session opened without the user profile), the password is not saved at all, never in clear text; a password Windows cannot read back is kept as it is until you enter a new one.
- SNMP v1 / v2c communities are stored in clear text in `settings.json`.

## Optional tools: Npcap and Nmap

Lanterne works fully without them.

- **[Npcap](https://npcap.com/)** lets Lanterne listen to LLDP and CDP directly on the wire, to learn which switch and port the computer is plugged into. If Npcap was installed with the "restrict to administrators" option, Lanterne only uses it when started as administrator and says so in Settings → Tools; it never asks for elevation by itself. Close Lanterne before updating Npcap.
- **[Nmap](https://nmap.org/)** provides operating-system fingerprinting in the deep profile. Its installer also offers Npcap.

While one of these tools is missing, Settings → Optional tools offers a button to its official download page, and *Check again* detects it once installed, without restarting Lanterne.

Lanterne does not install them itself, on purpose. Npcap is not free software: it is free of charge for up to 5 computers, but its licence forbids redistribution, reserves silent installation for its paid edition and asks that everyone download it themselves. As for the `winget` package of Nmap, it is stuck at version 7.80 from 2019, the last one whose installer agreed to run silently.

## Diagnostics and crash report

Settings → Diagnostics → *Run diagnostics* checks, on this computer, every mechanism scanning relies on (ARP, ping, TCP and UDP probes, announcement protocols, Npcap, encryption, Windows session, notifications) and produces a text report to save or copy.

If the window does not open, the same diagnostics run without it; the report is written next to the executable and opened in Notepad:

```bash
Lanterne-amd64.exe --diag
```

The report contains no computer name, no account name and no public IP address; MAC addresses are reduced to their vendor prefix.

If Lanterne closes by itself, the cause is written to a log (`crash.log`, in the data folder). At the next launch, a banner offers two things:

- **Copy summary**: a few lines to paste into a message — the Lanterne and Go versions, the cause of the crash and the faulty call stack;
- **Save full report**: a text file with the whole trace (often several thousand lines), the internal errors that were caught and the last diagnostics.

The summary is also included in the diagnostics report.
