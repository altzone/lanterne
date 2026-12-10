<div align="center">

<img src="build/appicon.png" width="96" alt="">

# Lanterne

**Local network scanner and inventory for Windows.**<br>
A single executable, no installer, in English and French.

[Français](README.md) · **English**

[![Latest release](https://img.shields.io/github/v/release/altzone/lanterne?label=release)](https://github.com/altzone/lanterne/releases/latest)
[![Tests](https://github.com/altzone/lanterne/actions/workflows/ci.yml/badge.svg)](https://github.com/altzone/lanterne/actions/workflows/ci.yml)
[![MIT licence](https://img.shields.io/badge/licence-MIT-blue)](LICENSE)

### [Get it from the Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93) · [Direct download](https://github.com/altzone/lanterne/releases/latest)

</div>

![List of the devices found by a scan](docs/img/en/appareils.png)

Lanterne finds everything connected to your network — computers, phones, printers, cameras, routers, smart devices — and tells you what each one is, who made it and which services it exposes. It keeps a history, compares scans and warns you when a device appears or disappears.

## Download

**From the Microsoft Store** (the easiest way): [Lan-terne in the Microsoft Store](https://apps.microsoft.com/detail/9pgkxgmn2q93). It installs without a Windows warning or a firewall prompt, and updates automatically. It is the same application; "Lan-terne" is its name in the Store.

**As a direct download**, a standalone executable:

| Your PC | File |
|---|---|
| Intel or AMD processor (the usual case) | [`Lanterne-amd64.exe`](https://github.com/altzone/lanterne/releases/latest/download/Lanterne-amd64.exe) |
| ARM processor (Snapdragon) | [`Lanterne-arm64.exe`](https://github.com/altzone/lanterne/releases/latest/download/Lanterne-arm64.exe) |

There is nothing to install: just run the file. It needs Windows 10 or 11 with the WebView2 runtime, which ships with Windows 11 and with any up-to-date Windows 10. No administrator rights are required.

On first launch of the executable, Windows asks two questions:

- **"Windows protected your PC"**: the executable is not signed. Click *More info*, then *Run anyway*.
- **Firewall**: allow Lanterne on **private networks**, otherwise replies to discovery queries (mDNS, SSDP, WS-Discovery…) never arrive.

Every version, with its notes and checksums, is on the [releases](https://github.com/altzone/lanterne/releases) page. The executables there are built by GitHub from the sources of this repository; to check a downloaded file, compare the output of this command with `SHA256SUMS.txt`:

```powershell
Get-FileHash .\Lanterne-amd64.exe
```

## What Lanterne does

- **Finds devices** with ARP, ping and TCP probes: a 254-address network is swept in a few seconds. Free-form ranges: `192.168.1.0/24`, `10.0.0.1-50`, single addresses.
- **Names them**: vendor from the MAC address, **private random addresses** of recent phones, **virtual machines** (VMware, Hyper-V, Proxmox, Docker…).
- **Tells what they are**: router, switch, access point, NAS, printer, camera, phone, TV, console, UPS, smart device… with a confidence score and the clues it used. A type corrected by hand can be applied to a whole vendor or model.
- **Lists services**: open TCP ports, then active identification (SSH, HTTP, SMB, RDP, databases, MQTT, RTSP, SIP, IPP…). Three profiles: quick, standard, deep.
- **Audits SSL / TLS**: certificate, chain of trust, name match, SSL 2.0 to TLS 1.3, weak suites, STARTTLS. A grade from A to F and the list of certificates to renew.
- **Reads SNMP** (v1, v2c, v3): system, interfaces, printer supplies, UPS, the **topology** — LLDP and CDP neighbours, the switch port of each device — and the **routing** of routers: VRRP and HSRP groups, OSPF neighbours, BGP sessions, routing table.
- **Listens to announcements**: mDNS/Bonjour, SSDP/UPnP, WS-Discovery, NetBIOS, LLMNR, MikroTik, Ubiquiti, Hikvision, Dahua, TP-Link Kasa, DHCP.
- **Spots redundant routers**: VRRP, CARP, HSRP and GLBP recognised from the gateway's MAC address; HSRP, GLBP and RIP announcements heard on the link.
- **Queries the router** (UPnP IGD, NAT-PMP): public IP address, connection status, **active port forwards**. Flags a router that lets any device open a port to the Internet.
- **Spots shares** on Windows, Samba and Mac, and those that can be read **without a password**.
- **Follows the network over time**: history, comparison of two scans, periodic monitoring with Windows notifications.
- **A toolbox** for a scanned device or any address: **ICMP, ARP or TCP** ping (automatic fallback when the device ignores ping), traceroute, TCP port test, **light UDP scan** (25 services queried in their own protocol), DNS, wake and wait, address plan, subnet calculator, MAC address identification.
- **A built-in SSH and Telnet terminal**, in tabs: password or private key, host key checked on every connection, "old equipment" mode for ageing gear, session text can be saved. No password is kept.
- **Acts and exports**: web interface, Remote Desktop, Wake-on-LAN; CSV, JSON and printable HTML report.

## Screenshots

| | |
|---|---|
| ![Private MAC address](docs/img/en/mac-privee.png) Private MAC addresses of phones | ![Gateway](docs/img/en/passerelle.png) What the router exposes: public IP, port forwards |
| ![SSL / TLS](docs/img/en/tls.png) SSL / TLS and certificate audit | ![Shares](docs/img/en/partages.png) Windows and Mac shares, light theme |
| ![Topology](docs/img/en/topologie.png) Topology read over SNMP, LLDP and CDP | ![Tools](docs/img/en/outils.png) Toolbox: here the address plan |
| ![Terminal](docs/img/en/terminal.png) Built-in SSH and Telnet terminal | ![Routing](docs/img/en/routage.png) Routing read over SNMP: VRRP, OSPF, BGP, routes |

The screenshots show the built-in demo network: you can browse it without scanning anything, from the empty device list or from Settings → *Show the demo network*.

## Respect for your network and your data

- Lanterne only **reads**: it writes to no share and changes no router setting. In the terminal, only what you type goes to the device.
- **No telemetry**, no automatic update, no call to the Internet. Everything stays in a folder of your Windows profile.
- Saved passwords (share account, SNMPv3) are encrypted by Windows (DPAPI); exports carry neither SNMP community nor account name.
- To list shares, Lanterne uses your Windows session by default, with private addresses only. **Turn this setting off on a network you do not control** (hotel, trade show, a customer's network).

Only use Lanterne on networks you administer or are authorised to test.

Details are in [docs/how-it-works.md](docs/how-it-works.md) and in the [privacy policy](docs/confidentialite.md).

## Optional tools

Lanterne works fully on its own. Two tools, if installed, each add one capability:

- **[Npcap](https://npcap.com/)**: listening to LLDP and CDP on the wire, to learn which switch and port the computer is plugged into;
- **[Nmap](https://nmap.org/)**: operating-system fingerprinting in the deep profile.

Settings → Optional tools opens their official download pages. Lanterne does not install them itself: the Npcap licence forbids it.

## If something goes wrong

Settings → Diagnostics → *Run diagnostics* checks every mechanism scanning relies on and produces a text report, with no computer name and no public address. If the window does not open:

```bash
Lanterne-amd64.exe --diag
```

If Lanterne closes by itself, the next launch offers to copy a summary of the cause or to save the full report. Attach either one to an [issue](https://github.com/altzone/lanterne/issues).

## Documentation

| | |
|---|---|
| [How it works](docs/how-it-works.md) | Device tracking, missing MAC address, monitoring, data, shares and credentials, diagnostics |
| [Knowledge base](docs/connaissances.md) | How Lanterne recognises a device type, and how to correct or extend its data (in French) |
| [Privacy](docs/confidentialite.md) | Privacy policy (French and English) |
| [Microsoft Store](docs/microsoft-store.md) | Building the Store package and submitting an update (in French) |
| [macOS](docs/macos.md) | Mac version in progress: trying it, what differs from Windows, signing (in French) |
| [Changelog](CHANGELOG.md) | What changes from one version to the next |

## Building from source

Tools: [Go](https://go.dev/dl/), [Node.js](https://nodejs.org/) 20 or later, and Wails. No C compiler is needed; the build works from Windows, Linux or macOS.

```bash
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.1
```

```bash
wails build -platform windows/amd64,windows/arm64
```

The executables are written to `build/bin/`. To run the tests:

```bash
go test ./...
```

> `go.mod` requires Go 1.26.11; an older installation downloads that version by itself. Do not go below 1.26.2: Go 1.26.0 and 1.26.1 corrupt memory on Windows while reading a UDP reply, and Lanterne crashed on the first scan. A test checks it.

To work on the interface without Windows, `cmd/lanterne-dev` serves it in a browser with the real scan engine; `-demo` loads a complete fictitious network:

```bash
cd frontend && npm install && npm run build && cd ..
```

```bash
go run ./cmd/lanterne-dev -demo
```

Then open <http://127.0.0.1:8765>.

To publish a version: update the number (`wails.json`, `app/app.go`, `frontend/package.json`), add its section to `CHANGELOG.md`, then run **Publication** from the [Actions](https://github.com/altzone/lanterne/actions/workflows/release.yml) tab (*Run workflow*), or push the tag `v1.2.3`. GitHub builds the executables, checks that they start and creates the release page.

<details>
<summary>Repository layout</summary>

```
main.go                 Windows entry point (Wails window)
app/                    methods exposed to the interface, monitoring, notifications
cmd/lanterne-dev/       development server (browser)
frontend/               React + TypeScript interface
internal/
  engine/               orchestration of a scan
  hostdisc/             host discovery (ARP, ICMP, TCP)
  netinfo/              network interfaces and range parsing
  oui/                  embedded IEEE registry, nature of MAC addresses
  portscan/  services/  open ports and service identification
  tlsaudit/             SSL / TLS audit
  snmp/                 SNMP v1 / v2c / v3 and topology
  discovery/            announcement protocols
  igd/                  gateway: UPnP IGD and NAT-PMP
  shares/               SMB, AFP and Time Machine shares
  classify/             type, system and model of each device
  kb/                   knowledge base: vendors, rules, banners
  nmap/                 optional Nmap driver
  store/                settings, known devices, history
  safefile/             safe writing of data files
  export/               CSV, JSON, HTML report
  secret/               password encryption (DPAPI)
  diag/                 diagnostics of the computer
  crashlog/             crash log
  winpkg/               detection of a Microsoft Store installation
  demo/                 demo network
tools/ouigen/           builds the vendor registry
tools/kbgen/            imports data from Recog and Home Assistant
tools/msix/             prepares and builds the Microsoft Store package
tools/captures/         retakes the screenshots on the demo network
.github/workflows/      tests on Linux and Windows, release publishing
docs/                   documentation and screenshots
```

The vendor registry is updated from the [IEEE](https://standards.ieee.org/products-programs/regauth/) CSV files:

```bash
go run ./tools/ouigen oui.csv mam.csv oui36.csv
```

</details>

## Contributing

Reports and suggestions are welcome in the [issues](https://github.com/altzone/lanterne/issues). A device that is wrongly recognised can often be fixed with one line of data: see [docs/connaissances.md](docs/connaissances.md) (in French), and the *Copy anonymised fingerprint* button of a device panel, which provides what to attach.

The code, its comments and the commit history are written in French.

## Licence

[MIT](LICENSE). Third-party components and their licences are listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
