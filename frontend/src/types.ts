// Types miroir de internal/model (Go). Les noms de champs sont ceux du JSON.

export interface MACInfo {
  vendor?: string;
  kind: "universal" | "random" | "virtual" | "special";
  virtual?: string;
  locallyAdministered?: boolean;
  note?: string;
  /** Protocole de redondance dont c'est l'adresse de routeur virtuel. */
  redundancy?: string;
  group?: number;
}

export interface NameRecord {
  source: string;
  name: string;
}

export interface DeviceMeta {
  customName?: string;
  notes?: string;
  typeOverride?: string;
  tags?: string[];
  trusted?: boolean;
}

export interface SwitchPort {
  switchId?: string;
  switchIp: string;
  switchName?: string;
  ifIndex: number;
  ifName?: string;
  vlan?: number;
  macCount?: number;
}

export interface HTTPInfo {
  status?: number;
  title?: string;
  server?: string;
  poweredBy?: string;
  location?: string;
  authRealm?: string;
  generator?: string;
}

export interface Port {
  port: number;
  proto: string;
  service?: string;
  product?: string;
  version?: string;
  banner?: string;
  tls?: boolean;
  http?: HTTPInfo;
  extra?: Record<string, string>;
}

export interface TLSVersion {
  name: string;
  supported: boolean;
  tested: boolean;
}

export interface CertInfo {
  subject: string;
  commonName?: string;
  issuer: string;
  issuerCn?: string;
  sans?: string[];
  notBefore: string;
  notAfter: string;
  daysLeft: number;
  expired?: boolean;
  notYet?: boolean;
  selfSigned?: boolean;
  isCa?: boolean;
  sigAlg?: string;
  keyType?: string;
  keyBits?: number;
  serial?: string;
  sha256?: string;
  sha1?: string;
}

export interface TLSIssue {
  severity: "critical" | "warning" | "info";
  code: string;
  detail?: string;
}

export interface TLSReport {
  port: number;
  startTls?: string;
  serverName?: string;
  versions?: TLSVersion[];
  negotiatedVersion?: string;
  negotiatedCipher?: string;
  alpn?: string;
  weakCiphers?: string[];
  cert?: CertInfo;
  chain?: CertInfo[];
  trusted: boolean;
  trustError?: string;
  hostnameOk: boolean;
  namesTested?: string[];
  issues?: TLSIssue[];
  grade?: string;
  deep?: boolean;
  checkedAt: string;
  error?: string;
}

export interface NmapResult {
  version?: string;
  osName?: string;
  osAccuracy?: number;
  osFamily?: string;
  osMatches?: string[];
  deviceType?: string;
  ports?: Port[];
  ranAt: string;
  error?: string;
}

export interface SNMPInterface {
  index: number;
  name?: string;
  descr?: string;
  alias?: string;
  type?: number;
  typeName?: string;
  mtu?: number;
  speedMbps?: number;
  mac?: string;
  adminUp: boolean;
  operUp: boolean;
  inOctets?: number;
  outOctets?: number;
  inErrors?: number;
  outErrors?: number;
  ips?: string[];
  vlan?: number;
}

export interface PrinterSupply {
  name: string;
  type?: string;
  color?: string;
  level: number;
  max: number;
  percent: number;
}

export interface PrinterInfo {
  model?: string;
  status?: string;
  pageCount?: number;
  supplies?: PrinterSupply[];
  alerts?: string[];
}

export interface UPSInfo {
  model?: string;
  batteryStatus?: string;
  chargePercent?: number;
  runtimeMinutes?: number;
  loadPercent?: number;
  onBattery?: boolean;
}

export interface HostStorage {
  descr: string;
  kind?: string;
  sizeBytes: number;
  usedBytes: number;
}

export interface HostResources {
  users?: number;
  processes?: number;
  memoryMb?: number;
  cpuLoad?: number[];
  storage?: HostStorage[];
}

export interface Neighbor {
  protocol: string;
  source: string;
  localPort?: string;
  localIfIndex?: number;
  chassisId?: string;
  portId?: string;
  portDescr?: string;
  sysName?: string;
  sysDescr?: string;
  platform?: string;
  version?: string;
  mgmtIps?: string[];
  mac?: string;
  capabilities?: string[];
  vlan?: number;
}

export interface ARPEntry {
  ip: string;
  mac: string;
  ifIndex?: number;
  ifName?: string;
}

export interface FDBEntry {
  mac: string;
  vlan?: number;
  ifIndex?: number;
  ifName?: string;
}

export interface SNMPTopology {
  arp?: ARPEntry[];
  fdb?: FDBEntry[];
  neighbors?: Neighbor[];
  ndp?: ARPEntry[];
  collectedAt: string;
  errors?: string[];
}

export interface OSPFArea {
  id: string;
  kind?: string;
  spfRuns?: number;
  lsaCount?: number;
}

export interface OSPFInterface {
  ip: string;
  ifIndex?: number;
  area?: string;
  kind?: string;
  state?: string;
  cost?: number;
  priority?: number;
  helloSeconds?: number;
  deadSeconds?: number;
  designatedIp?: string;
  backupIp?: string;
  adminDisabled?: boolean;
}

export interface OSPFNeighbor {
  ip: string;
  routerId?: string;
  state?: string;
  priority?: number;
  events?: number;
}

export interface OSPFInfo {
  routerId?: string;
  enabled?: boolean;
  areaBorder?: boolean;
  asBorder?: boolean;
  areas?: OSPFArea[];
  interfaces?: OSPFInterface[];
  neighbors?: OSPFNeighbor[];
}

export interface BGPPeer {
  ip: string;
  remoteAs?: number;
  routerId?: string;
  state?: string;
  adminDown?: boolean;
  establishedSeconds?: number;
  inUpdates?: number;
  outUpdates?: number;
  localIp?: string;
}

export interface BGPInfo {
  localAs?: number;
  routerId?: string;
  peers?: BGPPeer[];
}

/** Groupe de passerelle redondante lu par SNMP (VRRP, VRRPv3, HSRP). */
export interface FHRPGroup {
  protocol: string;
  group: number;
  ifIndex?: number;
  ifName?: string;
  state?: string;
  priority?: number;
  preempt?: boolean;
  virtualIps?: string[];
  virtualMac?: string;
  masterIp?: string;
  standbyIp?: string;
  uptimeSeconds?: number;
}

export interface SNMPRoute {
  dest: string;
  nextHop?: string;
  ifIndex?: number;
  ifName?: string;
  proto?: string;
  kind?: string;
  metric?: number;
  ageSeconds?: number;
}

export interface SNMPRouting {
  ospf?: OSPFInfo;
  bgp?: BGPInfo;
  redundancy?: FHRPGroup[];
  routes?: SNMPRoute[];
  routesTruncated?: boolean;
}

export interface SNMPInfo {
  version: string;
  community?: string;
  v3User?: string;
  port?: number;
  sysName?: string;
  sysDescr?: string;
  sysObjectId?: string;
  sysContact?: string;
  sysLocation?: string;
  uptimeSeconds?: number;
  enterpriseId?: number;
  enterpriseName?: string;
  model?: string;
  serial?: string;
  firmware?: string;
  hardwareRev?: string;
  ipForwarding?: boolean;
  bridgePorts?: number;
  interfaces?: SNMPInterface[];
  printer?: PrinterInfo;
  ups?: UPSInfo;
  host?: HostResources;
  routing?: SNMPRouting;
  topology?: SNMPTopology;
  collectedAt: string;
  errors?: string[];
}

export interface MDNSService {
  instance?: string;
  type: string;
  host?: string;
  port?: number;
  txt?: Record<string, string>;
}

export interface UPnPDevice {
  location?: string;
  server?: string;
  usn?: string;
  st?: string[];
  deviceType?: string;
  friendlyName?: string;
  manufacturer?: string;
  modelName?: string;
  modelNumber?: string;
  modelDescription?: string;
  serialNumber?: string;
  udn?: string;
  presentationUrl?: string;
  services?: string[];
}

export interface NetBIOSInfo {
  name?: string;
  workgroup?: string;
  mac?: string;
  names?: { name: string; suffix: number; group?: boolean }[];
  fileServer?: boolean;
  domainController?: boolean;
  masterBrowser?: boolean;
}

export interface WSDInfo {
  endpointRef?: string;
  types?: string[];
  scopes?: string[];
  xAddrs?: string[];
  friendlyName?: string;
  manufacturer?: string;
  modelName?: string;
  firmware?: string;
  serial?: string;
  computer?: string;
  workgroup?: string;
}

export interface VendorDiscovery {
  protocol: string;
  name?: string;
  model?: string;
  platform?: string;
  version?: string;
  mac?: string;
  capabilities?: string[];
  fields?: Record<string, string>;
}

export interface Device {
  key: string;
  id: string;
  ip: string;
  ipv6?: string[];
  mac?: string;
  macInfo?: MACInfo;
  /** Pourquoi la MAC manque : "offlink" (derrière un routeur) ou "silent". */
  macWhy?: string;
  name?: string;
  names?: NameRecord[];
  vendor?: string;
  type: string;
  typeConfidence: number;
  typeReasons?: string[];
  os?: string;
  osDetail?: string;
  model?: string;
  serial?: string;
  firmware?: string;
  online: boolean;
  rttMs?: number;
  ttl?: number;
  sources?: string[];
  ports?: Port[];
  tls?: TLSReport[];
  nmap?: NmapResult;
  snmp?: SNMPInfo;
  mdns?: MDNSService[];
  upnp?: UPnPDevice[];
  netbios?: NetBIOSInfo;
  wsd?: WSDInfo;
  announcements?: VendorDiscovery[];
  neighbors?: Neighbor[];
  attachment?: SwitchPort;
  gateway?: GatewayInfo;
  shares?: ShareScan;
  isGateway?: boolean;
  isSelf?: boolean;
  firstSeen: string;
  lastSeen: string;
  status?: "new" | "known" | "changed" | "gone" | "";
  changes?: string[];
  meta?: DeviceMeta;
}

export interface PortMapping {
  protocol: string;
  externalPort: number;
  internalClient: string;
  internalPort: number;
  description?: string;
  enabled: boolean;
  remoteHost?: string;
  leaseSeconds?: number;
}

export interface UPnPValue {
  action: string;
  name: string;
  value: string;
  redacted?: boolean;
}

export interface UPnPService {
  type: string;
  id?: string;
  device?: string;
  actions?: string[];
  values?: UPnPValue[];
}

/** Ce qu'une passerelle laisse lire en UPnP IGD et en NAT-PMP. */
export interface GatewayInfo {
  source: string;
  externalIp?: string;
  connectionStatus?: string;
  connectionType?: string;
  wanAccessType?: string;
  linkStatus?: string;
  uptimeSeconds?: number;
  lastError?: string;
  natEnabled?: boolean;
  upstreamBps?: number;
  downstreamBps?: number;
  bytesSent?: number;
  bytesReceived?: number;
  dnsServers?: string[];
  portMappings?: PortMapping[];
  portMappingsTruncated?: boolean;
  allowsPortMapping?: boolean;
  firewallEnabled?: boolean;
  inboundPinholeAllowed?: boolean;
  services?: UPnPService[];
  natPmp?: { externalIp?: string; epochSeconds?: number };
  collectedAt: string;
  errors?: string[];
}

export interface Share {
  protocol: string; // "smb", "afp", "adisk"
  name: string;
  kind: string; // "disk", "printer", "ipc", "device", "timemachine"
  comment?: string;
  hidden?: boolean;
  access?: string; // "read", "denied" ou vide (non testé)
  /** Contenu lisible sans identité, quelle que soit la méthode qui a obtenu la liste. */
  guest?: boolean;
}

export interface ShareScan {
  shares?: Share[];
  auth?: string; // "session", "account", "guest", "anonymous", "announced"
  user?: string;
  server?: string;
  machine?: string; // type de machine annoncé en AFP : "Macmini9,1"
  errors?: string[]; // "smb: access_denied", "afp: login_refused", "smb: error: détail"
  collectedAt: string;
}

export interface FeedItem {
  time: string;
  protocol: string;
  ip?: string;
  mac?: string;
  summary: string;
  detail?: Record<string, string>;
}

export interface Network {
  name: string;
  description?: string;
  index: number;
  kind: string;
  mac?: string;
  ip: string;
  cidr: string;
  prefixLen: number;
  /** Cible proposée pour un scan : le sous-réseau, ou le /24 du poste s'il est trop grand. */
  scanCidr?: string;
  hosts: number;
  gateway?: string;
  dns?: string[];
  dhcpServer?: string;
  isDefault?: boolean;
}

export interface ScanRequest {
  targets: string;
  interface?: string;
  profile?: string;
}

export interface ScanState {
  id?: string;
  running: boolean;
  phase: string;
  profile?: string;
  targets?: string;
  network?: string;
  total: number;
  probed: number;
  found: number;
  analyzed: number;
  progress: number;
  startedAt: string;
  finishedAt: string;
  durationMs?: number;
  error?: string;
  monitor?: boolean;
}

export interface SNMPv3Cred {
  label?: string;
  user: string;
  authProto?: string;
  authPass?: string;
  privProto?: string;
  privPass?: string;
  context?: string;
}

export interface MonitorSettings {
  enabled: boolean;
  targets?: string;
  interface?: string;
  intervalMin: number;
  notifyNew: boolean;
  notifyGone: boolean;
  notifyChanged: boolean;
  /** Réseau relevé par le moteur au lancement (non modifiable ici). */
  onLink?: boolean;
  gatewayIp?: string;
  gatewayMac?: string;
}

export interface Settings {
  language: string;
  theme: string;
  profile: string;
  customPorts: string;
  pingTimeoutMs: number;
  connectTimeoutMs: number;
  hostConcurrency: number;
  discovery: { enabled: boolean; durationSec: number; disabled?: string[]; useCapture: boolean; gateway: boolean };
  shares: {
    enabled: boolean;
    useSession: boolean;
    tryGuest: boolean;
    testAccess: boolean;
    domain?: string;
    user?: string;
    password?: string;
  };
  snmp: {
    enabled: boolean;
    communities: string[];
    v3?: SNMPv3Cred[];
    port: number;
    timeoutMs: number;
    retries: number;
    topology: boolean;
  };
  tls: { enabled: boolean; deep: boolean; expiryDays: number };
  nmap: { enabled: boolean; path?: string };
  monitor: MonitorSettings;
  historyKeep: number;
  ui?: Record<string, unknown>;
}

export interface ScanSummary {
  id: string;
  startedAt: string;
  durationMs: number;
  targets: string;
  network?: string;
  profile?: string;
  devices: number;
  new: number;
  changed: number;
  gone: number;
  byType?: Record<string, number>;
  monitor?: boolean;
}

export interface DeviceChange {
  before: Device;
  after: Device;
  changes: string[];
}

export interface ScanDiff {
  from: ScanSummary;
  to: ScanSummary;
  added: Device[];
  removed: Device[];
  changed: DeviceChange[];
  same: number;
}

export interface MonitorEvent {
  time: string;
  kind: "new" | "gone" | "back" | "changed";
  device: Device;
  detail?: string[];
}

export interface MonitorState {
  running: boolean;
  targets?: string;
  lastRun: string;
  nextRun: string;
  runs: number;
  events?: MonitorEvent[];
  lastError?: string;
}

/** Fichier de données illisible au lancement : gardé à côté, suffixé « .corrompu ». */
export interface DataProblem {
  file: string;
  /** La version précédente a été reprise ; sinon ce fichier repart de zéro. */
  restored: boolean;
}

export interface Capabilities {
  os: string;
  arch: string;
  version: string;
  nmapPath?: string;
  nmapVersion?: string;
  capture: boolean;
  captureDetail?: string;
  /** État de Npcap : présent et utilisable, absent, réservé aux administrateurs, en panne. */
  captureState?: "ok" | "missing" | "adminonly" | "broken" | "failing";
  ouiEntries: number;
  configDir?: string;
  /** Des mots de passe enregistrés n'ont pas pu être relus par Windows. */
  secretsUnreadable?: boolean;
  /** Fichiers de données trouvés illisibles au lancement. */
  dataProblems?: DataProblem[];
  demo?: boolean;
  hostname?: string;
  protocolsCount?: number;
  secrets?: boolean;
  shareSession?: boolean;
}

export interface ProtocolInfo {
  id: string;
  name: string;
  transport: string;
  needsCapture: boolean;
}

export interface Hop {
  n: number;
  ip?: string;
  rttMs?: number;
  timeout?: boolean;
  final?: boolean;
}

export type PingMode = "auto" | "icmp" | "arp" | "tcp";

export interface PingReply {
  ip: string;
  seq: number;
  ok: boolean;
  rttMs?: number;
  ttl?: number;
  /** Ce qui a répondu : "icmp", "arp" ou "tcp". */
  method?: "icmp" | "arp" | "tcp";
  port?: number;
  open?: boolean;
  mac?: string;
}

// Boîte à outils.
export interface ToolTarget {
  ip: string;
  name?: string;
  onLink: boolean;
  known: boolean;
  mac?: string;
  ports?: number[];
}

export interface PortState {
  port: number;
  state: "open" | "closed" | "filtered";
  service?: string;
  rttMs?: number;
}

export interface PortCheck {
  ip: string;
  total: number;
  detailed: boolean;
  ports: PortState[];
  open: number;
  closed: number;
  filtered: number;
  stopped?: boolean;
  seconds: number;
}

export interface UDPResult {
  port: number;
  id: string;
  name: string;
  note?: string;
  value?: string;
}

export interface UDPService {
  port: number;
  id: string;
  name: string;
}

export interface UDPScan {
  ip: string;
  asked: number;
  services: UDPResult[];
  seconds: number;
}

export interface DNSRecord {
  type: string;
  value: string;
}

export interface DNSAnswer {
  query: string;
  server?: string;
  reverse: boolean;
  records: DNSRecord[];
  ms: number;
}

export interface Subnet {
  address: string;
  cidr: string;
  network: string;
  broadcast?: string;
  mask: string;
  wildcard: string;
  bits: number;
  first: string;
  last: string;
  hosts: number;
  total: number;
  scope: string;
  halves?: string[];
  parent?: string;
}

export interface MACLookup {
  mac: string;
  partial?: boolean;
  vendor?: string;
  info: MACInfo;
  devices?: { ip: string; name?: string; mac: string }[];
}

export interface WakeResult {
  ip: string;
  up: boolean;
  seconds: number;
  method?: string;
  stopped?: boolean;
}

export interface PlanAddr {
  ip: string;
  name?: string;
  online: boolean;
  role?: "gateway" | "self";
}

export interface AddressPlan {
  cidr: string;
  first: string;
  hosts: number;
  used: PlanAddr[];
  free: number;
  ranges: { from: string; to: string; count: number }[];
}

// Diagnostic du poste (réglages).
export interface DiagCheck {
  id: string;
  status: "ok" | "warn" | "fail" | "info";
  detail: string;
  ms: number;
}

export interface DiagReport {
  version: string;
  os: string;
  arch: string;
  system: string;
  time: string;
  durationMs: number;
  checks: DiagCheck[];
  text: string;
}

// Trace d'un arrêt brutal précédent et erreurs internes rattrapées.
export interface CrashReport {
  previous: string;
  errors: string[] | null;
  text: string;
}

export interface KnowledgeSource {
  name: string;
  licence: string;
  revision?: string;
  count: number;
}

export interface LearnedRule {
  id: string;
  scope: "vendor" | "model";
  value: string;
  label?: string;
  type: string;
  created: string;
}

/** Base de connaissances : contenu et règles apprises de l'utilisateur. */
export interface Knowledge {
  stats: { vendors: number; rules: number; recog: number; learned: number; sources: KnowledgeSource[] };
  learned: LearnedRule[];
}

// ---- Terminal ---------------------------------------------------------------

export type TermProtocol = "ssh" | "telnet";

/** Ce qu'il faut pour ouvrir une session ; les secrets ne quittent pas la mémoire. */
export interface TermSpec {
  protocol: TermProtocol;
  host: string;
  port: number;
  user: string;
  password: string;
  keyPath: string;
  keyPass: string;
  legacy: boolean;
  name: string;
}

export interface TermRequest extends TermSpec {
  id: string;
  cols: number;
  rows: number;
  english: boolean;
}

export interface HostKeyInfo {
  host: string;
  type: string;
  fingerprint: string;
  key: string;
  changed: boolean;
  known?: string[];
}

export interface TermResult {
  status: "ok" | "hostkey" | "auth" | "legacy" | "passphrase";
  hostKey?: HostKeyInfo;
  demo?: boolean;
}

export interface TermRecent {
  protocol: TermProtocol;
  host: string;
  port: number;
  user?: string;
  name?: string;
  keyPath?: string;
  legacy?: boolean;
  last: string;
}
