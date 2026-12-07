// Traductions FR / EN. Chaque entrée : [français, anglais].
import { getState } from "./store";

type Entry = [string, string];

const dict: Record<string, Entry> = {
  // Navigation
  "nav.devices": ["Appareils", "Devices"],
  "nav.topology": ["Topologie", "Topology"],
  "nav.feed": ["Découverte", "Discovery"],
  "nav.certs": ["Certificats", "Certificates"],
  "nav.shares": ["Partages", "Shares"],
  "nav.history": ["Historique", "History"],
  "nav.monitor": ["Surveillance", "Monitoring"],
  "nav.settings": ["Réglages", "Settings"],

  // Barre de scan
  "scan.network": ["Réseau", "Network"],
  "scan.targets": ["Plage à scanner", "Range to scan"],
  "scan.targets.hint": ["192.168.1.0/24, 10.0.0.1-50, 172.16.0.5", "192.168.1.0/24, 10.0.0.1-50, 172.16.0.5"],
  "scan.start": ["Scanner", "Scan"],
  "scan.stop": ["Arrêter", "Stop"],
  "scan.profile.quick": ["Rapide", "Quick"],
  "scan.profile.standard": ["Standard", "Standard"],
  "scan.profile.deep": ["Approfondi", "Deep"],
  "scan.profile.quick.hint": ["Présence, noms et ports essentiels", "Presence, names and key ports"],
  "scan.profile.standard.hint": ["Services, certificats, SNMP et topologie", "Services, certificates, SNMP and topology"],
  "scan.profile.deep.hint": ["1000 ports, audit TLS complet, Nmap si installé", "1000 ports, full TLS audit, Nmap if installed"],
  "scan.custom": ["Plage personnalisée", "Custom range"],
  "net.kind.vpn": ["VPN", "VPN"],
  "net.kind.virtual": ["carte virtuelle", "virtual adapter"],
  "net.kind.auto": ["sans DHCP", "no DHCP"],
  "scan.hosts": ["{n} adresses", "{n} addresses"],
  "scan.hosts.one": ["1 adresse", "1 address"],
  "phase.idle": ["Prêt", "Ready"],
  "phase.discovery": ["Recherche des hôtes", "Finding hosts"],
  "phase.enrich": ["Analyse des appareils", "Analysing devices"],
  "phase.topology": ["Lecture de la topologie", "Reading topology"],
  "phase.done": ["Scan terminé", "Scan complete"],
  "phase.cancelled": ["Scan interrompu", "Scan stopped"],
  "phase.error": ["Erreur", "Error"],
  "scan.progress": ["{probed} / {total} adresses · {found} trouvés · {analyzed} analysés", "{probed} / {total} addresses · {found} found · {analyzed} analysed"],
  "scan.summary": ["{n} appareils en {d}", "{n} devices in {d}"],
  "scan.summary.one": ["1 appareil en {d}", "1 device in {d}"],
  "scan.monitor": ["Passage de surveillance", "Monitoring pass"],

  // Liste
  "list.search": ["Rechercher : nom, IP, MAC, constructeur, port…", "Search: name, IP, MAC, vendor, port…"],
  "list.all": ["Tous", "All"],
  "list.online": ["En ligne", "Online"],
  "list.new": ["Nouveaux", "New"],
  "list.gone": ["Disparus", "Gone"],
  "list.issues": ["Alertes TLS", "TLS alerts"],
  "list.empty.title": ["Aucun appareil pour l'instant", "No devices yet"],
  "list.empty.body": ["Choisissez un réseau puis lancez un scan pour dresser l'inventaire.", "Pick a network, then run a scan to build the inventory."],
  "list.empty.demo": ["Voir un réseau de démonstration", "View a demo network"],
  "list.nomatch": ["Aucun appareil ne correspond aux filtres.", "No device matches the filters."],
  "list.clearfilters": ["Effacer les filtres", "Clear filters"],
  "list.count": ["{n} appareils", "{n} devices"],
  "list.count.one": ["1 appareil", "1 device"],
  "list.count.filtered": ["{n} sur {total} appareils", "{n} of {total} devices"],
  "list.export": ["Exporter", "Export"],
  "list.export.csv": ["CSV (tableur)", "CSV (spreadsheet)"],
  "list.export.json": ["JSON (complet)", "JSON (full)"],
  "list.export.html": ["Rapport HTML", "HTML report"],
  "list.exported": ["Export enregistré", "Export saved"],
  "list.columns": ["Colonnes", "Columns"],

  // Colonnes
  "col.name": ["Nom", "Name"],
  "col.ip": ["Adresse IP", "IP address"],
  "col.mac": ["Adresse MAC", "MAC address"],
  "col.vendor": ["Constructeur", "Vendor"],
  "col.type": ["Type", "Type"],
  "col.os": ["Système", "System"],
  "col.ports": ["Ports ouverts", "Open ports"],
  "col.rtt": ["Latence", "Latency"],
  "col.switch": ["Port de switch", "Switch port"],
  "col.seen": ["Première détection", "First seen"],
  "col.model": ["Modèle", "Model"],
  "col.sources": ["Sources", "Sources"],

  // Statuts
  "status.new": ["Nouveau", "New"],
  "status.changed": ["Modifié", "Changed"],
  "status.gone": ["Disparu", "Gone"],
  "status.known": ["Connu", "Known"],
  "status.online": ["En ligne", "Online"],
  "status.offline": ["Hors ligne", "Offline"],
  "badge.gateway": ["Passerelle", "Gateway"],
  "badge.self": ["Ce poste", "This PC"],

  // MAC
  "mac.random": ["Privée", "Private"],
  "mac.random.full": ["Adresse MAC privée (aléatoire)", "Private (randomised) MAC address"],
  "mac.random.help": [
    "Cette adresse n'appartient à aucun constructeur : elle a été générée par l'appareil pour ce réseau. C'est le comportement par défaut d'iOS, d'Android et de Windows en Wi-Fi.",
    "This address belongs to no vendor: the device generated it for this network. This is the default on iOS, Android and Windows over Wi-Fi.",
  ],
  "mac.local": ["Locale", "Local"],
  "mac.local.full": ["Adresse MAC administrée localement", "Locally administered MAC address"],
  "mac.local.help": [
    "Cette adresse n'a pas été attribuée par un constructeur : l'équipement ou son administrateur l'a définie. C'est courant sur les interfaces virtuelles, les ponts et les machines virtuelles.",
    "This address was not assigned by a vendor: the device or its administrator set it. This is common on virtual interfaces, bridges and virtual machines.",
  ],
  "mac.derived": ["Possiblement dérivée d'une adresse {v}", "Possibly derived from a {v} address"],
  "mac.virtual": ["Virtuelle", "Virtual"],
  "mac.virtual.full": ["Plage de machines virtuelles : {v}", "Virtual machine range: {v}"],
  "mac.special": ["Spéciale", "Special"],
  "mac.universal": ["Attribuée par le constructeur", "Vendor-assigned"],
  "mac.unknown": ["Inconnue", "Unknown"],
  "mac.why.offlink": ["Inconnue : hors du réseau de ce poste", "Unknown: not on this computer's network"],
  "mac.why.offlink.help": [
    "Cet appareil est joint à travers un routeur ou un VPN. Une adresse MAC ne franchit pas un routeur : seul un poste branché sur le même réseau que lui peut la lire.",
    "This device is reached through a router or a VPN. A MAC address does not cross a router: only a computer on the same network as the device can read it.",
  ],
  "mac.why.silent": ["Non obtenue pendant ce scan", "Not obtained during this scan"],
  "mac.why.silent.help": [
    "L'appareil est bien sur ce réseau — il s'y est annoncé — mais il n'a pas répondu aux demandes ARP de ce poste, et Windows ne connaissait pas son adresse non plus. C'est fréquent quand il est en veille ou que la borne Wi-Fi filtre ces demandes. Relancez un scan : l'adresse est notée dès qu'elle est connue.",
    "The device is on this network (it announced itself) but did not answer this computer's ARP requests, and Windows did not know its address either. This is common when it is asleep or when the Wi-Fi access point filters these requests. Scan again: the address is recorded as soon as it is known.",
  ],
  "mac.novendor": ["Constructeur non répertorié", "Vendor not registered"],

  // Types
  "type.unknown": ["Inconnu", "Unknown"],
  "type.router": ["Routeur", "Router"],
  "type.firewall": ["Pare-feu", "Firewall"],
  "type.switch": ["Switch", "Switch"],
  "type.ap": ["Point d'accès", "Access point"],
  "type.computer": ["Ordinateur", "Computer"],
  "type.server": ["Serveur", "Server"],
  "type.hypervisor": ["Hyperviseur", "Hypervisor"],
  "type.vm": ["Machine virtuelle", "Virtual machine"],
  "type.phone": ["Téléphone", "Phone"],
  "type.tablet": ["Tablette", "Tablet"],
  "type.printer": ["Imprimante", "Printer"],
  "type.nas": ["NAS", "NAS"],
  "type.camera": ["Caméra", "Camera"],
  "type.tv": ["TV / multimédia", "TV / media"],
  "type.speaker": ["Enceinte", "Speaker"],
  "type.console": ["Console", "Game console"],
  "type.iot": ["Objet connecté", "IoT device"],
  "type.voip": ["Téléphonie IP", "IP telephony"],
  "type.ups": ["Onduleur", "UPS"],
  "type.industrial": ["Industriel", "Industrial"],
  "type.auto": ["Détection automatique", "Automatic detection"],

  // Raisons du classement
  "reason.text": ["Signature", "Signature"],
  "reason.host": ["Nom d'hôte", "Host name"],
  "reason.mdns": ["Bonjour / mDNS", "Bonjour / mDNS"],
  "reason.upnp": ["UPnP", "UPnP"],
  "reason.wsd": ["WS-Discovery", "WS-Discovery"],
  "reason.netbios": ["NetBIOS", "NetBIOS"],
  "reason.snmp": ["SNMP", "SNMP"],
  "reason.ports": ["Ports ouverts", "Open ports"],
  "reason.vendor": ["Constructeur", "Vendor"],
  "reason.mac": ["Adresse MAC", "MAC address"],
  "reason.role": ["Rôle", "Role"],
  "reason.ttl": ["TTL", "TTL"],
  "reason.nmap": ["Nmap", "Nmap"],
  "reason.neighbor": ["Voisinage", "Neighbours"],
  "reason.shares": ["Partages", "Shares"],
  "reason.gateway": ["Passerelle Internet", "Internet gateway"],
  "reason.kb": ["Base de connaissances", "Knowledge base"],
  "reason.recog": ["Empreinte de service", "Service fingerprint"],
  "reason.learned": ["Appris de vos corrections", "Learned from you"],
  "reason.role.gateway": ["passerelle par défaut", "default gateway"],
  "reason.role.self": ["ce poste", "this PC"],
  "reason.role.user": ["type choisi par vous", "type set by you"],
  "reason.mac.random": ["MAC privée (aléatoire)", "private (random) MAC"],

  // Détail
  "detail.overview": ["Aperçu", "Overview"],
  "detail.ports": ["Services", "Services"],
  "detail.tls": ["SSL / TLS", "SSL / TLS"],
  "detail.snmp": ["SNMP", "SNMP"],
  "detail.discovery": ["Annonces", "Announcements"],
  "detail.shares": ["Partages", "Shares"],
  "detail.gateway": ["Internet", "Internet"],
  "detail.identity": ["Identité", "Identity"],
  "detail.network": ["Réseau", "Network"],
  "detail.confidence": ["Confiance {n} %", "Confidence {n}%"],
  "detail.why": ["Indices retenus", "Evidence used"],
  "detail.names": ["Noms connus", "Known names"],
  "detail.notes": ["Notes", "Notes"],
  "detail.notes.placeholder": ["Emplacement, utilisateur, remarques…", "Location, user, remarks…"],
  "detail.customname": ["Nom personnalisé", "Custom name"],
  "detail.typeoverride": ["Type", "Type"],
  "detail.save": ["Enregistrer", "Save"],
  "detail.saved": ["Fiche enregistrée", "Device saved"],
  "detail.serial": ["N° de série", "Serial"],
  "detail.firmware": ["Micrologiciel", "Firmware"],
  "detail.firstseen": ["Première détection", "First seen"],
  "detail.lastseen": ["Dernière détection", "Last seen"],
  "detail.sources": ["Détecté par", "Detected by"],
  "detail.attachment": ["Branché sur", "Connected to"],
  "detail.attachment.macs": ["{n} MAC sur ce port", "{n} MACs on this port"],
  "detail.changes": ["Changements", "Changes"],
  "detail.noports": ["Aucun port ouvert relevé.", "No open port recorded."],
  "detail.notls": ["Aucun service SSL/TLS détecté.", "No SSL/TLS service detected."],
  "detail.nosnmp": ["Pas de réponse SNMP. Vérifiez la communauté ou les identifiants v3 dans les réglages.", "No SNMP response. Check the community or v3 credentials in settings."],
  "detail.nodiscovery": ["Cet appareil n'a rien annoncé sur le réseau.", "This device announced nothing on the network."],
  "detail.trusted": ["Appareil validé", "Trusted device"],
  "detail.forget": ["Oublier cet appareil", "Forget this device"],
  "detail.forget.confirm": ["Oublier cet appareil ? Son nom et ses notes seront supprimés.", "Forget this device? Its name and notes will be deleted."],

  // Actions
  "action.web": ["Ouvrir l'interface web", "Open web interface"],
  "action.rdp": ["Bureau à distance", "Remote Desktop"],
  "action.ssh": ["SSH", "SSH"],
  "action.share": ["Partages", "Shares"],
  "action.ping": ["Ping continu", "Continuous ping"],
  "action.trace": ["Traceroute", "Traceroute"],
  "action.wol": ["Réveiller (WoL)", "Wake (WoL)"],
  "action.wol.sent": ["Paquet de réveil envoyé", "Wake packet sent"],
  "action.rescan": ["Réanalyser", "Rescan"],
  "action.deep": ["Analyse approfondie", "Deep analysis"],
  "action.copy": ["Copier", "Copy"],
  "action.copied": ["Copié", "Copied"],
  "action.copy.ip": ["Copier l'IP", "Copy IP"],
  "action.copy.mac": ["Copier la MAC", "Copy MAC"],
  "action.rescanning": ["Analyse en cours…", "Analysing…"],
  "action.rescanned": ["Analyse terminée", "Analysis complete"],
  "action.close": ["Fermer", "Close"],
  "action.cancel": ["Annuler", "Cancel"],
  "action.open": ["Ouvrir", "Open"],
  "action.delete": ["Supprimer", "Delete"],
  "action.ssh.user": ["Utilisateur SSH", "SSH user"],
  "action.launched": ["Lancé", "Launched"],
  "ping.title": ["Ping {ip}", "Ping {ip}"],
  "ping.sent": ["Envoyés", "Sent"],
  "ping.lost": ["Perdus", "Lost"],
  "ping.avg": ["Moyenne", "Average"],
  "ping.minmax": ["Min / max", "Min / max"],
  "ping.timeout": ["Délai dépassé", "Timed out"],
  "trace.title": ["Traceroute vers {ip}", "Traceroute to {ip}"],
  "trace.running": ["Recherche du chemin…", "Tracing route…"],
  "trace.hop": ["Saut", "Hop"],

  // Services
  "svc.port": ["Port", "Port"],
  "svc.service": ["Service", "Service"],
  "svc.product": ["Produit", "Product"],
  "svc.info": ["Détails", "Details"],

  // TLS
  "tls.grade": ["Note", "Grade"],
  "tls.subject": ["Sujet", "Subject"],
  "tls.issuer": ["Émetteur", "Issuer"],
  "tls.validity": ["Validité", "Validity"],
  "tls.sans": ["Noms couverts", "Covered names"],
  "tls.key": ["Clé", "Key"],
  "tls.signature": ["Signature", "Signature"],
  "tls.fingerprint": ["Empreinte SHA-256", "SHA-256 fingerprint"],
  "tls.protocols": ["Protocoles", "Protocols"],
  "tls.negotiated": ["Négocié", "Negotiated"],
  "tls.weak": ["Suites faibles acceptées", "Weak suites accepted"],
  "tls.issues": ["Constats", "Findings"],
  "tls.noissue": ["Aucun problème relevé", "No issue found"],
  "tls.trust": ["Confiance", "Trust"],
  "tls.trusted": ["Chaîne reconnue", "Trusted chain"],
  "tls.untrusted": ["Non reconnue par ce poste", "Not trusted by this PC"],
  "tls.days.left": ["{n} j restants", "{n} d left"],
  "tls.days.expired": ["expiré depuis {n} j", "expired {n} d ago"],
  "tls.deep": ["Audit approfondi", "Deep audit"],
  "tls.deep.running": ["Audit en cours…", "Auditing…"],
  "tls.notdeep": ["Versions non testées une à une. Lancez un audit approfondi.", "Versions not tested individually. Run a deep audit."],
  "tls.host": ["Hôte", "Host"],
  "tls.expires": ["Expiration", "Expires"],
  "tls.empty.title": ["Aucun certificat relevé", "No certificate recorded"],
  "tls.empty.body": ["Les certificats des services SSL/TLS trouvés pendant un scan apparaissent ici, triés par urgence.", "Certificates of the SSL/TLS services found during a scan appear here, most urgent first."],
  "tls.summary": ["{n} certificats · {c} critiques · {w} avertissements", "{n} certificates · {c} critical · {w} warnings"],
  "issue.cert_expired": ["Certificat expiré", "Certificate expired"],
  "issue.cert_expiring_soon": ["Certificat bientôt expiré", "Certificate expiring soon"],
  "issue.cert_not_yet_valid": ["Certificat pas encore valide", "Certificate not yet valid"],
  "issue.self_signed": ["Certificat auto-signé", "Self-signed certificate"],
  "issue.untrusted_chain": ["Autorité de certification non reconnue", "Unrecognised certificate authority"],
  "issue.hostname_mismatch": ["Le nom ne correspond pas au certificat", "Name does not match the certificate"],
  "issue.weak_signature": ["Algorithme de signature faible", "Weak signature algorithm"],
  "issue.weak_key": ["Clé trop courte", "Key too short"],
  "issue.ssl2_enabled": ["SSL 2.0 accepté", "SSL 2.0 accepted"],
  "issue.ssl3_enabled": ["SSL 3.0 accepté", "SSL 3.0 accepted"],
  "issue.tls10_enabled": ["TLS 1.0 accepté", "TLS 1.0 accepted"],
  "issue.tls11_enabled": ["TLS 1.1 accepté", "TLS 1.1 accepted"],
  "issue.no_tls12": ["TLS 1.2 non pris en charge", "TLS 1.2 not supported"],
  "issue.no_tls13": ["TLS 1.3 non pris en charge", "TLS 1.3 not supported"],
  "issue.weak_cipher": ["Suite de chiffrement faible", "Weak cipher suite"],
  "issue.long_validity": ["Durée de validité très longue", "Very long validity period"],
  "issue.no_san": ["Certificat sans extension SAN (nom dans le CN seulement)", "Certificate without SAN extension (name in CN only)"],
  "issue.insecure_cipher": ["Suite de chiffrement non sûre acceptée", "Insecure cipher suite accepted"],
  "issue.legacy_cipher": ["Suites CBC anciennes acceptées", "Legacy CBC suites accepted"],
  "issue.no_forward_secrecy": ["Pas de confidentialité persistante (échange de clé RSA)", "No forward secrecy (RSA key exchange)"],
  "trust.self_signed": ["certificat auto-signé", "self-signed certificate"],
  "trust.unknown_authority": ["autorité inconnue de ce poste", "authority unknown to this PC"],
  "trust.expired": ["certificat expiré", "certificate expired"],
  "trust.not_yet_valid": ["certificat pas encore valide", "certificate not yet valid"],
  "trust.weak_signature": ["signature trop faible", "signature too weak"],
  "trust.no_system_roots": ["magasin de certificats du système illisible", "system certificate store unreadable"],
  "trust.invalid": ["chaîne invalide", "invalid chain"],
  "tlserr.connect_failed": ["Connexion impossible", "Connection failed"],
  "tlserr.starttls_failed": ["Le serveur refuse STARTTLS", "Server refuses STARTTLS"],
  "tlserr.handshake_failed": ["Négociation TLS impossible", "TLS handshake failed"],
  "tlserr.no_certificate": ["Aucun certificat présenté", "No certificate presented"],
  "tlserr.bad_certificate": ["Certificat illisible", "Unreadable certificate"],

  // SNMP
  "snmp.system": ["Système", "System"],
  "snmp.descr": ["Description", "Description"],
  "snmp.location": ["Emplacement", "Location"],
  "snmp.contact": ["Contact", "Contact"],
  "snmp.uptime": ["En service depuis", "Uptime"],
  "snmp.credential": ["Accès", "Access"],
  "snmp.interfaces": ["Interfaces", "Interfaces"],
  "snmp.interfaces.count": ["{up} actives sur {n}", "{up} up of {n}"],
  "snmp.if.name": ["Interface", "Interface"],
  "snmp.if.speed": ["Débit", "Speed"],
  "snmp.if.in": ["Reçu", "In"],
  "snmp.if.out": ["Émis", "Out"],
  "snmp.supplies": ["Consommables", "Supplies"],
  "snmp.pages": ["{n} pages imprimées", "{n} pages printed"],
  "printer.idle": ["Prête", "Ready"],
  "printer.printing": ["Impression en cours", "Printing"],
  "printer.warmup": ["Préchauffage", "Warming up"],
  "printer.down": ["En panne", "Down"],
  "printer.warning": ["Avertissement", "Warning"],
  "printer.other": ["État particulier", "Other state"],
  "printer.unknown": ["État inconnu", "Unknown state"],
  "printer.low paper": ["Papier presque épuisé", "Paper low"],
  "printer.no paper": ["Plus de papier", "Out of paper"],
  "printer.low toner": ["Toner presque épuisé", "Toner low"],
  "printer.no toner": ["Plus de toner", "Out of toner"],
  "printer.door open": ["Capot ouvert", "Door open"],
  "printer.jammed": ["Bourrage papier", "Paper jam"],
  "printer.offline": ["Hors ligne", "Offline"],
  "printer.service requested": ["Intervention demandée", "Service requested"],
  "printer.input tray missing": ["Bac d'alimentation absent", "Input tray missing"],
  "printer.output tray missing": ["Bac de sortie absent", "Output tray missing"],
  "printer.marker supply missing": ["Cartouche absente", "Supply missing"],
  "printer.output near full": ["Bac de sortie presque plein", "Output tray nearly full"],
  "printer.output full": ["Bac de sortie plein", "Output tray full"],
  "printer.input tray empty": ["Bac d'alimentation vide", "Input tray empty"],
  "printer.overdue preventive maintenance": ["Maintenance préventive dépassée", "Preventive maintenance overdue"],
  "ups.normal": ["Batterie normale", "Battery normal"],
  "ups.low": ["Batterie faible", "Battery low"],
  "ups.depleted": ["Batterie épuisée", "Battery depleted"],
  "ups.unknown": ["État inconnu", "Unknown"],
  "snmp.ups": ["Onduleur", "UPS"],
  "snmp.ups.charge": ["Charge batterie", "Battery charge"],
  "snmp.ups.runtime": ["Autonomie", "Runtime"],
  "snmp.ups.load": ["Charge", "Load"],
  "snmp.ups.onbattery": ["Sur batterie", "On battery"],
  "snmp.neighbors": ["Voisins LLDP / CDP", "LLDP / CDP neighbours"],
  "snmp.host": ["Ressources", "Resources"],
  "snmp.showall": ["Tout afficher ({n})", "Show all ({n})"],

  // Annonces
  "disc.mdns": ["Services Bonjour / mDNS", "Bonjour / mDNS services"],
  "disc.upnp": ["UPnP", "UPnP"],
  "disc.netbios": ["NetBIOS", "NetBIOS"],
  "disc.wsd": ["WS-Discovery", "WS-Discovery"],
  "disc.vendor": ["Protocoles constructeur", "Vendor protocols"],
  "disc.workgroup": ["Groupe / domaine", "Workgroup / domain"],
  "disc.dc": ["Contrôleur de domaine", "Domain controller"],
  "disc.fileserver": ["Serveur de fichiers", "File server"],

  // Topologie
  "topo.empty.title": ["Pas encore de topologie", "No topology yet"],
  "topo.empty.body": [
    "La topologie se construit en lisant en SNMP les tables des switches et des routeurs (table de commutation, LLDP, CDP). Activez SNMP sur vos équipements, renseignez la communauté dans les réglages, puis lancez un scan Standard.",
    "Topology is built by reading switch and router tables over SNMP (forwarding table, LLDP, CDP). Enable SNMP on your equipment, set the community in settings, then run a Standard scan.",
  ],
  "topo.ports": ["{n} ports", "{n} ports"],
  "topo.ports.one": ["1 port", "1 port"],
  "topo.attached": ["{n} appareils rattachés", "{n} devices attached"],
  "topo.attached.one": ["1 appareil rattaché", "1 device attached"],
  "topo.port": ["Port", "Port"],
  "topo.device": ["Appareil", "Device"],
  "topo.link": ["Liaison", "Link"],
  "topo.vlan": ["VLAN", "VLAN"],
  "topo.unplaced": ["Emplacement inconnu", "Location unknown"],
  "topo.unplaced.hint": ["Appareils vus sur le réseau mais sur aucun port lu en SNMP (Wi-Fi, switch non géré…).", "Devices seen on the network but on no port read over SNMP (Wi-Fi, unmanaged switch…)."],
  "topo.neighbor": ["Voisin", "Neighbour"],

  // Flux
  "feed.title": ["Flux de découverte", "Discovery feed"],
  "feed.listen": ["Écoute en direct", "Live listening"],
  "feed.listen.hint": ["Écoute en continu les annonces multicast et broadcast, hors scan.", "Continuously listens to multicast and broadcast announcements, outside scans."],
  "feed.empty.title": ["Rien d'entendu pour l'instant", "Nothing heard yet"],
  "feed.empty.body": ["Lancez un scan ou activez l'écoute en direct : chaque annonce captée (mDNS, SSDP, MNDP, NetBIOS…) s'affiche ici.", "Run a scan or enable live listening: every announcement heard (mDNS, SSDP, MNDP, NetBIOS…) shows up here."],
  "feed.time": ["Heure", "Time"],
  "feed.protocol": ["Protocole", "Protocol"],
  "feed.source": ["Source", "Source"],
  "feed.message": ["Annonce", "Announcement"],
  "feed.protocols": ["Protocoles pris en charge", "Supported protocols"],
  "feed.needscapture": ["Nécessite Npcap", "Requires Npcap"],
  "feed.count": ["{n} annonces", "{n} announcements"],
  "feed.count.one": ["{n} annonce", "{n} announcement"],
  "feed.clear": ["Vider", "Clear"],

  // Historique
  "hist.empty.title": ["Aucun scan enregistré", "No saved scan"],
  "hist.empty.body": ["Chaque scan terminé est conservé ici pour être rouvert ou comparé.", "Every completed scan is kept here to reopen or compare."],
  "hist.date": ["Date", "Date"],
  "hist.targets": ["Cibles", "Targets"],
  "hist.devices": ["Appareils", "Devices"],
  "hist.duration": ["Durée", "Duration"],
  "hist.changes": ["Changements", "Changes"],
  "hist.compare": ["Comparer", "Compare"],
  "hist.compare.hint": ["Cochez deux scans pour les comparer.", "Tick two scans to compare them."],
  "hist.added": ["Apparus", "Added"],
  "hist.removed": ["Disparus", "Removed"],
  "hist.changed": ["Modifiés", "Changed"],
  "hist.same": ["{n} inchangés", "{n} unchanged"],
  "hist.same.one": ["{n} inchangé", "{n} unchanged"],
  "hist.nochange": ["Aucune différence entre ces deux scans.", "No difference between these two scans."],
  "hist.opened": ["Scan du {d} affiché", "Showing scan from {d}"],
  "hist.monitor": ["Surveillance", "Monitoring"],
  "hist.back": ["Retour à la liste", "Back to list"],

  // Surveillance
  "mon.title": ["Surveillance continue", "Continuous monitoring"],
  "mon.intro": ["Lanterne rescanne le réseau à intervalle régulier et vous prévient quand un appareil apparaît, disparaît ou change. La surveillance fonctionne tant que l'application est ouverte.", "Lanterne rescans the network at a regular interval and tells you when a device appears, disappears or changes. Monitoring runs while the application is open."],
  "mon.targets": ["Plage surveillée", "Monitored range"],
  "mon.interval": ["Intervalle", "Interval"],
  "mon.minutes": ["{n} min", "{n} min"],
  "mon.notify": ["Notifier quand", "Notify when"],
  "mon.notify.new": ["un nouvel appareil apparaît", "a new device appears"],
  "mon.notify.gone": ["un appareil disparaît ou revient", "a device goes offline or comes back"],
  "mon.notify.changed": ["un appareil change (IP, nom)", "a device changes (IP, name)"],
  "mon.start": ["Démarrer la surveillance", "Start monitoring"],
  "mon.stop": ["Arrêter la surveillance", "Stop monitoring"],
  "mon.running": ["Active", "Running"],
  "mon.stopped": ["Arrêtée", "Stopped"],
  "mon.lastrun": ["Dernier passage", "Last pass"],
  "mon.nextrun": ["Prochain passage", "Next pass"],
  "mon.runs": ["Passages", "Passes"],
  "mon.events": ["Événements", "Events"],
  "mon.noevents": ["Aucun événement pour l'instant.", "No events yet."],
  "mon.err.away": [
    "Ce PC n'est plus connecté au réseau surveillé : la surveillance reprendra à son retour.",
    "This PC is no longer connected to the monitored network: monitoring will resume when it is back.",
  ],
  "mon.err.othernet": [
    "Ce PC est sur un autre réseau qui utilise les mêmes adresses (un autre routeur répond). Rien n'est signalé. Si le routeur a été remplacé, arrêtez puis relancez la surveillance.",
    "This PC is on another network that uses the same addresses (a different router answers). Nothing is reported. If the router was replaced, stop and restart monitoring.",
  ],
  "mon.err.silent": [
    "Plus aucun appareil ne répond : la connexion de ce PC est sans doute en cause. Rien n'est signalé.",
    "No device answers any more: this PC's connection is probably the cause. Nothing is reported.",
  ],
  "mon.ev.new": ["Nouvel appareil", "New device"],
  "mon.ev.gone": ["Hors ligne", "Went offline"],
  "mon.ev.back": ["De retour", "Back online"],
  "mon.ev.changed": ["Modifié", "Changed"],

  // Réglages
  "set.general": ["Général", "General"],
  "set.language": ["Langue", "Language"],
  "set.language.auto": ["Automatique (langue de Windows)", "Automatic (Windows language)"],
  "set.theme": ["Thème", "Theme"],
  "set.theme.auto": ["Automatique (thème de Windows)", "Automatic (Windows theme)"],
  "set.theme.light": ["Clair", "Light"],
  "set.theme.dark": ["Sombre", "Dark"],
  "set.scan": ["Scan", "Scan"],
  "set.profile": ["Profil par défaut", "Default profile"],
  "set.customports": ["Ports supplémentaires", "Extra ports"],
  "set.customports.hint": ["Ajoutés à tous les profils. Exemple : 8000-8100, 9443", "Added to every profile. Example: 8000-8100, 9443"],
  "set.pingtimeout": ["Délai du ping (ms)", "Ping timeout (ms)"],
  "set.connecttimeout": ["Délai de connexion TCP (ms)", "TCP connect timeout (ms)"],
  "set.concurrency": ["Appareils analysés en parallèle", "Devices analysed in parallel"],
  "set.discovery": ["Découverte", "Discovery"],
  "set.discovery.enabled": ["Protocoles de découverte (mDNS, SSDP, MNDP…)", "Discovery protocols (mDNS, SSDP, MNDP…)"],
  "set.discovery.duration": ["Durée d'écoute pendant un scan (s)", "Listening time during a scan (s)"],
  "set.discovery.capture": ["Écoute LLDP / CDP directe quand Npcap est installé", "Direct LLDP / CDP listening when Npcap is installed"],
  "set.snmp": ["SNMP", "SNMP"],
  "set.snmp.enabled": ["Interroger les agents SNMP", "Query SNMP agents"],
  "set.snmp.communities": ["Communautés v1 / v2c", "v1 / v2c communities"],
  "set.snmp.communities.hint": ["Essayées dans l'ordre. Entrée pour ajouter.", "Tried in order. Press Enter to add."],
  "set.snmp.v3": ["Identifiants SNMPv3", "SNMPv3 credentials"],
  "set.snmp.v3.add": ["Ajouter un identifiant v3", "Add v3 credential"],
  "set.snmp.v3.user": ["Utilisateur", "User"],
  "set.snmp.v3.auth": ["Authentification", "Authentication"],
  "set.snmp.v3.priv": ["Chiffrement", "Privacy"],
  "set.snmp.v3.pass": ["Mot de passe", "Password"],
  "set.snmp.v3.none": ["Aucune", "None"],
  "set.snmp.port": ["Port", "Port"],
  "set.snmp.timeout": ["Délai (ms)", "Timeout (ms)"],
  "set.snmp.topology": ["Lire la topologie (ARP, table de commutation, LLDP, CDP)", "Read topology (ARP, forwarding table, LLDP, CDP)"],
  "set.snmp.storage": ["Les mots de passe SNMPv3 sont chiffrés par Windows (DPAPI) ; les communautés sont enregistrées en clair dans votre dossier utilisateur.", "SNMPv3 passwords are encrypted by Windows (DPAPI); communities are stored in plain text in your user folder."],
  "set.secrets.unsaved": ["Windows ne peut pas chiffrer les mots de passe dans cette session : ils ne sont pas enregistrés et devront être saisis de nouveau au prochain lancement.", "Windows cannot encrypt passwords in this session: they are not saved and will have to be entered again next time."],
  "set.secrets.unreadable": ["Un mot de passe enregistré n'a pas pu être relu par Windows. Il est conservé tel quel ; saisissez-le de nouveau pour le remplacer.", "A saved password could not be read back by Windows. It is kept as it is; enter it again to replace it."],
  "set.data.problem.title": ["Fichier de données illisible", "Unreadable data file"],
  "set.data.problem.restored": [
    "« {file} » était illisible : sa version précédente a été reprise. L'original est gardé dans le dossier de données, sous « {file}.corrompu ».",
    "“{file}” was unreadable: its previous version was restored. The original is kept in the data folder as “{file}.corrompu”.",
  ],
  "set.data.problem.lost": [
    "« {file} » était illisible et repart de zéro. L'original est gardé dans le dossier de données, sous « {file}.corrompu ».",
    "“{file}” was unreadable and starts again from scratch. The original is kept in the data folder as “{file}.corrompu”.",
  ],
  "set.snmp.storage.plain": ["Les identifiants sont enregistrés en clair dans votre dossier utilisateur.", "Credentials are stored in plain text in your user folder."],
  "set.tls": ["SSL / TLS", "SSL / TLS"],
  "set.tls.enabled": ["Auditer les services SSL/TLS trouvés", "Audit the SSL/TLS services found"],
  "set.tls.deep": ["Toujours tester chaque version et les suites faibles (plus lent)", "Always test each version and weak suites (slower)"],
  "set.tls.expiry": ["Alerter si un certificat expire dans moins de (jours)", "Warn when a certificate expires within (days)"],
  "set.tools": ["Outils facultatifs", "Optional tools"],
  "set.nmap.get": ["Télécharger Nmap", "Download Nmap"],
  "set.capture.get": ["Télécharger Npcap", "Download Npcap"],
  "set.tools.recheck": ["Vérifier à nouveau", "Check again"],
  "set.tools.hint": [
    "Les boutons ouvrent la page officielle de chaque outil : Lanterne n'installe rien lui-même. L'installeur de Nmap propose aussi Npcap. Npcap est gratuit jusqu'à 5 postes. L'installation faite, cliquez sur « Vérifier à nouveau » : inutile de relancer Lanterne.",
    "The buttons open each tool's official page: Lanterne installs nothing itself. The Nmap installer also offers Npcap. Npcap is free for up to 5 computers. Once installed, click “Check again”: no need to restart Lanterne.",
  ],
  "set.tools.status": ["Nmap : {nmap} · Npcap : {npcap}", "Nmap: {nmap} · Npcap: {npcap}"],
  "set.tools.yes": ["détecté", "detected"],
  "set.tools.no": ["non détecté", "not detected"],
  "set.tools.blocked": ["présent, mais inutilisable", "present, but unusable"],
  "set.nmap.enabled": ["Utiliser Nmap pour l'analyse approfondie", "Use Nmap for deep analysis"],
  "set.nmap.path": ["Chemin de nmap.exe (vide = détection automatique)", "Path to nmap.exe (empty = auto-detect)"],
  "set.nmap.found": ["Nmap {v} détecté", "Nmap {v} detected"],
  "set.nmap.missing": ["Nmap non installé : l'analyse approfondie s'en passe.", "Nmap not installed: deep analysis works without it."],
  "set.capture.found": ["Npcap détecté : écoute LLDP / CDP disponible", "Npcap detected: LLDP / CDP listening available"],
  "set.capture.missing": ["Npcap non installé : LLDP et CDP sont lus en SNMP sur les switches.", "Npcap not installed: LLDP and CDP are read over SNMP on switches."],
  "set.capture.adminonly": [
    "Npcap est réservé aux administrateurs (option choisie à son installation) : lancez Lanterne en tant qu'administrateur pour écouter LLDP et CDP. En attendant, ils sont lus en SNMP sur les switches.",
    "Npcap is restricted to administrators (an option chosen when it was installed): run Lanterne as administrator to listen for LLDP and CDP. Meanwhile they are read over SNMP on switches.",
  ],
  "set.capture.broken": ["Npcap est installé mais inutilisable : {detail}", "Npcap is installed but unusable: {detail}"],
  "set.capture.failing": ["Npcap détecté, mais l'écoute ne fonctionne pas : {detail}", "Npcap detected, but listening does not work: {detail}"],
  "set.data": ["Données", "Data"],
  "set.history.keep": ["Scans conservés dans l'historique", "Scans kept in history"],
  "set.data.dir": ["Dossier des données", "Data folder"],
  "set.demo": ["Afficher le réseau de démonstration", "Show the demo network"],
  "set.reset": ["Réinitialiser toutes les données…", "Reset all data…"],
  "set.reset.hint": [
    "Efface tout ce que Lanterne a enregistré sur ce poste et repart comme au premier lancement.",
    "Erases everything Lanterne has saved on this computer and starts over as on first launch.",
  ],
  "set.reset.title": ["Réinitialiser toutes les données ?", "Reset all data?"],
  "set.reset.body": ["Seront effacés définitivement :", "The following will be permanently erased:"],
  "set.reset.item.settings": [
    "les réglages, y compris les comptes et mots de passe enregistrés (partages, SNMP) ;",
    "settings, including saved accounts and passwords (shares, SNMP);",
  ],
  "set.reset.item.devices": [
    "les appareils connus : les noms, notes et types que vous leur avez donnés, leur date de première apparition ;",
    "known devices: the names, notes and types you gave them, their first-seen dates;",
  ],
  "set.reset.item.history": ["l'historique des scans ;", "scan history;"],
  "set.reset.item.kb": ["les règles apprises de vos corrections ;", "rules learned from your corrections;"],
  "set.reset.item.logs": ["les journaux d'erreurs et le dernier diagnostic.", "error logs and the last diagnostic."],
  "set.reset.note": [
    "Le scan, la surveillance et l'écoute en cours seront arrêtés. Les fichiers que vous avez exportés ne sont pas touchés. Cette opération ne peut pas être annulée.",
    "Any running scan, monitoring and listening will be stopped. Files you exported are not touched. This cannot be undone.",
  ],
  "set.reset.confirm": ["Tout effacer", "Erase everything"],
  "set.reset.failed": [
    "Tout n'a pas pu être effacé. Fermez Lanterne puis supprimez le dossier des données pour finir.",
    "Not everything could be erased. Close Lanterne, then delete the data folder to finish.",
  ],
  "set.saved": ["Réglages enregistrés", "Settings saved"],
  "crash.title": ["Lanterne s'est arrêté brutalement la dernière fois.", "Lanterne stopped abruptly last time."],
  "crash.body": [
    "Copiez le résumé pour le transmettre, ou enregistrez le rapport complet dans un fichier.",
    "Copy the summary to pass it on, or save the full report to a file.",
  ],
  "crash.copy": ["Copier le résumé", "Copy summary"],
  "crash.save": ["Enregistrer le rapport complet", "Save full report"],
  "crash.saved": ["Rapport enregistré", "Report saved"],
  "crash.dismiss": ["Ignorer", "Dismiss"],
  "diag.errors": ["{n} erreurs internes rattrapées depuis le lancement : elles figurent dans le rapport.", "{n} internal errors caught since launch: they are included in the report."],
  "diag.errors.one": ["Une erreur interne rattrapée depuis le lancement : elle figure dans le rapport.", "One internal error caught since launch: it is included in the report."],
  "set.diag": ["Diagnostic", "Diagnostics"],
  "set.kb": ["Base de connaissances", "Knowledge base"],
  "kb.intro": [
    "Ce qui permet de reconnaître un appareil à partir de son constructeur, de son nom ou de ses services. Elle s'enrichit de vos corrections.",
    "What lets Lanterne recognise a device from its vendor, its name or its services. It grows with your corrections.",
  ],
  "kb.vendors": ["Constructeurs classés", "Classified vendors"],
  "kb.rules": ["Règles croisées", "Combined rules"],
  "kb.recog": ["Empreintes de services", "Service fingerprints"],
  "kb.sources": ["Sources", "Sources"],
  "kb.learned": ["Apprises de vos corrections", "Learned from your corrections"],
  "kb.learned.none": [
    "Aucune pour l'instant. Corrigez le type d'un appareil dans sa fiche, puis choisissez d'appliquer ce type à tout son constructeur ou à tout son modèle.",
    "None yet. Correct a device's type in its panel, then choose to apply that type to its whole vendor or model.",
  ],
  "kb.scope.vendor": ["Constructeur", "Vendor"],
  "kb.scope.model": ["Modèle", "Model"],
  "kb.forget": ["Supprimer cette règle", "Remove this rule"],
  "learn.intro": ["Appliquer aussi ce type à", "Also apply this type to"],
  "learn.vendor": ["tous les appareils {v}", "every {v} device"],
  "learn.model": ["tous les « {m} »", "every “{m}”"],
  "learn.done": ["Règle retenue", "Rule saved"],
  "fp.copy": ["Copier l'empreinte anonymisée", "Copy anonymised fingerprint"],
  "fp.hint": [
    "Fiche technique de l'appareil, sans adresse IP, adresse MAC complète, numéro de série ni nom personnel. À joindre pour proposer cet appareil à la base de connaissances.",
    "Technical sheet of the device, without IP address, full MAC address, serial number or personal name. Attach it to suggest this device for the knowledge base.",
  ],
  "fp.copied": ["Empreinte copiée", "Fingerprint copied"],
  "diag.intro": [
    "Vérifie sur ce poste chaque mécanisme dont le scan dépend : ARP, ping, sondes TCP et UDP, protocoles d'annonce, capture, chiffrement, session Windows, notifications. Rien n'est modifié. Le rapport ne contient ni nom de poste, ni nom de compte, ni adresse IP publique, et les adresses MAC y sont réduites au préfixe constructeur.",
    "Checks every mechanism scanning relies on, on this PC: ARP, ping, TCP and UDP probes, announcement protocols, capture, encryption, Windows session, notifications. Nothing is changed. The report contains no computer name, account name or public IP address, and MAC addresses are cut down to the vendor prefix.",
  ],
  "diag.run": ["Lancer le diagnostic", "Run diagnostics"],
  "diag.again": ["Relancer", "Run again"],
  "diag.running": ["Diagnostic en cours…", "Running diagnostics…"],
  "diag.save": ["Enregistrer le rapport", "Save report"],
  "diag.copy": ["Copier le rapport", "Copy report"],
  "diag.summary": ["{ok} OK · {warn} à vérifier · {fail} en échec", "{ok} OK · {warn} to check · {fail} failed"],
  "diag.detail.lang": ["", "Details are written in French: the report is meant for the developers."],
  "diag.c.system": ["Système", "System"],
  "diag.c.network": ["Interfaces réseau", "Network interfaces"],
  "diag.c.storage": ["Dossier de données", "Data folder"],
  "diag.c.secrets": ["Chiffrement des mots de passe", "Password encryption"],
  "diag.c.icmp": ["Ping (ICMP)", "Ping (ICMP)"],
  "diag.c.arp": ["ARP", "ARP"],
  "diag.c.neighbors": ["Table de voisinage", "Neighbour table"],
  "diag.c.tcp": ["Sondes TCP", "TCP probes"],
  "diag.c.udp": ["Sockets UDP", "UDP sockets"],
  "diag.c.sweep": ["Détection des hôtes", "Host discovery"],
  "diag.c.announce": ["Protocoles d'annonce", "Announcement protocols"],
  "diag.c.capture": ["Capture (Npcap)", "Capture (Npcap)"],
  "diag.c.gateway": ["Passerelle", "Gateway"],
  "diag.c.shares": ["Partages par la session", "Shares through the session"],
  "diag.c.nmap": ["Nmap", "Nmap"],
  "diag.c.notify": ["Notifications", "Notifications"],
  "set.about": ["À propos", "About"],
  "set.about.body": ["Lanterne {v} · {n} préfixes constructeur · {p} protocoles de découverte · logiciel libre sous licence MIT", "Lanterne {v} · {n} vendor prefixes · {p} discovery protocols · free software under the MIT licence"],
  "set.on": ["Activé", "On"],
  "set.off": ["Désactivé", "Off"],

  // Divers
  // Précisions relevées sur les services
  "extra.ntlm.computer": ["Nom NetBIOS", "NetBIOS name"],
  "extra.ntlm.domain": ["Domaine", "Domain"],
  "extra.ntlm.dnsComputer": ["Nom DNS", "DNS name"],
  "extra.ntlm.dnsDomain": ["Domaine DNS", "DNS domain"],
  "extra.ntlm.dnsTree": ["Forêt", "Forest"],
  "extra.ntlm.target": ["Cible", "Target"],
  "extra.ntlm.osBuild": ["Build", "Build"],
  "extra.ntlm.osName": ["Windows", "Windows"],
  "extra.smb.dialect": ["SMB", "SMB"],
  "extra.smb.signing": ["Signature SMB", "SMB signing"],
  "extra.smb.v1": ["SMB 1", "SMB 1"],
  "extra.smb.nativeOs": ["Système", "System"],
  "extra.smb.nativeLanMan": ["LAN Manager", "LAN Manager"],
  "extra.smb.os": ["Système", "System"],
  "extra.rdp.security": ["Sécurité RDP", "RDP security"],
  "extra.rdp.nla": ["NLA", "NLA"],
  "extra.rdp.nlaRequired": ["NLA exigée", "NLA required"],
  "extra.rdp.negFailure": ["Refus RDP", "RDP refusal"],
  "extra.tls.cn": ["Certificat", "Certificate"],
  "extra.starttls": ["STARTTLS", "STARTTLS"],
  "extra.ssh.protocol": ["Protocole", "Protocol"],
  "extra.ssh.software": ["Logiciel", "Software"],
  "extra.ssh.distro": ["Distribution", "Distribution"],
  "extra.ssh.hostkey": ["Clé d'hôte", "Host key"],
  "extra.smtp.host": ["Hôte SMTP", "SMTP host"],
  "extra.rtsp.methods": ["Méthodes", "Methods"],
  "extra.rtsp.server": ["Serveur", "Server"],
  "extra.pjl.id": ["PJL", "PJL"],
  "extra.ipp.makeModel": ["Modèle", "Model"],
  "extra.ipp.name": ["Nom", "Name"],
  "extra.ipp.info": ["Description", "Description"],
  "extra.ipp.location": ["Emplacement", "Location"],
  "extra.ipp.deviceId": ["Identifiant", "Device ID"],
  "extra.ldap.defaultNamingContext": ["Contexte", "Naming context"],
  "extra.ldap.domain": ["Domaine", "Domain"],
  "extra.ldap.forest": ["Forêt", "Forest"],
  "extra.ldap.dnsHostName": ["Nom DNS", "DNS name"],
  "extra.ldap.vendor": ["Éditeur", "Vendor"],
  "extra.ldap.domainFunctionality": ["Niveau fonctionnel", "Functional level"],
  "extra.ldap.dc": ["Contrôleur de domaine", "Domain controller"],
  "extra.mssql.encryption": ["Chiffrement", "Encryption"],
  "extra.mqtt.auth": ["Authentification", "Authentication"],
  "extra.mqtt.returnCode": ["Code retour", "Return code"],
  "extra.dns.version": ["Version", "Version"],
  "extra.afp.server": ["Serveur", "Server"],
  "extra.afp.machine": ["Machine", "Machine"],
  "extra.sip.agent": ["Agent", "Agent"],
  "extra.redis.auth": ["Authentification", "Authentication"],
  "extra.nmap.extrainfo": ["Nmap", "Nmap"],
  "extra.nmap.ostype": ["Système (Nmap)", "System (Nmap)"],
  "extra.nmap.devicetype": ["Type (Nmap)", "Type (Nmap)"],
  "extra.nmap.hostname": ["Nom (Nmap)", "Name (Nmap)"],
  "extra.nmap.cpe": ["CPE", "CPE"],
  "extraval.required": ["exigée", "required"],
  "extraval.enabled": ["activée", "enabled"],
  "extraval.disabled": ["désactivée", "disabled"],
  "extraval.supported": ["acceptée", "supported"],
  "extraval.true": ["oui", "yes"],
  "extraval.false": ["non", "no"],
  "extraval.none": ["aucune", "none"],

  // Partages
  "shares.summary": ["{n} partages sur {h} appareils", "{n} shares on {h} devices"],
  "shares.summary.one": ["1 partage sur {h} appareil", "1 share on {h} device"],
  "shares.empty.title": ["Aucun partage relevé", "No shares found"],
  "shares.empty.body": ["Les partages Windows (SMB), les volumes Mac (AFP) et les disques Time Machine sont listés pendant un scan standard ou approfondi.", "Windows shares (SMB), Mac volumes (AFP) and Time Machine disks are listed during a standard or deep scan."],
  "shares.search": ["Rechercher : partage, appareil, remarque…", "Search: share, device, comment…"],
  "shares.col.share": ["Partage", "Share"],
  "shares.col.host": ["Appareil", "Device"],
  "shares.col.kind": ["Nature", "Kind"],
  "shares.col.comment": ["Remarque", "Comment"],
  "shares.col.access": ["Accès", "Access"],
  "shares.col.via": ["Liste obtenue par", "Listed via"],
  "shares.filter.open": ["Sans mot de passe", "No password"],
  "shares.filter.disks": ["Dossiers", "Folders"],
  "shares.filter.printers": ["Imprimantes", "Printers"],
  "shares.admin": ["Partages administratifs", "Administrative shares"],
  "shares.nomatch": ["Aucun partage ne correspond aux filtres.", "No share matches the filters."],
  "share.kind.disk": ["Dossier", "Folder"],
  "share.kind.printer": ["Imprimante", "Printer"],
  "share.kind.ipc": ["Canal IPC", "IPC channel"],
  "share.kind.device": ["Périphérique", "Device"],
  "share.kind.timemachine": ["Time Machine", "Time Machine"],
  "share.proto.smb": ["SMB", "SMB"],
  "share.proto.afp": ["AFP", "AFP"],
  "share.proto.adisk": ["Annonce", "Announced"],
  "share.access.read": ["Lisible", "Readable"],
  "share.access.denied": ["Refusé", "Denied"],
  "share.access.untested": ["Non testé", "Not tested"],
  "share.auth.session": ["Session Windows", "Windows session"],
  "share.auth.account": ["Compte des réglages", "Account from settings"],
  "share.auth.guest": ["Invité", "Guest"],
  "share.auth.anonymous": ["Anonyme", "Anonymous"],
  "share.auth.announced": ["Annonce mDNS", "mDNS announcement"],
  "share.via.session": ["Liste obtenue avec votre session Windows", "Listed with your Windows session"],
  "share.via.account": ["Liste obtenue avec le compte des réglages", "Listed with the account from settings"],
  "share.via.guest": ["Liste obtenue avec le compte invité, sans mot de passe", "Listed with the guest account, no password"],
  "share.via.anonymous": ["Liste obtenue sans aucune identité (session anonyme)", "Listed with no identity at all (null session)"],
  "share.via.announced": ["Partages annoncés par l'appareil ; aucune connexion n'a été ouverte", "Shares announced by the device; no connection was opened"],
  "share.open.title": ["Partages ouverts sans mot de passe", "Shares open without a password"],
  "share.open.body": ["N'importe qui sur ce réseau peut lire : {list}.", "Anyone on this network can read: {list}."],
  "share.hidden": ["Administratif", "Administrative"],
  "share.copy": ["Copier le chemin", "Copy path"],
  "share.open": ["Ouvrir dans l'Explorateur", "Open in Explorer"],
  "share.none": ["Aucun partage relevé sur cet appareil.", "No share found on this device."],
  "share.errors": ["Lectures incomplètes", "Incomplete reads"],
  "shareerr.smb1_only": ["le serveur ne parle que SMB 1, protocole obsolète que Lanterne n'utilise pas", "the server only speaks SMB 1, an obsolete protocol Lanterne does not use"],
  "shareerr.access_denied": ["accès refusé", "access denied"],
  "shareerr.logon_failure": ["identifiants refusés", "credentials rejected"],
  "shareerr.timeout": ["pas de réponse dans le délai", "no answer in time"],
  "shareerr.public_address": ["adresse publique : ni la session ni le compte n'ont été présentés", "public address: neither the session nor the account was presented"],
  "shareerr.account_skipped": [
    "le compte des réglages n'a pas été présenté : d'autres appareils venaient de le refuser, et insister pourrait le verrouiller",
    "the account from the settings was not presented: other devices had just rejected it, and insisting could lock it out",
  ],
  "shareerr.login_required": ["un compte est exigé", "an account is required"],
  "shareerr.login_refused": ["connexion refusée", "login refused"],
  "shareerr.error": ["erreur", "error"],
  "share.count": ["{n} partages", "{n} shares"],
  "share.count.one": ["1 partage", "1 share"],
  "share.hiddencount": ["dont {n} administratifs", "{n} of them administrative"],
  "share.hiddencount.one": ["dont 1 administratif", "1 of them administrative"],

  // Passerelle
  "gw.internet": ["Connexion Internet", "Internet connection"],
  "gw.externalip": ["Adresse IP publique", "Public IP address"],
  "gw.status": ["État", "Status"],
  "gwstatus.connected": ["Connectée", "Connected"],
  "gwstatus.disconnected": ["Déconnectée", "Disconnected"],
  "gwstatus.connecting": ["Connexion en cours", "Connecting"],
  "gwstatus.disconnecting": ["Déconnexion en cours", "Disconnecting"],
  "gwstatus.pendingdisconnect": ["Déconnexion demandée", "Disconnect pending"],
  "gwstatus.unconfigured": ["Non configurée", "Not configured"],
  "gwstatus.authenticating": ["Authentification", "Authenticating"],
  "gwlink.up": ["Actif", "Up"],
  "gwlink.down": ["Coupé", "Down"],
  "gwlink.initializing": ["Initialisation", "Initialising"],
  "gwlink.unavailable": ["Indisponible", "Unavailable"],
  "gw.conntype": ["Type de connexion", "Connection type"],
  "gw.access": ["Accès", "Access"],
  "gw.link": ["Lien physique", "Physical link"],
  "gw.uptime": ["Connectée depuis", "Connected for"],
  "gw.lasterror": ["Dernière erreur", "Last error"],
  "gw.nat": ["NAT", "NAT"],
  "gw.nat.on": ["Active", "Enabled"],
  "gw.nat.off": ["Inactive", "Disabled"],
  "gw.rate": ["Débit annoncé", "Advertised rate"],
  "gw.traffic": ["Trafic cumulé", "Total traffic"],
  "gw.dns": ["Serveurs DNS", "DNS servers"],
  "gw.mappings": ["Redirections de ports", "Port forwards"],
  "gw.mappings.none": ["Aucune redirection de port active.", "No active port forward."],
  "gw.mappings.truncated": ["Liste tronquée : le routeur en déclare davantage.", "List truncated: the router reports more."],
  "gw.map.public": ["Port public", "Public port"],
  "gw.map.to": ["Vers", "To"],
  "gw.map.desc": ["Description", "Description"],
  "gw.map.lease": ["Durée", "Lease"],
  "gw.map.permanent": ["Permanente", "Permanent"],
  "gw.map.disabled": ["Désactivée", "Disabled"],
  "gw.map.from": ["Depuis {h} uniquement", "From {h} only"],
  "gw.allows.title": ["Ouverture de ports à la demande activée", "On-demand port opening is enabled"],
  "gw.allows.body": ["Ce routeur accepte les demandes UPnP : n'importe quel appareil ou logiciel du réseau peut y ouvrir un port vers Internet, sans mot de passe.", "This router accepts UPnP requests: any device or program on the network can open a port to the Internet on it, without a password."],
  "gw.firewall": ["Pare-feu IPv6", "IPv6 firewall"],
  "gw.firewall.enabled": ["Pare-feu", "Firewall"],
  "gw.firewall.pinhole": ["Ouvertures entrantes à la demande", "On-demand inbound pinholes"],
  "gw.firewall.allowed": ["Autorisées", "Allowed"],
  "gw.firewall.refused": ["Refusées", "Refused"],
  "gw.natpmp": ["NAT-PMP", "NAT-PMP"],
  "gw.natpmp.body": ["La passerelle répond à NAT-PMP : les appareils du réseau peuvent aussi y ouvrir des ports par ce protocole.", "The gateway answers NAT-PMP: devices on the network can also open ports on it with this protocol."],
  "gw.natpmp.epoch": ["Service actif depuis", "Service running for"],
  "gw.raw": ["Tout ce que le routeur expose", "Everything the router exposes"],
  "gw.raw.hint": ["Valeurs lues telles quelles sur chaque service UPnP. Lanterne ne fait que lire : aucun réglage n'est modifié.", "Values read as-is from each UPnP service. Lanterne only reads: no setting is changed."],
  "gw.raw.values": ["{n} valeurs", "{n} values"],
  "gw.raw.values.one": ["1 valeur", "1 value"],
  "gw.raw.actions": ["Actions exposées", "Exposed actions"],
  "gw.raw.redacted": ["masqué (secret)", "hidden (secret)"],
  "gw.none.title": ["Rien à lire sur cette passerelle", "Nothing to read on this gateway"],
  "gw.none.body": ["Elle n'a répondu ni à UPnP ni à NAT-PMP. Si ces protocoles y sont désactivés, c'est le réglage le plus sûr : aucun appareil du réseau ne peut lui demander d'ouvrir un port. La lecture se fait pendant un scan standard ou approfondi.", "It answered neither UPnP nor NAT-PMP. If these protocols are turned off on it, this is the safest setting: no device on the network can ask it to open a port. The gateway is read during a standard or deep scan."],
  "gw.errors": ["Lectures incomplètes", "Incomplete reads"],
  "gw.exposed": ["Exposé sur Internet", "Exposed to the Internet"],
  "gw.exposed.body": ["redirige des ports publics vers cet appareil :", "forwards public ports to this device:"],
  "gw.readat": ["Relevé le {d}", "Read on {d}"],

  // Réglages : partages et passerelle
  "set.shares": ["Partages de fichiers", "File shares"],
  "set.shares.enabled": ["Lister les partages Windows (SMB) et Mac (AFP)", "List Windows (SMB) and Mac (AFP) shares"],
  "set.shares.enabled.hint": ["Lecture seule : Lanterne n'écrit jamais sur un partage.", "Read-only: Lanterne never writes to a share."],
  "set.shares.session": ["Utiliser ma session Windows", "Use my Windows session"],
  "set.shares.session.hint": ["Comme l'Explorateur : Windows s'identifie avec votre compte auprès des hôtes à adresse privée. À désactiver sur un réseau que vous ne maîtrisez pas.", "Like File Explorer: Windows signs in with your account to hosts on private addresses. Turn off on a network you do not control."],
  "set.shares.session.unavailable": ["Disponible uniquement sous Windows.", "Only available on Windows."],
  "set.shares.guest": ["Essayer l'accès invité et anonyme", "Try guest and anonymous access"],
  "set.shares.guest.hint": ["Révèle les partages ouverts à tout le monde.", "Reveals shares open to everyone."],
  "set.shares.test": ["Vérifier si chaque partage se laisse lire", "Check whether each share can be read"],
  "set.shares.test.hint": ["Liste la racine du partage, sans ouvrir aucun fichier.", "Lists the share root, without opening any file."],
  "set.shares.account": ["Compte à essayer (facultatif)", "Account to try (optional)"],
  "set.shares.domain": ["Domaine", "Domain"],
  "set.shares.user": ["Utilisateur", "User"],
  "set.shares.password": ["Mot de passe", "Password"],
  "set.shares.storage": ["Le mot de passe est chiffré par Windows (DPAPI) : seul votre compte, sur ce poste, peut le relire. Il n'est envoyé qu'aux hôtes à adresse privée.", "The password is encrypted by Windows (DPAPI): only your account, on this computer, can read it back. It is only sent to hosts on private addresses."],
  "set.shares.storage.plain": ["Le mot de passe est enregistré en clair dans votre dossier utilisateur. Il n'est envoyé qu'aux hôtes à adresse privée.", "The password is stored in plain text in your user folder. It is only sent to hosts on private addresses."],
  "set.discovery.gateway": ["Lire les réglages de la passerelle (UPnP IGD, NAT-PMP)", "Read the gateway's settings (UPnP IGD, NAT-PMP)"],
  "set.discovery.gateway.hint": ["Lecture seule : adresse publique, état de la connexion, redirections de ports.", "Read-only: public address, connection status, port forwards."],

  "common.yes": ["Oui", "Yes"],
  "common.no": ["Non", "No"],
  "common.none": ["—", "—"],
  "common.error": ["Une erreur est survenue", "Something went wrong"],
  "common.loading": ["Chargement…", "Loading…"],
  "common.demo": ["Données de démonstration", "Demo data"],
  "time.now": ["à l'instant", "just now"],
  "time.min": ["il y a {n} min", "{n} min ago"],
  "time.hour": ["il y a {n} h", "{n} h ago"],
  "time.day": ["il y a {n} j", "{n} d ago"],
  "time.in.min": ["dans {n} min", "in {n} min"],
  "time.in.sec": ["dans {n} s", "in {n} s"],
};

/** Traduit une clé, avec remplacement des {paramètres}. */
export function t(key: string, params?: Record<string, string | number>): string {
  const e = dict[key];
  let s = e ? e[getState().lang === "en" ? 1 : 0] : key;
  if (params) {
    for (const [k, v] of Object.entries(params)) s = s.replaceAll(`{${k}}`, String(v));
  }
  return s;
}

/** Comme t, avec accord en nombre : la variante "clé.one" sert pour 0 ou 1 en français, 1 en anglais. */
export function tn(key: string, n: number, params?: Record<string, string | number>): string {
  const one = getState().lang === "en" ? n === 1 : n <= 1;
  return t(one && key + ".one" in dict ? key + ".one" : key, { n, ...params });
}

/** Indique si une clé existe (pour les codes venant du moteur). */
export function has(key: string): boolean {
  return key in dict;
}

/** Traduit un code venant du moteur s'il est connu, sinon le rend tel quel. */
export function code(prefix: string, value: string | undefined): string {
  if (!value) return "";
  return has(prefix + "." + value) ? t(prefix + "." + value) : value;
}

export function typeLabel(type: string): string {
  return has("type." + type) ? t("type." + type) : type;
}

/** Traduit un texte « code: détail » venant du moteur (erreurs TLS, raison de défiance). */
export function coded(prefix: string, value: string | undefined): string {
  if (!value) return "";
  const i = value.indexOf(": ");
  const head = i < 0 ? value : value.slice(0, i);
  const tail = i < 0 ? "" : value.slice(i + 2);
  if (!has(prefix + "." + head)) return value;
  return tail ? `${t(prefix + "." + head)} (${tail})` : t(prefix + "." + head);
}

// shareError traduit une erreur de lecture de partages : "smb: access_denied",
// "afp: login_refused", "smb: error: détail".
export function shareError(e: string): string {
  const m = /^(smb|afp): ([a-z0-9_]+)(?:: (.*))?$/.exec(e);
  if (!m) return e;
  const key = "shareerr." + m[2];
  const label = has(key) ? t(key) : m[2].replaceAll("_", " ");
  return `${m[1].toUpperCase()} · ${label}${m[3] ? ` (${m[3]})` : ""}`;
}

export function issueLabel(code: string): string {
  return has("issue." + code) ? t("issue." + code) : code.replaceAll("_", " ");
}

export function resolveLang(setting: string | undefined): "fr" | "en" {
  if (setting === "fr" || setting === "en") return setting;
  return (navigator.language || "fr").toLowerCase().startsWith("fr") ? "fr" : "en";
}

function locale(): string {
  return getState().lang === "en" ? "en-GB" : "fr-FR";
}

export function fmtDateTime(iso: string): string {
  if (!iso || iso.startsWith("0001")) return "—";
  return new Date(iso).toLocaleString(locale(), { dateStyle: "medium", timeStyle: "short" });
}

export function fmtDate(iso: string): string {
  if (!iso || iso.startsWith("0001")) return "—";
  return new Date(iso).toLocaleDateString(locale(), { dateStyle: "medium" });
}

export function fmtTime(iso: string): string {
  if (!iso) return "";
  return new Date(iso).toLocaleTimeString(locale(), { hour12: false });
}

export function fmtAgo(iso: string): string {
  if (!iso || iso.startsWith("0001")) return "—";
  const diff = Date.now() - new Date(iso).getTime();
  const min = Math.floor(diff / 60000);
  if (min < 1) return t("time.now");
  if (min < 60) return t("time.min", { n: min });
  const h = Math.floor(min / 60);
  if (h < 24) return t("time.hour", { n: h });
  const d = Math.floor(h / 24);
  if (d < 60) return t("time.day", { n: d });
  return fmtDate(iso);
}

export function fmtDuration(ms: number | undefined): string {
  if (!ms || ms < 0) return "—";
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  const r = s % 60;
  if (m < 60) return r ? `${m} min ${r} s` : `${m} min`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

export function fmtUptime(seconds: number | undefined): string {
  if (!seconds) return "—";
  const d = Math.floor(seconds / 86400);
  const h = Math.floor((seconds % 86400) / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const day = getState().lang === "en" ? "d" : "j";
  if (d > 0) return `${d} ${day} ${h} h`;
  if (h > 0) return `${h} h ${m} min`;
  return `${m} min`;
}

export function fmtBytes(n: number | undefined): string {
  if (!n) return "—";
  const units = getState().lang === "en" ? ["B", "KB", "MB", "GB", "TB", "PB"] : ["o", "Ko", "Mo", "Go", "To", "Po"];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toLocaleString(locale(), { maximumFractionDigits: v >= 100 || i === 0 ? 0 : 1 })} ${units[i]}`;
}

export function fmtSpeed(mbps: number | undefined): string {
  if (!mbps) return "—";
  if (mbps >= 1000) return `${(mbps / 1000).toLocaleString(locale(), { maximumFractionDigits: 1 })} Gb/s`;
  return `${mbps} Mb/s`;
}

export function fmtRtt(ms: number | undefined): string {
  if (ms === undefined || ms === null || ms <= 0) return "—";
  if (ms < 1) return "< 1 ms";
  return `${ms.toLocaleString(locale(), { maximumFractionDigits: ms < 10 ? 1 : 0 })} ms`;
}

export function fmtNumber(n: number | undefined): string {
  if (n === undefined || n === null) return "—";
  return n.toLocaleString(locale());
}
