# Fonctionnement de Lanterne

**Français** · [English](how-it-works.md)

Ce que le [README](../README.md) résume, en détail.

- [Comment un appareil est reconnu d'un scan à l'autre](#comment-un-appareil-est-reconnu-dun-scan-à-lautre)
- [Quand l'adresse MAC manque](#quand-ladresse-mac-manque)
- [Surveillance](#surveillance)
- [Vos données](#vos-données)
- [Ce que Lanterne envoie sur le réseau](#ce-que-lanterne-envoie-sur-le-réseau)
- [Partages et identifiants](#partages-et-identifiants)
- [Outils facultatifs : Npcap et Nmap](#outils-facultatifs--npcap-et-nmap)
- [Diagnostic et rapport d'arrêt](#diagnostic-et-rapport-darrêt)

## Comment un appareil est reconnu d'un scan à l'autre

Un appareil est suivi par l'adresse MAC de sa carte réseau, à défaut par son adresse IP.

- **Il change d'adresse IP** (nouveau bail DHCP) : c'est le même appareil, signalé « modifié ». Ses nom, notes et type corrigé le suivent.
- **Une adresse IP est reprise par un autre appareil** : la fiche repart de zéro, rien n'est hérité du précédent, et l'arrivant est signalé « nouveau ».
- **Plusieurs adresses répondent avec la même MAC** (appareils derrière un répéteur Wi-Fi, machine virtuelle en pont sur une carte Wi-Fi, alias) : chaque adresse a sa propre fiche et ses propres annotations.
- **Adresse MAC aléatoire** : un téléphone qui change de MAC est, pour Lanterne comme pour le routeur, un nouvel appareil.

## Quand l'adresse MAC manque

Tout appareil branché sur le même réseau que le poste a une adresse MAC, et Lanterne doit pouvoir la lire. Trois moyens se relaient :

1. la demande ARP du balayage, posée deux fois : en Wi-Fi, un appareil en veille manque facilement la première ;
2. une demande ARP adressée à l'appareil seul, quand il s'est fait connaître autrement (annonce mDNS ou SSDP, réponse à une sonde) ;
3. la table de voisinage de Windows, relue après le test des ports et à la fin du scan : pour parler à l'appareil, Windows a dû apprendre son adresse.

La ligne « Détecté par » de la fiche dit lequel a servi : `arp` (l'appareil a répondu à Lanterne) ou `neighbor` (seul Windows le savait).

Il reste deux cas où l'adresse manque, et la fiche dit lequel :

- **hors du réseau de ce poste** : l'appareil est joint à travers un routeur ou un VPN. Une adresse MAC ne franchit pas un routeur ; c'est une limite du réseau, pas de Lanterne. Avec SNMP activé sur le routeur, sa table ARP la donne parfois quand même ;
- **non obtenue pendant ce scan** : l'appareil s'est annoncé mais n'a répondu à aucune demande, et Windows n'a pas eu à lui parler. Un nouveau scan la trouve en général.

Quand la MAC d'un appareil jusque-là suivi par son adresse IP apparaît, sa fiche garde son nom, ses notes et son type corrigé.

## Surveillance

La surveillance relance un scan à intervalle régulier et envoie une notification Windows quand un appareil apparaît, disparaît ou change.

Elle note le réseau où vous la lancez (sa plage d'adresses et la carte de son routeur). Elle saute ses passages, sans rien signaler, quand le PC n'est plus sur ce réseau ou se trouve sur un autre réseau qui utilise les mêmes adresses ; la raison est affichée dans l'écran Surveillance. Si tous les appareils cessent de répondre d'un coup, c'est la connexion du PC qui est mise en cause, pas chaque appareil. Après un changement de routeur, arrêtez puis relancez la surveillance.

Les passages de la surveillance ont leur propre limite dans l'historique et ne chassent pas les scans lancés à la main.

## Vos données

Tout est dans le dossier de données (Réglages → Données en affiche l'emplacement, `%AppData%\Lanterne` en général) : `settings.json` (réglages), `devices.json` (appareils connus, noms et notes), `connaissances.json` (règles apprises), `terminal.json` (clés d'hôte approuvées et connexions récentes du terminal, sans aucun mot de passe), `scans/` (historique).

- Chaque fichier est remplacé d'un bloc, après avoir été écrit entièrement à côté : une coupure de courant ne laisse pas un fichier à moitié écrit. La version précédente est gardée sous le même nom suivi de `.bak`.
- Un fichier illisible au lancement n'est jamais écrasé : il est mis de côté (`.corrompu`), la version précédente est reprise si elle existe, et Lanterne le dit au lancement et dans Réglages → Données.
- Pour repartir de zéro : Réglages → Données → **Réinitialiser toutes les données**. Après confirmation, Lanterne arrête ce qui tourne (scan, surveillance, écoute, sessions de terminal), efface les réglages et les mots de passe enregistrés, les appareils connus, l'historique, les règles apprises, les clés d'hôte et les connexions récentes du terminal, les journaux d'erreurs, avec leurs copies `.bak` et `.corrompu`, puis se recharge comme à un premier lancement. Les fichiers que vous avez exportés ne sont pas touchés. Il ne reste dans le dossier que `crash.log` (une ligne d'en-tête tant que rien ne tombe) et `webview/`, le cache du composant d'affichage de Windows, qui ne contient rien de vos scans ; pour les retirer aussi, fermez Lanterne et supprimez le dossier.

Les exports (CSV, JSON, rapport HTML) n'emportent ni la communauté SNMP ni le nom du compte utilisés pour interroger les appareils.

## Ce que Lanterne envoie sur le réseau

Lanterne ne fait que **lire**. Il n'écrit sur aucun partage, ne modifie aucun réglage de routeur et n'envoie rien hors du réseau scanné. Seuls les outils et le terminal visent l'adresse que vous saisissez, où qu'elle soit ; dans le terminal, rien ne part vers l'appareil que vous n'ayez tapé ou collé.

- Les requêtes SNMP sont des lectures (`GET`, `GETNEXT`, `GETBULK`).
- En UPnP, seules les actions de lecture sans argument sont appelées, plus la lecture des redirections de ports par index. Si une passerelle renvoie un secret (mot de passe, clé Wi-Fi), sa valeur n'est pas conservée.
- Le port 9100 des imprimantes n'est jamais interrogé en PJL : sur une imprimante à tickets, la requête sortirait sur papier.
- Le scan UDP léger envoie à chaque service une requête de lecture de son propre protocole, sans authentification. Pour SNMP, c'est une lecture avec la communauté `public` et une demande d'identifiant SNMPv3.
- Aucune télémétrie, aucune mise à jour automatique, aucun appel à Internet décidé par Lanterne.

La politique de confidentialité complète est dans [confidentialite.md](confidentialite.md).

## La boîte à outils

La vue *Outils* réunit ce qu'un administrateur fait sur une adresse, connue du scan ou saisie à la main.

- **Ping.** Trois méthodes. L'écho **ICMP** est le ping classique ; beaucoup d'appareils l'ignorent (pare-feu de Windows, téléphones, objets connectés). La question **ARP** ne peut être ignorée par aucun appareil du même réseau, et rend son adresse MAC ; elle ne traverse pas les routeurs. La connexion **TCP** traverse les routeurs : un port qui accepte ou qui refuse prouve que l'hôte est là, et le temps mesuré est celui de la poignée de main. En mode *Auto*, Lanterne retient la première méthode qui répond, dans cet ordre, et réessaie les trois après trois pertes d'affilée.
- **Ports TCP.** Jusqu'à 64 ports, chaque port reçoit son verdict : *ouvert* (connexion acceptée), *fermé* (connexion refusée : l'hôte est là, rien n'écoute) ou *filtré* (aucune réponse : pare-feu, ou hôte absent). Au-delà, seuls les ports ouverts sont listés.
- **Services UDP.** Un port UDP ne répond qu'à une question qu'il comprend : un balayage « à vide » ne donne que des peut-être. Lanterne envoie à vingt-cinq services connus la plus petite requête valide de leur protocole et ne retient que les réponses. Un service qui exige une clé avant de répondre (WireGuard, OpenVPN protégé par `tls-auth`) reste invisible.
- **DNS.** Les questions partent vers le serveur DNS du poste, ou vers celui que vous indiquez.
- **Réveil suivi.** Le paquet Wake-on-LAN part, puis l'appareil est guetté (ICMP, ARP, TCP) pendant trois minutes au plus.
- **Plan d'adressage.** « Libre » veut dire que rien n'a répondu à cette adresse pendant le scan affiché.
- **Calcul de sous-réseau** et **adresse MAC** : calculs locaux, sans aucun échange.

## Le terminal

La vue *Terminal* ouvre des sessions **SSH** et **Telnet** dans des onglets ; l'entrée SSH ou Telnet du menu d'un appareil y mène, formulaire prérempli.

- **Clé de l'hôte.** À la première connexion SSH, Lanterne montre l'empreinte SHA-256 de la clé de l'appareil et n'ouvre rien tant que vous ne l'avez pas approuvée. Elle est ensuite vérifiée à chaque connexion. Si elle change, la connexion s'arrête et les deux empreintes sont affichées : c'est normal après une réinstallation ou un remplacement, et c'est sinon le signe qu'une autre machine répond à cette adresse. Remplacer la clé demande un geste explicite.
- **Identification.** Mot de passe (méthodes `password` et `keyboard-interactive`, celle de beaucoup d'équipements réseau) ou clé privée au format OpenSSH ou PEM, avec ou sans phrase secrète. Une clé PuTTY (`.ppk`) doit d'abord être exportée au format OpenSSH avec PuTTYgen. L'agent SSH de Windows n'est pas consulté.
- **Ce qui est gardé.** Les clés d'hôte approuvées et la liste des douze dernières connexions (protocole, adresse, port, nom d'utilisateur, chemin de la clé), dans `terminal.json`. **Aucun mot de passe ni phrase secrète n'est enregistré** : ils restent en mémoire le temps de l'onglet, pour le bouton *Reconnecter*, et disparaissent avec lui.
- **Matériel ancien.** Par défaut, seuls les algorithmes SSH actuels sont proposés. Un appareil qui n'en partage aucun est signalé, et le mode *matériel ancien* ajoute ceux qui ont été retirés pour leur faiblesse (échanges de clés et signatures SHA-1, chiffrement CBC, clés DSA). À réserver à un réseau de confiance.
- **Telnet** transmet tout en clair, mot de passe compris ; l'onglet le rappelle. Lanterne négocie le type de terminal et la taille de la fenêtre, rien d'autre.
- **Au clavier.** `Ctrl+Maj+C` copie la sélection (`Ctrl+C` aussi quand du texte est sélectionné), `Ctrl+V` et `Maj+Inser` collent ; le clic droit copie la sélection ou, sans sélection, colle. L'historique garde 10 000 lignes, et le texte d'une session s'enregistre dans un fichier.
- **Hors de Lanterne.** Le même bouton ouvre la session dans PuTTY s'il est installé, sinon dans le client OpenSSH de Windows (SSH seulement).

## Routeurs redondants et routage

Quand plusieurs routeurs se partagent l'adresse de la passerelle, celle-ci porte une adresse MAC réservée, qui suffit à nommer le protocole et le groupe : `00:00:5E:00:01:xx` pour **VRRP** et **CARP** (les deux emploient les mêmes adresses), `00:00:0C:07:AC:xx` et `00:00:0C:9F:Fx:xx` pour **HSRP** v1 et v2, `00:07:B4:00:xx:yy` pour **GLBP**. La liste des appareils l'affiche en badge.

**HSRP** et **GLBP** s'annoncent en UDP multicast : pendant un scan et dans la vue *Découverte*, Lanterne les écoute et note sur chaque routeur son groupe, son état (Active, Standby…), sa priorité et l'adresse virtuelle. **RIP** est écouté de même, et interrogé : la réponse liste les routes annoncées.

VRRP, OSPF, EIGRP et IS-IS n'emploient pas UDP : sans droit d'administrateur, Windows ne laisse pas les entendre. Sur le lien, VRRP et CARP se reconnaissent donc à l'adresse MAC seule.

Ce que le lien ne laisse pas entendre, le routeur le dit quand il répond en **SNMP**. Lors d'un scan standard ou approfondi, Lanterne lit sur les appareils qui routent (`ipForwarding`) les tables normalisées, et les montre dans l'onglet *Routage* de la fiche :

- **VRRP** (VRRP-MIB et VRRPV3-MIB) et, sur le matériel Cisco, **HSRP** (CISCO-HSRP-MIB) : groupe, interface, état, priorité, préemption, adresses et MAC virtuelles, routeur actif et de secours ;
- **OSPF** (OSPF-MIB) : router ID, rôle (ABR, ASBR), aires, interfaces avec coût et routeur désigné, voisins avec l'état de l'adjacence ;
- **BGP** (BGP4-MIB) : AS local, pairs, AS distant, état de la session et ancienneté ;
- la **table de routage** IPv4 (`ipCidrRouteTable`, à défaut `inetCidrRouteTable` puis `ipRouteTable`) : destination, passerelle, interface, origine. La lecture s'arrête à 256 routes, pour ne pas aspirer une table Internet complète.

Ce sont des lectures SNMP ordinaires : Lanterne n'établit aucune adjacence, n'annonce aucune route et n'écrit rien sur le routeur. Les états sont affichés dans les termes des protocoles (Full, Established, Master…).

## Partages et identifiants

Pour lister les partages, Lanterne se présente aux hôtes qui exposent SMB, dans cet ordre : votre session Windows, le compte saisi dans les réglages s'il y en a un, puis le compte invité et la session anonyme.

- **Session Windows** (activée par défaut) : comme l'Explorateur, Windows s'identifie avec votre compte. Lanterne ne le fait qu'auprès d'adresses privées. Sur un réseau que vous ne maîtrisez pas (hôtel, salon, réseau d'un client), désactivez ce réglage : un hôte malveillant pourrait recevoir une preuve d'authentification NTLM à votre nom.
- **Compte de domaine** : dans un domaine, tous les postes font valider le mot de passe par le même contrôleur, et un mot de passe périmé présenté à trente postes verrouillerait le compte. Quand le compte des réglages désigne un domaine (`DOMAINE\nom`, `nom@domaine`) ou que ce poste est membre d'un domaine, Lanterne le présente donc à un hôte à la fois tant qu'aucun ne l'a accepté, et cesse de le présenter pour le reste du scan après trois refus. Les hôtes concernés l'indiquent dans leur fiche.
- **Partages ouverts à tous** : quand la liste a été obtenue avec votre session ou votre compte, Lanterne la redemande sans identité (invité, puis anonyme) pour repérer ce qui se lit sans mot de passe. Un serveur qui rabat en « invité » les comptes qu'il ne connaît pas est affiché comme tel.
- **Ouvrir dans l'Explorateur** : l'Explorateur présente lui aussi votre session à l'hôte. Le bouton n'ouvre donc qu'un dossier partagé relevé sur un appareil vu par un scan depuis le lancement de Lanterne, à une adresse privée — jamais une imprimante, ni une adresse de la démonstration ou d'un scan rouvert depuis l'historique, où un autre appareil peut répondre aujourd'hui.
- **Compte des réglages** : son mot de passe, comme ceux de SNMPv3, est chiffré par Windows (DPAPI). Seul votre compte, sur ce poste, peut le relire. Si Windows ne peut pas chiffrer (session ouverte sans le profil de l'utilisateur), le mot de passe n'est pas enregistré du tout, jamais en clair ; un mot de passe que Windows ne sait pas relire est conservé tel quel en attendant une nouvelle saisie.
- Les communautés SNMP v1 / v2c sont enregistrées en clair dans `settings.json`.

## Outils facultatifs : Npcap et Nmap

Lanterne fonctionne entièrement sans eux.

- **[Npcap](https://npcap.com/)** permet d'écouter LLDP et CDP directement sur le câble, pour connaître le switch et le port sur lesquels le poste est branché. Si Npcap a été installé avec l'option « réservé aux administrateurs », Lanterne ne s'en sert que lancé en administrateur et le dit dans Réglages → Outils ; il ne demande jamais d'élévation de lui-même. Fermez Lanterne avant de mettre Npcap à jour.
- **[Nmap](https://nmap.org/)** fournit l'empreinte du système d'exploitation dans le profil approfondi. Son installeur propose aussi Npcap.

Tant qu'un de ces outils manque, Réglages → Outils facultatifs propose un bouton vers sa page de téléchargement officielle, et *Vérifier à nouveau* le détecte une fois installé, sans relancer Lanterne.

Lanterne ne les installe pas lui-même, et ce n'est pas un oubli. Npcap n'est pas un logiciel libre : il est gratuit jusqu'à 5 postes, mais sa licence interdit de le redistribuer, réserve l'installation sans dialogue à son édition payante et demande que chacun le télécharge soi-même. Quant au paquet `winget` de Nmap, il est resté à la version 7.80 de 2019, la dernière dont l'installeur acceptait de tourner sans dialogue.

## Diagnostic et rapport d'arrêt

Réglages → Diagnostic → *Lancer le diagnostic* vérifie sur le poste chaque mécanisme dont le scan dépend (ARP, ping, sondes TCP et UDP, protocoles d'annonce, Npcap, chiffrement, session Windows, notifications) et produit un rapport texte à enregistrer ou à copier.

Si la fenêtre ne s'ouvre pas, le même diagnostic se lance sans elle ; le rapport est écrit à côté de l'exécutable puis ouvert dans le Bloc-notes :

```bash
Lanterne-amd64.exe --diag
```

Le rapport ne contient ni nom de poste, ni nom de compte, ni adresse IP publique ; les adresses MAC y sont réduites à leur préfixe constructeur.

Si Lanterne se ferme tout seul, la cause est écrite dans un journal (`crash.log`, dans le dossier de données). Au lancement suivant, un bandeau propose deux choses :

- **Copier le résumé** : quelques lignes à coller dans un message — la version de Lanterne et de Go, la cause de l'arrêt et la suite d'appels fautive ;
- **Enregistrer le rapport complet** : un fichier texte avec la trace entière (elle fait couramment plusieurs milliers de lignes), les erreurs internes rattrapées et le dernier diagnostic.

Le résumé figure aussi dans le rapport de diagnostic.
