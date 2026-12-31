# Scénario 5 : Chemin vers Domain Admin (découverte BloodHound)

[Accueil](../../README.md) · [Tous les scénarios](README.md) · Fichiers du scénario : [règles Wazuh](../../detection/wazuh-rules/path-to-da.xml), [règles Sigma](../../detection/sigma/path-to-da.yml), [artefact Velociraptor](../../hunting/velociraptor/Custom.PurpleLab.PathToDA.yaml), [durcissement](../../remediation/hardening-ad.md#scénario-5--acl-et-délégation-chemin-vers-domain-admin)

| | |
|---|---|
| Technique | T1087.002, Account Discovery: Domain Account, et T1069, Permission Groups Discovery |
| Outils | SharpHound 2.18.0, bloodhound-ce-python 1.9.1, BloodHound CE 9.10.1 (analyse), Velociraptor |
| Source et cible | Kali (10.10.10.50) et CLIENT01 (10.10.10.21) vers DC01 (10.10.10.10) |
| Faiblesse exploitée | j.dupont est dans Helpdesk, qui a `GenericAll` sur `svc-web`, lui-même délégué vers `cifs/DC01` |
| Date | 2 au 22 décembre 2026 |
| État | Terminé : détection au rejeu et chemin supprimé, graphe BloodHound à l'appui |

## Résumé

BloodHound ne casse rien : il lit l'annuaire et dessine les chemins d'attaque. Avec un simple compte utilisateur, `j.dupont`, la collecte énumère les groupes, les sessions, les ACL et les délégations, puis le graphe montre en quelques clics comment devenir Domain Admin. Dans mon lab, le chemin existe : `j.dupont` est membre de Helpdesk, Helpdesk a `GenericAll` sur l'utilisateur `svc-web`, et `svc-web` a une délégation contrainte avec transition de protocole vers `cifs/DC01`. Un utilisateur peut donc réinitialiser le mot de passe de `svc-web`, puis demander un ticket pour `cifs/DC01` au nom de l'Administrateur (S4U2Self puis S4U2Proxy). C'est l'équivalent d'un Domain Admin. Je n'ai pas exploité ce chemin, je l'ai seulement cartographié : le scénario porte sur la découverte.

Sans règle dédiée, Wazuh ne lève aucune alerte purplelab sur la collecte, alors que le DC en garde des traces très nettes. J'ai écrit huit règles (100150 à 100157) qui s'appuient sur la création du processus SharpHound, sur les rafales d'événements 4799 et 5145, sur les requêtes LDAP qui lisent les ACL (événement 1644) et sur un leurre, un compte désactivé dont la lecture produit un 4662. Au rejeu du 18 décembre, les sept premières se déclenchent. J'ai appliqué la remédiation le 22 décembre : elle retire le droit de Helpdesk sur `svc-web` et sa délégation. Au rejeu, la détection et le leurre se déclenchent, et la chasse Velociraptor ne trouve plus le chemin.

## Préparation

La découverte AD est silencieuse par défaut, donc la télémétrie a dû être ajoutée avant. En S09, j'avais activé sur DC01 l'événement 1644, avec les seuils de diagnostic LDAP abaissés à 1, ainsi que l'audit des événements 4662, 5145 et 4799, par `config/gpo/setup-audit-gpo.ps1`. Le filtre par défaut de l'agent Wazuh, qui ignore le 5145, avait été retiré sur les trois agents le 1er décembre.

Autre réglage pour le temps du scénario : `logall_json` est activé sur le SIEM. Il garde tous les événements, même ceux qui ne déclenchent aucune règle, dans `/var/ossec/logs/archives/archives.json`. Il faudra le remettre à `no` à la fin.

Le chemin visé est posé par `config/ad/setup-vulns.ps1`, dans les comptes vulnérables volontaires du lab. Je ne l'ai pas modifié pour ce scénario.

## 1. Attaque

J'ai fait deux collectes. La première, le 2 décembre vers 09:06, vient de Kali avec `bloodhound-ce-python` et le compte `j.dupont`. Sur DC01, elle laisse des événements 4799 de `j.dupont` sur les groupes Administrateurs, Utilisateurs du Bureau à distance, Utilisateurs du modèle COM distribué et Utilisateurs de gestion à distance, des 5145 sur `IPC$` (srvsvc, samr, lsarpc) depuis 10.10.10.50, des 4624 de type 3 et des tickets Kerberos.

La seconde se fait depuis CLIENT01, pour simuler un poste utilisateur compromis : SharpHound, lancé dans une session SSH de `j.dupont`.

```text
SharpHound.exe -c All
```

Cette collecte m'a coûté plusieurs essais. Defender a mis SharpHound en quarantaine dès la copie. Couper le temps réel ne suffisait pas, il se réactive au redémarrage : j'ai dû couper la protection anti-falsification dans Sécurité Windows, puis ajouter une exclusion sur `C:\Users\Public\s20`. De plus, `j.dupont` avait « Accès refusé » sur `C:\Users\Public` en SSH, parce que ce dossier n'est ouvert qu'aux sessions interactives. Un `icacls` sur le dossier a réglé ça. SharpHound a été copié de Kali directement vers CLIENT01, jamais en passant par l'hôte, où l'EDR n'aurait pas aimé.

La collecte du 17 décembre à 22:02 a réussi, mais le SIEM était tombé (`wazuh-manager` et `wazuh-indexer` en échec), donc elle n'a servi à rien côté détection. Le lendemain matin, `wazuh-manager` dépassait le délai de démarrage de systemd : `wazuh-db` n'était jamais lancé et les agents restaient en « Unknown ». Je l'ai relancé avec `TimeoutStartSec=600` en surcharge temporaire.

Ensuite, `j.dupont` recevait « Connection reset » en SSH. CLIENT01, mise en pause la veille, avait 10 h 38 de retard sur DC01, et Kerberos refuse un écart de plus de 5 minutes. Après un recalage avec `w32tm`, la session est passée.

La collecte retenue date du 18 décembre, de 10:09:01 à 10:09:08 : 312 objets en 3,7 secondes. Elle produit une archive `20261218100905_BloodHound.zip` et un cache `.bin` dont le nom est un texte en base64.

![Collecte SharpHound sur CLIENT01 en session SSH de j.dupont (relancée le 22 décembre à 11:23 pour la capture)](../images/s20-path-to-da/01-collecte-sharphound-client01.png)

## 2. Détection Wazuh avant remédiation

Les événements sont arrivés au manager avec environ 2 minutes de retard, le temps que l'agent vide son tampon. Mon premier script de recherche, calé sur une fenêtre d'une minute autour de la collecte, n'a rien vu de SharpHound. J'ai dû élargir la fenêtre, et je sais maintenant qu'il faut attendre avant de conclure à l'absence d'événement.

Dans les archives, la collecte est bien là. Sur CLIENT01, Sysmon 1 et le 4688 montrent `SharpHound.exe -c All` lancé par `PURPLELAB\j.dupont`, avec pour parent un `cmd` démarré par `sshd`. Seules des règles génériques de niveau 3 sortent : `92032` pour le `cmd` qui lance l'outil, `67027` pour le 4688, et `92105`, « accès suspect à un partage d'administration », quand SharpHound sonde les partages. Sysmon 22 montre les requêtes DNS, et Sysmon 3 compte 93 connexions de SharpHound vers DC01 sur les ports 389 et 636.

![Le processus SharpHound vu uniquement par des règles génériques de niveau 3](../images/s20-path-to-da/02-wazuh-sharphound-process.png)

Sur DC01, les traces sont plus nettes. Il y a des événements 1644 pour des requêtes LDAP venues de 10.10.10.21 et signées `PURPLELAB\j.dupont`, dont une qui lit `nTSecurityDescriptor`, c'est-à-dire la collecte des ACL. Il y a aussi des 4799 de `j.dupont` sur tous les groupes Builtin du DC, en une cinquantaine de millisecondes, et des 5145 sur `IPC$` (NETLOGON, winreg, wkssvc, srvsvc).

Pourtant, aucune alerte purplelab ne parle de la collecte. Les seules alertes de la période sont `100101`, une faute de frappe sur un mot de passe, et `100140`, ma règle Pass-the-Hash du scénario 4, qui sort en faux positif sur le logon NTLM de `j.dupont`.

![Aucune alerte purplelab sur la collecte avant les nouvelles règles](../images/s20-path-to-da/03-wazuh-aucune-alerte-purplelab.png)

La plupart de ces événements n'ont déclenché aucune règle, donc ils n'ont jamais été indexés : on ne les voit pas dans Threat Hunting, seulement dans les archives. C'est `logall_json` qui m'a permis de les retrouver. Enfin, le zip et le cache `.bin` ne sont pas visibles du tout : la configuration Sysmon ne journalise pas la création de fichiers `.zip` ou `.bin`.

## 3. Chasse Velociraptor

Ce que Wazuh ne voit pas, c'est le disque et l'état de l'annuaire. J'ai préparé l'artefact `hunting/velociraptor/Custom.PurpleLab.PathToDA.yaml`, avec trois sources. `LootBloodHound` cherche les archives `*_BloodHound.zip` et les caches `.bin` au nom en base64, avec leur SHA256 et le contenu du zip. `ExecutionSharpHound` cherche l'exécution dans le Prefetch et l'Amcache, même si le binaire a été supprimé. `ExpositionAD` liste les comptes avec délégation et les droits d'écriture accordés à des principaux non administrateurs : c'est la source qui doit montrer le chemin Helpdesk vers `svc-web`.

Je l'avais d'abord écrite avec le module ActiveDirectory, ce qui la limitait à DC01 : CLIENT01 n'a pas RSAT. Je l'ai réécrite en ADSI et .NET (un `DirectorySearcher` pour les comptes, la DACL lue par `ObjectSecurity`). Elle tourne en SYSTEM sur n'importe quel poste du domaine, donc sur CLIENT01.

À l'import, Velociraptor a signalé un avertissement : une variable VQL nommée `prefetch` masquait le plugin du même nom. Je l'ai renommée `hits_prefetch`. Autre péripétie, le navigateur intégré refusait le certificat auto-signé de Velociraptor, j'ai donc fait la collecte dans Brave.

J'ai collecté sur CLIENT01 le 22 décembre à 09:48 (heure locale) : 39 secondes, 20 lignes.

`LootBloodHound` retrouve le cache `YmYx...Zi.bin` (1483 octets) et les archives `*_BloodHound.zip` dans `C:\Users\Public\s20`, avec leur SHA256 et le contenu de chaque zip (9 fichiers JSON).

![LootBloodHound : cache .bin et archives zip de SharpHound](../images/s20-path-to-da/08-velo-loot-bloodhound.png)

`ExecutionSharpHound` trouve dans le Prefetch `SHARPHOUND.EXE` avec un `RunCount` de 3, aux heures locales 17/12 22:02:51, 18/12 10:09:01 et 10:42:17. Ce sont exactement mes trois collectes. Cette trace survit à la suppression du binaire et des zip. L'Amcache n'a rien remonté.

![Prefetch de SharpHound.exe : trois exécutions](../images/s20-path-to-da/09-velo-prefetch-sharphound.png)

`ExpositionAD` ressort `svc-web` avec la délégation `cifs/DC01;cifs/DC01.purplelab.local`, et le principal `PURPLELAB\Helpdesk` avec `GenericAll`. C'est le chemin que voyait BloodHound, retrouvé sans BloodHound, depuis l'état de l'annuaire : une preuve que Wazuh n'a pas. Deux lignes parasites sont sorties, `S-1-5-32-548` (GenericAll) et `S-1-5-32-561` (ReadProperty, WriteProperty). Ce sont des groupes Builtin du DC (Opérateurs de compte, Serveurs de licences TS) que CLIENT01 ne sait pas traduire en nom, donc mon filtre par nom les a ratés. Je les exclus maintenant par SID.

![ExpositionAD : svc-web, sa délégation vers cifs/DC01 et GenericAll de Helpdesk](../images/s20-path-to-da/10-velo-exposition-ad.png)

## 4. Remédiation

### Règles Wazuh

Les règles sont dans `detection/wazuh-rules/path-to-da.xml`, avec l'équivalent Sigma dans `detection/sigma/path-to-da.yml`. J'ai d'abord cherché les parents dans le ruleset 4.14 : `60103` pour le 4799 et le 5145 (audit réussi, aucune règle native dessus), `60009` pour le 1644 (canal Directory Service, informationnel), et `61603` ou `92031`, `92032`, `92052` pour Sysmon 1.

- `100150` (niveau 12) : SharpHound exécuté, repéré par `OriginalFileName`, donc même si le binaire est renommé.
- `100151` (niveau 12) : ligne de commande de collecte (`-c All`, `--collectionmethods`...), pour un binaire recompilé.
- `100152` (niveau 3) : un 4799 par un compte utilisateur. `100153` (niveau 12) : quatre de ces 4799 en 20 secondes.
- `100154` (niveau 3) : un pipe RPC ouvert sur `IPC$` (5145). `100155` (niveau 10) : quatre en 20 secondes, même compte et même IP.
- `100156` (niveau 10) : un 1644 qui lit `nTSecurityDescriptor` pour un compte qui n'est pas un compte machine.
- `100157` (niveau 12) : un 4662 (parent `60103`) dont `objectName` est l'objectGUID du leurre, par un compte qui n'est pas un compte machine.

Le durcissement supprime le chemin, donc le signal pourrait disparaître au rejeu, comme aux scénarios 2 et 3. D'où la dernière règle et son leurre. Le leurre, c'est `config/ad/s20-leurre-acl.ps1`, posé sur DC01 le 20 décembre : un compte désactivé, `adm-sauvegarde`, dans `OU=Services,OU=Lab`, avec une SACL d'audit en lecture pour Tout le monde. Un outil qui lit cet objet produit un 4662, même quand le chemin d'attaque a disparu.

Le retour au snapshot du DC, en fin de scénario, a effacé ce leurre avec ceux des scénarios 2 et 3. J'ai donc écrit `config/ad/setup-leurres.ps1`, qui repose les trois. Recréer le compte change son objectGUID : la règle `100157` ne visait plus rien, je l'ai mise à jour et redéployée, et une lecture du leurre la déclenche de nouveau. Les nouveaux leurres sont maintenant dans le snapshot de référence du DC.

Deux ratés avant d'y arriver. sshd n'avait pas redémarré sur DC01 après un arrêt forcé, le port 22 était refusé. Puis le premier lancement du script par SSH a bloqué : le shell SSH de DC01 est cmd, et il a pris le `&` de ma commande PowerShell pour un séparateur, PowerShell 5.1 ayant retiré mes guillemets. Je passe maintenant la commande en `-EncodedCommand`.

Test de la règle le 20 décembre à 21:04 : une lecture LDAP de l'objet par `j.dupont`, depuis l'hôte, donne trois alertes `100157`, parce qu'une lecture produit plusieurs 4662. Pendant ce test, deux faux positifs sont sortis : `100156` sur l'Administrateur qui lisait des ACL (mon script de vérification) et `100140` sur le bind NTLM de l'hôte.

### Durcissement d'AD

Le script `remediation/s20-remediation-path-to-da.ps1` retire `GenericAll` de Helpdesk sur `svc-web`, vide sa délégation et le marque comme non délégable. Avec l'option `-Verifier`, il se contente de relever l'état. Avant remédiation, il donne : `TrustedToAuthForDelegation` à True, `msDS-AllowedToDelegateTo` à `cifs/DC01` et son FQDN, `AccountNotDelegated` à False, et l'ACE `GenericAll` de Helpdesk.

Je l'ai appliqué le 22 décembre à 09:55:12 sur DC01, en l'état vulnérable. Je reviendrai ensuite au snapshot `clean-baseline-2026-11-23`, puisque les scénarios suivants ont besoin des faiblesses.

```text
ACE Helpdesk retiree sur svc-web
Delegation videe
svc-web marque non delegable
```

État après : délégation vide, `TrustedToAuthForDelegation` à False, `AccountNotDelegated` à True, plus d'ACE Helpdesk.

## 5. Rejeu

Le 18 décembre à 10:42:17, j'ai rejoué la détection avec les règles chargées, avant toute remédiation. Le manager redémarrait pendant la collecte, mais les agents ont gardé les événements et les ont renvoyés ensuite.

J'ai rejoué une seconde fois le 22 décembre, de 09:55:56 à 09:56:09, juste après la remédiation : SharpHound en `j.dupont` sur CLIENT01, 313 objets, un de plus que le 18, le leurre. Voici les alertes comptées dans `alerts.json`, pour les deux rejeux.

| Règle | Machine | 18 déc. | 22 déc. |
|---|---|---|---|
| 100150 | CLIENT01 | 1 | 1 |
| 100151 | CLIENT01 | 1 | 1 |
| 100152 | DC01 | 21 | 21 |
| 100153 | DC01 | 7 | 7 |
| 100154 | DC01 | 12 | 9 |
| 100155 | DC01 | 3 | 3 |
| 100156 | DC01 | 17 | 21 |
| 100157 | DC01 | non posé | 2 |

Parmi les 21 alertes `100156` du 22, les premières, à 09:55:30, viennent de mon propre script de remédiation, lancé en Administrateur juste avant le rejeu. Les détections de la collecte tiennent donc malgré le durcissement, et le leurre répond : `100157` sort deux fois, alors que le chemin est coupé.

J'ai ensuite relancé la collecte Velociraptor sur CLIENT01 après remédiation : 17 lignes au lieu de 20, et `ExpositionAD` ne renvoie plus rien. Le journal de la collecte montre que la requête a bien tourné sans erreur, donc ce vide n'est pas un échec silencieux.

Dans Threat Hunting, chaque alerte apparaît deux fois, avec le même horodatage : l'indexer reçoit les alertes en double. Les alertes 100101 et 100140 d'avant le déploiement sont doublées elles aussi, donc le problème vient de l'envoi vers l'indexer et pas des nouvelles règles. C'est pour ça que je compte dans `alerts.json` sur le manager.

![Les alertes S20 de niveau 10 et plus au rejeu, filtre rule.groups:path-to-da and rule.level >= 10](../images/s20-path-to-da/04-wazuh-alertes-s20.png)

![La règle 100150 identifie SharpHound sur CLIENT01](../images/s20-path-to-da/05-wazuh-100150-sharphound.png)

![La règle 100153 sur l'énumération des groupes locaux de DC01](../images/s20-path-to-da/06-wazuh-100153-groupes-locaux.png)

![La règle 100156 : requête LDAP de PURPLELAB\j.dupont depuis 10.10.10.21, sur le canal Directory Service](../images/s20-path-to-da/07-wazuh-100156-ldap-acl.png)

Le défaut est visible dans le tableau : les règles de rafale se répètent. Une seule collecte produit 17 alertes `100156`. Un attribut qui ignore les répétitions pendant une fenêtre réglerait ça, je ne l'ai pas encore ajouté.

Reste le critère de fin côté attaquant : le chemin doit avoir disparu du graphe. Sur Kali, BloodHound CE ne démarrait plus. PostgreSQL était passé en version 18 avec un cluster neuf, sans le compte ni la base de BloodHound, et neo4j exigeait un changement de mot de passe. `neo4j-admin` ne tournait pas non plus, Kali n'ayant que Java 25. J'ai recréé le compte et la base, puis changé le mot de passe de neo4j par une requête Cypher, avant de reporter le nouveau dans `/etc/bhapi/bhapi.json`.

J'ai ensuite importé le zip du 18 décembre, d'avant la remédiation, et demandé les plus courts chemins de `j.dupont` vers DC01. Le chemin est là : `j.dupont` est membre de Helpdesk, Helpdesk a `GenericAll` sur `svc-web`, et `svc-web` a `AllowedToDelegate` vers DC01.

![Avant remédiation : j.dupont, Helpdesk, GenericAll sur svc-web, délégation vers DC01](../images/s20-path-to-da/11-bloodhound-chemin-avant.png)

BloodHound ajoute les données importées à celles déjà présentes sans rien retirer. J'ai donc vidé le graphe avant d'importer le zip du 22 décembre. La même requête ne renvoie plus que l'appartenance au groupe Users de DC01, qui ne donne aucun droit d'administration. `j.dupont` est toujours dans Helpdesk, mais Helpdesk n'a plus aucun droit sur `svc-web`, et `svc-web` n'a plus de délégation.

![Après remédiation : il ne reste que l'appartenance au groupe Users de DC01](../images/s20-path-to-da/12-bloodhound-chemin-apres.png)

Les deux conditions de fin sont réunies : la nouvelle collecte est détectée, le leurre compris, et le chemin vers DC01 a disparu du graphe.

## Ce que j'ai appris

Une découverte AD est bruyante côté DC, mais muette sans les bons audits. Les 4799, les 5145 et les 1644 étaient tous là, à condition d'avoir activé l'audit et abaissé les seuils LDAP avant. Sans cette préparation, la collecte de 312 objets n'aurait laissé presque aucune trace.

L'horloge d'une VM mise en pause casse Kerberos. CLIENT01 avait 10 h 38 de retard, et le message « Connection reset » ne dit rien sur la cause. Maintenant, je vérifie l'heure avant de chercher un problème de compte ou de réseau.

Ce qui n'alerte pas n'est pas dans l'indexer. Le Threat Hunting ne montrait rien alors que les événements étaient arrivés, et seul `logall_json` m'a permis de le voir. Pour écrire une règle, je commence maintenant par regarder les archives.

Les règles de rafale ont besoin d'un réglage anti-doublon. Elles détectent bien une collecte, mais elles la signalent des dizaines de fois, ce qui noie l'analyste. Une alerte par collecte serait plus utile.

Le leurre redonne un signal quand le durcissement a supprimé le chemin. Après la remédiation, plus rien dans l'annuaire n'est exploitable, mais l'objet piégé est toujours lu par la collecte et le 4662 sort. Comme aux scénarios 2 et 3, c'est ce qui permet de rejouer sans perdre la détection.

Le Prefetch garde la preuve d'exécution même si l'outil est effacé. SharpHound, ses zip et son cache peuvent disparaître, `SHARPHOUND.EXE` reste dans le Prefetch avec ses trois heures de lancement. C'est une trace que Wazuh ne remonte pas avec ma configuration Sysmon.

Une chasse qui interroge l'AD ne devrait pas dépendre de RSAT. Mon premier `ExpositionAD` utilisait le module ActiveDirectory, absent des postes. En ADSI, la même requête tourne sur n'importe quel poste du domaine. Dernier détail : en SSH vers DC01, le shell est cmd et il mange le `&` d'une commande PowerShell, ce qui m'a coûté un blocage, d'où `-EncodedCommand`.

## Limites

- Les règles de rafale et `100156` se répètent pendant une même collecte. Il leur manque un attribut `ignore`.
- `100156` se déclenche aussi quand un administrateur lit des ACL, comme mes propres scripts l'ont montré.
- `100150` et `100151` reposent sur le nom d'origine du binaire et sur ses options. Un outil recompilé, avec d'autres options, leur échappe ; les traces côté DC restent.
- La règle `100157` dépend de l'objectGUID du leurre : si le compte est recréé, il faut la mettre à jour.
- Le chemin a été cartographié, pas exploité jusqu'au bout.

---

Précédent : [4. Pass-the-Hash](04-pass-the-hash.md) · [Tous les scénarios](README.md) · Pour aller plus loin : [durcissement complet](../../remediation/hardening-ad.md)
