# Lab AD Purple Team

[![Contrôles](https://github.com/aminec58/purple-ad-lab/actions/workflows/controles.yml/badge.svg?branch=main)](https://github.com/aminec58/purple-ad-lab/actions/workflows/controles.yml)

Un domaine Active Directory volontairement vulnérable, attaqué puis défendu. Chaque technique suit la même boucle : **attaque, détection, chasse, remédiation, rejeu**. Un scénario n'est terminé que si la détection se déclenche au rejeu et si la remédiation bloque ou limite l'attaque.

Les cinq scénarios prévus sont terminés, du password spraying au chemin vers Domain Admin. Ils ont produit 19 règles Wazuh, des règles Sigma, 5 artefacts Velociraptor et 3 comptes leurres. Deux règles restent à valider, elles sont signalées dans le [catalogue des détections](detection/README.md).

![Chemins de j.dupont vers DC01, avant et après remédiation](docs/images/s20-path-to-da/13-chemin-avant-apres.svg)

*Scénario 5, schéma simplifié d'après les graphes BloodHound du lab. Captures d'origine : [avant](docs/images/s20-path-to-da/11-bloodhound-chemin-avant.png), [après](docs/images/s20-path-to-da/12-bloodhound-chemin-apres.png).*

> **Cadre.** Lab isolé, à usage pédagogique. Les attaques restent dans un réseau VMware host-only, sur des machines montées pour ça. Les mots de passe faibles visibles dans le dépôt sont volontaires.

## Scénarios

| # | Scénario | ATT&CK | Ce que Wazuh voyait sans règle dédiée | Après remédiation, au rejeu |
|---|---|---|---|---|
| 1 | [Password spraying](docs/03-scenarios/01-password-spraying.md) | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Des échecs isolés, aucun lien entre les comptes visés | Alerte de niveau 12, plus aucun compte ne tombe |
| 2 | [AS-REP roasting](docs/03-scenarios/02-asrep-roasting.md) | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | Rien | Alerte de niveau 15 sur le leurre, seul compte encore exposé |
| 3 | [Kerberoasting](docs/03-scenarios/03-kerberoasting.md) | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Rien, une règle native de niveau 0 absorbe l'événement | Alerte de niveau 15 sur le leurre, tickets en AES environ 240 fois plus lents à casser |
| 4 | [Pass-the-Hash et mouvement latéral](docs/03-scenarios/04-pass-the-hash.md) | [T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Une règle bruyante, de bas niveau, sur tous les logons NTLM | Alerte de niveau 12, l'ancien condensat ne donne plus accès |
| 5 | [Chemin vers Domain Admin](docs/03-scenarios/05-path-to-da.md) | [T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069](https://attack.mitre.org/techniques/T1069/) | Des règles génériques de niveau 3 | Collecte SharpHound détectée, leurre déclenché, chemin disparu du graphe |

Chaque page raconte le scénario avec ses captures, les erreurs faites en route et les limites de la détection.

## Architecture

![Architecture du lab](docs/images/architecture.png)

Domaine `purplelab.local`, réseau VMware host-only `10.10.10.0/24`, sans accès Internet.

| Machine | Rôle | Système | Adresse |
|---|---|---|---|
| DC01 | Contrôleur de domaine et DNS | Windows Server 2022 | 10.10.10.10 |
| CLIENT01 | Poste du domaine | Windows 11 Pro | 10.10.10.21 |
| CLIENT02 | Poste du domaine | Windows 11 Pro | 10.10.10.22 |
| KALI | Machine d'attaque | Kali Linux 2026.3 | 10.10.10.50 |
| SIEM | Wazuh 4.14 et Velociraptor 0.77.3 | Ubuntu Server | 10.10.10.100 |

Wazuh surveille les journaux en continu : audit Windows avancé, PowerShell et Sysmon. Velociraptor sert à chercher ce que les journaux ne montrent pas, comme le Prefetch ou l'état de l'annuaire.

## Ce qu'il y a dans le dépôt

| Dossier | Contenu |
|---|---|
| [`docs/`](docs/) | [Architecture et faiblesses](docs/00-architecture.md), [déploiement](docs/01-deploiement-infra.md), [télémétrie](docs/02-telemetrie.md), [scénarios](docs/03-scenarios/) |
| [`detection/`](detection/README.md) | Règles Wazuh et Sigma, avec leur état de validation |
| [`hunting/velociraptor/`](hunting/velociraptor/) | Un artefact de chasse par scénario |
| [`remediation/`](remediation/hardening-ad.md) | Durcissements appliqués et leur effet au rejeu |
| [`config/`](config/) | Scripts de vulnérabilisation et de leurres, GPO d'audit, configuration Sysmon |

Les commandes d'attaque sont dans la page de chaque scénario.

## Reproduire le lab

Il faut VMware Workstation Pro et les images de Windows Server 2022, Windows 11 Pro, Ubuntu Server et Kali. Avec 16 Go de RAM, les machines s'allument par vagues ; 32 Go permettent de tout lancer ensemble ([dimensionnement](docs/01-deploiement-infra.md#dimensionnement-conseillé)).

1. Monter les machines en suivant le [déploiement](docs/01-deploiement-infra.md).
2. Activer la [télémétrie](docs/02-telemetrie.md) et vérifier que les événements arrivent dans Wazuh. Sans cette étape, les attaques ne laissent rien à analyser.
3. Prendre un snapshot de chaque machine.
4. Sur DC01, lancer [`setup-vulns.ps1`](config/ad/setup-vulns.ps1) puis [`setup-leurres.ps1`](config/ad/setup-leurres.ps1).
5. Reporter dans la règle `100157` l'objectGUID affiché par `setup-leurres.ps1`, puis charger les [règles Wazuh](detection/README.md#déployer-les-règles-wazuh).
6. Prendre un nouveau snapshot et commencer par le [scénario 1](docs/03-scenarios/01-password-spraying.md).

## Reste à faire

- Valider les règles `100141` (accès à LSASS) et `100142` (tâche planifiée), jamais déclenchées au rejeu.
- Réduire les répétitions des règles de rafale du scénario 5.
- Enchaîner une intrusion complète, qui commencera par une session en bureau à distance sur CLIENT01.

## Auteur

Amine Cherif, BUT Réseaux et Télécommunications, parcours Cybersécurité (IUT d'Auxerre). [GitHub](https://github.com/aminec58), [LinkedIn](https://www.linkedin.com/in/cherif-amine)

Autres labs : [home_soc](https://github.com/aminec58/home_soc) (SOC complet) et [ot-soc-lab](https://github.com/aminec58/ot-soc-lab) (détection sur un réseau industriel).

Code et documentation sous [licence MIT](LICENSE).
