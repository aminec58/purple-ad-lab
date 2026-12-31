# Lab AD Purple Team

[![Contrôles](https://github.com/aminec58/purple-ad-lab/actions/workflows/controles.yml/badge.svg?branch=main)](https://github.com/aminec58/purple-ad-lab/actions/workflows/controles.yml)

Un domaine Active Directory volontairement vulnérable, attaqué puis défendu : 5 scénarios, 19 règles Wazuh, des règles Sigma, 5 artefacts Velociraptor et 3 comptes leurres.

**[Scénarios](docs/03-scenarios/README.md)** · **[Détections](detection/README.md)** · **[Chasse](hunting/velociraptor/README.md)** · **[Durcissement](remediation/hardening-ad.md)** · **[Monter le lab](#reproduire-le-lab)**

![Le chemin de j.dupont vers DC01 dans BloodHound, avant remédiation](docs/images/s20-path-to-da/11-bloodhound-chemin-avant.png)

*Scénario 5, avant remédiation : un simple utilisateur a un chemin jusqu'au contrôleur de domaine. [Le même graphe après](docs/images/s20-path-to-da/12-bloodhound-chemin-apres.png) ne le montre plus.*

> **Cadre.** Lab isolé, à usage pédagogique. Les attaques restent dans un réseau VMware host-only, sur des machines montées pour ça. Les mots de passe faibles visibles dans le dépôt sont volontaires.

## Par où commencer

| Vous voulez | Aller à |
|---|---|
| Voir un scénario complet | [Scénario 5, chemin vers Domain Admin](docs/03-scenarios/05-path-to-da.md), le plus long, ou [scénario 1](docs/03-scenarios/01-password-spraying.md), le plus simple |
| Reprendre des règles de détection | [Catalogue des détections](detection/README.md), avec l'état de validation de chaque règle |
| Chasser avec Velociraptor | [Artefacts et machines où les lancer](hunting/velociraptor/README.md) |
| Durcir un domaine | [Mesures appliquées et leur effet au rejeu](remediation/hardening-ad.md) |
| Monter le même lab | [Reproduire le lab](#reproduire-le-lab) |

## La méthode

Chaque technique suit la même boucle. Un scénario n'est terminé que si la détection se déclenche au rejeu et si la remédiation bloque ou limite l'attaque.

```mermaid
flowchart LR
    A[Attaque] --> B[Détection<br>Wazuh]
    B --> C[Chasse<br>Velociraptor]
    C --> D[Remédiation]
    D --> E[Rejeu]
    E -.->|"si la règle rate ou si l'attaque passe encore"| B
```

## Scénarios

| # | Scénario | Wazuh sans règle dédiée | Au rejeu, après remédiation | Fichiers |
|---|---|---|---|---|
| 1 | **[Password spraying](docs/03-scenarios/01-password-spraying.md)**<br>[T1110.003](https://attack.mitre.org/techniques/T1110/003/) | Des échecs isolés, sans lien entre les comptes visés | Alerte de niveau 12, plus aucun compte ne tombe | [détection](detection/wazuh-rules/password-spraying.xml)<br>[chasse](hunting/velociraptor/Custom.PurpleLab.PasswordSpray.yaml)<br>[durcissement](remediation/hardening-ad.md#scénario-1--politique-de-mots-de-passe-et-verrouillage) |
| 2 | **[AS-REP roasting](docs/03-scenarios/02-asrep-roasting.md)**<br>[T1558.004](https://attack.mitre.org/techniques/T1558/004/) | Rien | Alerte de niveau 15 sur le leurre, seul compte encore exposé | [détection](detection/wazuh-rules/asrep-roasting.xml)<br>[chasse](hunting/velociraptor/Custom.PurpleLab.ASREPRoast.yaml)<br>[durcissement](remediation/hardening-ad.md#scénario-2--pré-authentification-kerberos) |
| 3 | **[Kerberoasting](docs/03-scenarios/03-kerberoasting.md)**<br>[T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Rien | Alerte de niveau 15 sur le leurre, tickets environ 240 fois plus lents à casser | [détection](detection/wazuh-rules/kerberoasting.xml)<br>[chasse](hunting/velociraptor/Custom.PurpleLab.Kerberoast.yaml)<br>[durcissement](remediation/hardening-ad.md#scénario-3--comptes-de-service-à-spn) |
| 4 | **[Pass-the-Hash](docs/03-scenarios/04-pass-the-hash.md)**<br>[T1550.002](https://attack.mitre.org/techniques/T1550/002/) | Une règle bruyante sur tous les logons NTLM | Alerte de niveau 12, l'ancien condensat ne donne plus accès | [détection](detection/wazuh-rules/pass-the-hash.xml)<br>[chasse](hunting/velociraptor/Custom.PurpleLab.PassTheHash.yaml)<br>[durcissement](remediation/hardening-ad.md#scénario-4--comptes-administrateurs-locaux) |
| 5 | **[Chemin vers Domain Admin](docs/03-scenarios/05-path-to-da.md)**<br>[T1087.002](https://attack.mitre.org/techniques/T1087/002/), [T1069](https://attack.mitre.org/techniques/T1069/) | Des règles génériques de niveau 3 | Collecte SharpHound détectée, chemin disparu du graphe | [détection](detection/wazuh-rules/path-to-da.xml)<br>[chasse](hunting/velociraptor/Custom.PurpleLab.PathToDA.yaml)<br>[durcissement](remediation/hardening-ad.md#scénario-5--acl-et-délégation-chemin-vers-domain-admin) |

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
| [`docs/`](docs/README.md) | Architecture, déploiement, télémétrie et scénarios |
| [`detection/`](detection/README.md) | Règles Wazuh et Sigma, avec leur état de validation |
| [`hunting/velociraptor/`](hunting/velociraptor/README.md) | Un artefact de chasse par scénario |
| [`remediation/`](remediation/hardening-ad.md) | Durcissements appliqués et leur effet au rejeu |
| [`config/`](config/README.md) | Faiblesses, leurres, GPO d'audit et Sysmon, dans l'ordre d'utilisation |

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
