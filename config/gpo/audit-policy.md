# Politique d'audit (GPO)

GPO **`PURPLELAB - Audit avance`**, créée par [`setup-audit-gpo.ps1`](setup-audit-gpo.ps1) (S09).
Liée à la racine `purplelab.local` (postes) **et** à l'OU `Domain Controllers` (ordre 1).

## Audit avancé (Advanced Audit Policy Configuration)

| Catégorie | Sous-catégorie | Réglage | Événements | Scénarios |
|---|---|---|---|---|
| Account Logon | Credential Validation | Réussite + Échec | 4776 | 1, 4 |
| Account Logon | Kerberos Authentication Service | Réussite + Échec | 4768, 4771 | 1, 2 |
| Account Logon | Kerberos Service Ticket Operations | Réussite + Échec | 4769 | 3 |
| Logon/Logoff | Logon | Réussite + Échec | 4624, 4625 | 1, 4 |
| Logon/Logoff | Logoff | Réussite | 4634 | — |
| Logon/Logoff | Account Lockout | Réussite | 4625 (verrouillé) | 1 (rejeu) |
| Logon/Logoff | Special Logon | Réussite | 4672 | 4, 5 |
| Detailed Tracking | Process Creation | Réussite | 4688 | tous |
| Account Management | User Account Management | Réussite + Échec | 4720, 4738, 4740, 4798 | 2, 3, 5 |
| Account Management | Security Group Management | Réussite + Échec | 4728, 4732, 4756, 4799 | 5 |
| Object Access | Other Object Access Events | Réussite | 4698 | 4 |
| Object Access | Detailed File Share | Réussite + Échec | 5145 | 5 |
| DS Access | Directory Service Access | Réussite + Échec | 4662 (nécessite une SACL) | 5 |
| DS Access | Directory Service Changes | Réussite | 5136 (nécessite une SACL) | 5 |

Les trois lignes Other Object Access Events, Detailed File Share et Directory Service Access ont été ajoutées le 23/11 pour le scénario 5. Quand une GPO définit l'audit avancé, elle remplace les réglages posés en local avec `auditpol` : toute nouvelle sous-catégorie passe donc par ce script, pas par une commande sur le poste.

## Autres paramètres de la GPO
- « Force audit policy subcategory settings » (`SCENoApplyLegacyAuditPolicy = 1`).
- « Include command line in process creation events » (`ProcessCreationIncludeCmdLine_Enabled = 1`).
- PowerShell : Script Block Logging (4104) + Module Logging `*` (4103).
- Journal Security : 512 Mo.

## Journal des recherches LDAP (DC01 uniquement)

L'event 1644 (journal `Directory Service`) décrit chaque recherche LDAP coûteuse ou inefficace : client, base, filtre, attributs demandés, contrôles serveur, nombre d'objets visités. Il ne passe pas par la GPO : le script le règle directement dans le registre de DC01, sans redémarrage.

| Valeur (sous `HKLM\SYSTEM\CurrentControlSet\Services\NTDS`) | Défaut | Lab |
|---|---|---|
| `Diagnostics\15 Field Engineering` | 0 | 5 |
| `Parameters\Expensive Search Results Threshold` | 10 000 | 1 |
| `Parameters\Inefficient Search Results Threshold` | 1 000 | 1 |
| `Parameters\Search Time Threshold (msecs)` | 30 000 | 100 |

Avec les seuils par défaut, un domaine de quelques dizaines d'objets ne produit aucun 1644. À 1, toute recherche est journalisée, ce qui reste supportable dans le lab mais pas en production. Le journal `Directory Service` doit aussi figurer dans la configuration de l'agent Wazuh de DC01, sinon les 1644 restent sur le DC.
