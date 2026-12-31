# Scénarios

[Accueil](../../README.md) · [Documentation](../README.md)

Les scénarios se lisent dans l'ordre, mais chaque page se suffit. Le plan est le même partout : la faiblesse, l'attaque, ce que Wazuh voyait, la chasse avec Velociraptor, la remédiation, le rejeu, puis ce que j'ai appris et les limites.

| # | Scénario | L'attaquant part de | Il obtient | Machines en jeu |
|---|---|---|---|---|
| 1 | [Password spraying](01-password-spraying.md) | Une liste de comptes | Deux comptes du domaine | DC01, Kali, SIEM |
| 2 | [AS-REP roasting](02-asrep-roasting.md) | Une liste de comptes, sans mot de passe | Le mot de passe de `a.roux`, cassé hors ligne | DC01, Kali, SIEM |
| 3 | [Kerberoasting](03-kerberoasting.md) | N'importe quel compte du domaine | Le mot de passe du compte de service `svc-sql` | DC01, Kali, SIEM |
| 4 | [Pass-the-Hash](04-pass-the-hash.md) | Un poste où il est administrateur local | L'accès au second poste, sans mot de passe | CLIENT01, CLIENT02, Kali, SIEM |
| 5 | [Chemin vers Domain Admin](05-path-to-da.md) | Le compte `j.dupont` | La carte du chemin jusqu'à DC01 | DC01, CLIENT01, Kali, SIEM |

Avant le premier scénario, le lab doit être [déployé](../01-deploiement-infra.md) et la [télémétrie](../02-telemetrie.md) vérifiée. Les faiblesses exploitées sont décrites dans l'[architecture](../00-architecture.md#faiblesses-introduites-sur-le-dc-matière-des-5-scénarios).
