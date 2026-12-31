# Configuration du lab

[Accueil](../README.md) · [Documentation](../docs/README.md)

Dans l'ordre d'utilisation. Tous ces scripts sont prévus pour un lab isolé.

| Étape | Fichier | Machine | Rôle |
|---|---|---|---|
| 1 | [`gpo/setup-audit-gpo.ps1`](gpo/setup-audit-gpo.ps1) | DC01 | Crée la GPO d'audit ([détail des réglages](gpo/audit-policy.md)) |
| 2 | [`sysmon/`](sysmon/README.md) | Postes et DC01 | Configurations Sysmon |
| 3 | [`ad/setup-vulns.ps1`](ad/setup-vulns.ps1) | DC01 | Pose les faiblesses exploitées par les scénarios |
| 4 | [`ad/setup-leurres.ps1`](ad/setup-leurres.ps1) | DC01 | Pose les trois comptes leurres ; `-Verifier` contrôle sans rien écrire |

Deux scripts servent à part :

- [`ad/s20-leurre-acl.ps1`](ad/s20-leurre-acl.ps1) : le leurre du scénario 5 seul, déjà couvert par `setup-leurres.ps1`.
- [`clients/setup-rdp-client01.ps1`](clients/setup-rdp-client01.ps1) : ouvre le bureau à distance sur CLIENT01 pour `j.dupont` ; `-Retirer` le referme.

`setup-vulns.ps1` peut être relancé entre deux scénarios pour revenir à l'état vulnérable.
