# Artefacts Velociraptor

[Accueil](../../README.md) · [Catalogue des détections](../../detection/README.md)

Un artefact par scénario. Wazuh surveille en continu ; ces chasses se lancent à la demande, pour confirmer une attaque ou retrouver ce que les journaux ne montrent pas.

| Artefact | Ce qu'il cherche | À lancer sur | Scénario |
|---|---|---|---|
| [`PasswordSpray`](Custom.PurpleLab.PasswordSpray.yaml) | Les adresses qui ont échoué sur au moins 4 comptes distincts | DC01 | [1](../../docs/03-scenarios/01-password-spraying.md) |
| [`ASREPRoast`](Custom.PurpleLab.ASREPRoast.yaml) | Les TGT délivrés sans pré-authentification et les comptes exposés | DC01 | [2](../../docs/03-scenarios/02-asrep-roasting.md) |
| [`Kerberoast`](Custom.PurpleLab.Kerberoast.yaml) | Les tickets de service en RC4 et les comptes à SPN | DC01 | [3](../../docs/03-scenarios/03-kerberoasting.md) |
| [`PassTheHash`](Custom.PurpleLab.PassTheHash.yaml) | Les outils d'attaque exécutés, d'après le Prefetch et l'Amcache | CLIENT01, CLIENT02 | [4](../../docs/03-scenarios/04-pass-the-hash.md) |
| [`PathToDA`](Custom.PurpleLab.PathToDA.yaml) | Les fichiers laissés par SharpHound, son exécution et les droits dangereux dans l'annuaire | CLIENT01 | [5](../../docs/03-scenarios/05-path-to-da.md) |

Dans le dépôt, chaque nom complet commence par `Custom.PurpleLab.`.

Pour en utiliser un, coller le contenu du fichier YAML dans un nouvel artefact de la console Velociraptor, puis lancer une collecte sur la machine indiquée. `ASREPRoast`, `Kerberoast` et `PathToDA` exécutent PowerShell et déclarent la permission `EXECVE`.
