# Catalogue des détections

Les règles Wazuh sont écrites pour le lab. Les règles Sigma reprennent la même logique sous une forme indépendante du SIEM ; seule leur syntaxe est vérifiée. `100142` n'a pas d'équivalent Sigma.

« Validée » veut dire que la règle s'est déclenchée sur l'attaque réelle dans le lab, avec la preuve dans la page du scénario.

| Règle | Niveau | Ce qu'elle détecte | Source | ATT&CK | État |
|---|---|---|---|---|---|
| `100101` | 5 | Échec de pré-authentification Kerberos, base de `100111` | 4771 | T1110 | Validée |
| `100110` | 12 | Spraying NTLM : une adresse, plusieurs comptes | 4625 | T1110.003 | Validée |
| `100111` | 12 | Spraying Kerberos : une adresse, plusieurs comptes | 4771 | T1110.003 | Validée |
| `100120` | 12 | TGT délivré sans pré-authentification | 4768 | T1558.004 | Validée |
| `100121` | 15 | Même demande sur le leurre `svc-legacy-backup` | 4768 | T1558.004 | Validée |
| `100130` | 12 | Ticket de service en RC4 pour un compte utilisateur | 4769 | T1558.003 | Validée |
| `100131` | 14 | Plusieurs services demandés en RC4 par la même adresse | 4769 | T1558.003 | Validée |
| `100132` | 15 | Ticket demandé pour le leurre `svc-mssql-legacy` | 4769 | T1558.003 | Validée |
| `100140` | 12 | Logon réseau NTLM hors compte machine | 4624 | T1550.002 | Validée |
| `100141` | 14 | Accès à la mémoire de LSASS | Sysmon 10 | T1003.001 | Non validée |
| `100142` | 12 | Création d'une tâche planifiée | 4698 | T1053.005 | Non validée |
| `100150` | 12 | SharpHound, reconnu même renommé | Sysmon 1 | T1087.002 | Validée |
| `100151` | 12 | Ligne de commande de collecte BloodHound | Sysmon 1 | T1087.002 | Validée |
| `100152` | 3 | Groupe local énuméré, base de `100153` | 4799 | T1069.001 | Validée |
| `100153` | 12 | Rafale d'énumérations de groupes locaux | 4799 | T1069.001, T1087.002 | Validée |
| `100154` | 3 | Pipe RPC ouvert sur `IPC$`, base de `100155` | 5145 | T1087.002 | Validée |
| `100155` | 10 | Rafale d'ouvertures de pipes RPC | 5145 | T1087.002, T1049 | Validée |
| `100156` | 10 | Lecture LDAP des ACL par un compte utilisateur | 1644 | T1087.002 | Validée |
| `100157` | 12 | Lecture du leurre `adm-sauvegarde` | 4662 | T1087.002 | Validée |

## Fichiers par scénario

| Scénario | Wazuh | Sigma | Velociraptor |
|---|---|---|---|
| [1. Password spraying](../docs/03-scenarios/01-password-spraying.md) | [règles](wazuh-rules/password-spraying.xml) | [règles](sigma/password-spraying.yml) | [artefact](../hunting/velociraptor/Custom.PurpleLab.PasswordSpray.yaml) |
| [2. AS-REP roasting](../docs/03-scenarios/02-asrep-roasting.md) | [règles](wazuh-rules/asrep-roasting.xml) | [règles](sigma/asrep-roasting.yml) | [artefact](../hunting/velociraptor/Custom.PurpleLab.ASREPRoast.yaml) |
| [3. Kerberoasting](../docs/03-scenarios/03-kerberoasting.md) | [règles](wazuh-rules/kerberoasting.xml) | [règles](sigma/kerberoasting.yml) | [artefact](../hunting/velociraptor/Custom.PurpleLab.Kerberoast.yaml) |
| [4. Pass-the-Hash](../docs/03-scenarios/04-pass-the-hash.md) | [règles](wazuh-rules/pass-the-hash.xml) | [règles](sigma/pass-the-hash.yml) | [artefact](../hunting/velociraptor/Custom.PurpleLab.PassTheHash.yaml) |
| [5. Chemin vers Domain Admin](../docs/03-scenarios/05-path-to-da.md) | [règles](wazuh-rules/path-to-da.xml) | [règles](sigma/path-to-da.yml) | [artefact](../hunting/velociraptor/Custom.PurpleLab.PathToDA.yaml) |

## Limites connues

- **Spraying lent** : `100110` et `100111` corrèlent sur 5 minutes. Un essai toutes les dix minutes passe en dessous.
- **Seuils de lab** : ils sont calés pour quelques comptes et seraient à relever sur un vrai domaine.
- **AES** : `100130` et `100131` ne voient que le RC4. Le leurre `100132` ne dépend pas du chiffrement.
- **Faux positifs de `100140`** : tout logon réseau NTLM la déclenche, y compris légitime. Le scénario 5 en montre deux.
- **Répétitions** : une seule collecte SharpHound a produit 17 alertes `100156`. Il manque un délai pendant lequel la règle ignore les répétitions.
- **`100141`** : elle demande une configuration Sysmon qui journalise les accès à LSASS, et n'a encore jamais été déclenchée.
- **`100142`** : aucun 4698 n'est remonté au rejeu du scénario 4.

## Déployer les règles Wazuh

Copier le contenu des fichiers de `wazuh-rules/` dans `/var/ossec/etc/rules/local_rules.xml` sur le SIEM, puis redémarrer le manager :

```bash
sudo systemctl restart wazuh-manager
```

La règle `100157` contient l'objectGUID du compte `adm-sauvegarde`, propre à chaque domaine. [`setup-leurres.ps1`](../config/ad/setup-leurres.ps1) affiche la valeur à reporter, dans la règle Wazuh comme dans la règle Sigma.
