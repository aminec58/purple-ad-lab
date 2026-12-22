# config/ad/setup-vulns.ps1 — Phase 3 : vulnérabilisation VOLONTAIRE de purplelab.local
# Lab isolé uniquement. À exécuter APRÈS validation de la télémétrie,
#    puis snapshot clean-baseline-<date> sur chaque VM.
# Mots de passe volontairement faibles = documentés (but du lab).
#
# IDEMPOTENT : rejouable sans restaurer le snapshot pré-vulns.
#   - crée ce qui manque, ne plante pas sur "existe déjà",
#   - remet la baseline vulnérable en état (reset des mdp faibles,
#     comptes réactivés, SPN/délégation/ACL reposés).
# Les comptes leurres (S17, S18, S20) sont poses par setup-leurres.ps1, a lancer ensuite.
Import-Module ActiveDirectory
$ErrorActionPreference = "Stop"
$dom = Get-ADDomain
$dn  = $dom.DistinguishedName
$ou  = "OU=Lab,$dn"

function New-LabOU($nom, $path) {
  $existe = Get-ADOrganizationalUnit -Filter "Name -eq '$nom'" -SearchBase $path -SearchScope OneLevel -ErrorAction SilentlyContinue
  if (-not $existe) {
    New-ADOrganizationalUnit -Name $nom -Path $path -ProtectedFromAccidentalDeletion $false
    Write-Host "  OU creee : $nom"
  }
}

# --- OU ---
New-LabOU Lab $dn
"Utilisateurs","Services","Groupes" | ForEach-Object { New-LabOU $_ $ou }

function Set-LabUser($sam, $nom, $mdp, $sousOU) {
  $sec = ConvertTo-SecureString $mdp -AsPlainText -Force
  $u = Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
  if (-not $u) {
    New-ADUser -Name $nom -SamAccountName $sam -UserPrincipalName "$sam@purplelab.local" `
      -Path "OU=$sousOU,$ou" -Enabled $true -PasswordNeverExpires $true `
      -AccountPassword $sec
    Write-Host "  Compte cree : $sam"
  } else {
    # Remet le compte dans l'etat baseline (mdp faible, actif).
    Set-ADAccountPassword $sam -Reset -NewPassword $sec
    Set-ADUser $sam -Enabled $true -PasswordNeverExpires $true
    Write-Host "  Compte remis en etat : $sam"
  }
}
function New-StrongPwd { -join ((33..126) | Get-Random -Count 20 | ForEach-Object {[char]$_}) + "aA1!" }

# --- Utilisateurs ---
Set-LabUser j.dupont  "Julie Dupont"   "Automne2026!"   Utilisateurs   # spraying
Set-LabUser m.martin  "Marc Martin"    "Automne2026!"   Utilisateurs   # spraying
Set-LabUser l.bernard "Lucie Bernard"  (New-StrongPwd)  Utilisateurs
Set-LabUser s.petit   "Sami Petit"     (New-StrongPwd)  Utilisateurs
Set-LabUser a.roux    "Alex Roux"      "Password1"      Utilisateurs   # AS-REP
Set-LabUser svc-sql   "svc-sql"        "P@ssw0rd"       Services       # Kerberoasting
Set-LabUser svc-web   "svc-web"        "Welcome1"       Services       # délégation

# --- 1. Pas de verrouillage de compte (spraying illimité) ---
Set-ADDefaultDomainPasswordPolicy -Identity $dom.DNSRoot -LockoutThreshold 0 -MinPasswordLength 7

# --- 2. AS-REP roasting : pré-auth Kerberos désactivée ---
Set-ADAccountControl a.roux -DoesNotRequirePreAuth $true

# --- 3. Kerberoasting : SPN + RC4 forcé (hash plus rapide à casser) ---
#     -Replace est idempotent (pose la valeur voulue, pas de doublon de SPN).
Set-ADUser svc-sql -Replace @{
  'servicePrincipalName'         = 'MSSQLSvc/sql01.purplelab.local:1433'
  'msDS-SupportedEncryptionTypes'= 4
}

# --- 4. Délégation contrainte + transition de protocole vers le DC ---
Set-ADUser svc-web -Replace @{
  'servicePrincipalName'    = 'HTTP/web01.purplelab.local'
  'msDS-AllowedToDelegateTo'= @('cifs/DC01.purplelab.local','cifs/DC01')
}
Set-ADAccountControl svc-web -TrustedToAuthForDelegation $true

# --- 5. ACL abusive : Helpdesk a GenericAll sur svc-web ---
if (-not (Get-ADGroup -Filter "Name -eq 'Helpdesk'" -ErrorAction SilentlyContinue)) {
  New-ADGroup -Name Helpdesk -GroupScope Global -Path "OU=Groupes,$ou"
  Write-Host "  Groupe cree : Helpdesk"
}
if (-not (Get-ADGroupMember Helpdesk | Where-Object { $_.SamAccountName -eq 'j.dupont' })) {
  Add-ADGroupMember Helpdesk -Members j.dupont
}
# dsacls est additif : on purge l'ACE Helpdesk existant avant de le reposer (evite les doublons).
$svcWebDn = (Get-ADUser svc-web).DistinguishedName
dsacls $svcWebDn /R "PURPLELAB\Helpdesk" | Out-Null
dsacls $svcWebDn /G "PURPLELAB\Helpdesk:GA" | Out-Null

Write-Host "[+] Faiblesses posees (baseline vulnerable en etat)." -ForegroundColor Green
