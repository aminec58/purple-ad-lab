# config/ad/setup-leurres.ps1 : comptes leurres du lab purplelab.local (S17, S18, S20)
# Lab isole uniquement. A lancer sur DC01, en administrateur du domaine,
# APRES setup-vulns.ps1.
#
#   .\setup-leurres.ps1             pose les leurres ou les remet dans l'etat voulu
#   .\setup-leurres.ps1 -Verifier   controle sans rien ecrire
#
# Leurres et regles Wazuh alimentees :
#   svc-legacy-backup  (S17)  sans pre-authentification Kerberos   regle 100121
#   svc-mssql-legacy   (S18)  SPN MSSQL, RC4                       regle 100132
#   adm-sauvegarde     (S20)  desactive, SACL d'audit en lecture   regle 100157
#
# IDEMPOTENT : rejouable, cree ce qui manque et remet les reglages en place.
# Mot de passe des leurres : aleatoire, 32 caracteres, jamais affiche ni stocke.
# Il n'est pose qu'a la creation du compte.
#
# La regle 100157 matche l'objectGUID d'adm-sauvegarde : si le compte est
# recree, mettre a jour detection/wazuh-rules/path-to-da.xml.
# La SACL ne produit des 4662 que si "Audit Directory Service Access" est audite
# en succes (config/gpo/setup-audit-gpo.ps1).
# Lancer ce script (avec ou sans -Verifier) lit adm-sauvegarde : une alerte
# 100157 au nom de l'administrateur est alors normale.
#Requires -Modules ActiveDirectory
param([switch]$Verifier)

Import-Module ActiveDirectory
$ErrorActionPreference = 'Stop'
$dn = (Get-ADDomain).DistinguishedName
$ou = "OU=Lab,$dn"
$ouServices = "OU=Services,$ou"
$GuidRegle = 'f3bf003c-48a1-4455-95ea-ca8a2ef15326'   # regle 100157
$SpnSql = 'MSSQLSvc/sqlbak01.purplelab.local:1433'
$Tous = New-Object System.Security.Principal.SecurityIdentifier('S-1-1-0')

function New-LabOU($nom, $path) {
  $existe = Get-ADOrganizationalUnit -Filter "Name -eq '$nom'" -SearchBase $path -SearchScope OneLevel -ErrorAction SilentlyContinue
  if (-not $existe) {
    New-ADOrganizationalUnit -Name $nom -Path $path -ProtectedFromAccidentalDeletion $false
    Write-Host "  OU creee : $nom"
  }
}

# 32 caracteres : 28 tires au sort (generateur cryptographique) + un par classe.
function New-RandomPwd {
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $jeu = [char[]](33..126)
  $b = New-Object byte[] 1
  # Rejet des octets >= 188 (2 x 94) pour ne pas biaiser le tirage.
  $c = for ($i = 0; $i -lt 28; $i++) { do { $rng.GetBytes($b) } while ($b[0] -ge 188); $jeu[$b[0] % $jeu.Count] }
  (-join $c) + 'aA1!'
}

function Get-Leurre($sam) {
  Get-ADUser -Filter "SamAccountName -eq '$sam'" -Properties Description, DoesNotRequirePreAuth,
    PasswordNeverExpires, ServicePrincipalName, 'msDS-SupportedEncryptionTypes', ObjectGUID
}

# Cree le compte s'il manque, puis remet les reglages communs.
function Set-Leurre($sam, $description, $actif) {
  $u = Get-Leurre $sam
  if (-not $u) {
    $sec = ConvertTo-SecureString (New-RandomPwd) -AsPlainText -Force
    New-ADUser -Name $sam -SamAccountName $sam -UserPrincipalName "$sam@purplelab.local" `
      -Path $ouServices -Description $description -AccountPassword $sec `
      -Enabled $actif -PasswordNeverExpires $true
    Write-Host "  Leurre cree : $sam"
  } else {
    Write-Host "  Leurre deja present : $sam"
    # Un deplacement conserve l'objectGUID et la SACL.
    if ($u.DistinguishedName -notlike "*,$ouServices") {
      Move-ADObject -Identity $u.ObjectGUID -TargetPath $ouServices
      Write-Host "  Replace dans OU=Services : $sam"
    }
  }
  # PasswordNeverExpires : un mot de passe expire ferait echouer la demande de
  # ticket (les regles 100120/100121 exigent un statut 0x0).
  Set-ADUser $sam -Description $description -Enabled $actif -PasswordNeverExpires $true
}

function Test-SaclLecture($leurreDn) {
  $acl = Get-Acl "AD:$leurreDn" -Audit
  [bool]($acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
    $_.IdentityReference -eq $Tous -and
    ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty) -and
    ($_.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) -and
    $_.InheritanceType -eq [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
  })
}

function Show-AlerteGuid($guid) {
  if ("$guid" -ne $GuidRegle) {
    Write-Warning "objectGUID d'adm-sauvegarde different de celui de la regle 100157."
    Write-Warning "  regle  : $GuidRegle"
    Write-Warning "  compte : $guid"
    Write-Warning "Mettre a jour detection/wazuh-rules/path-to-da.xml et redeployer la regle."
  }
}

# --- Verification seule (aucune ecriture) ---
if ($Verifier) {
  foreach ($sam in 'svc-legacy-backup', 'svc-mssql-legacy', 'adm-sauvegarde') {
    Write-Host "== $sam"
    $u = Get-Leurre $sam
    if (-not $u) {
      Write-Host "  Existe                : NON"
      continue
    }
    try {
      if (Test-SaclLecture $u.DistinguishedName) { $sacl = 'presente' } else { $sacl = 'absente' }
    } catch { $sacl = 'illisible (droits insuffisants ?)' }
    Write-Host "  Existe                : oui"
    Write-Host "  DN                    : $($u.DistinguishedName)"
    Write-Host "  Enabled               : $($u.Enabled)"
    Write-Host "  DoesNotRequirePreAuth : $($u.DoesNotRequirePreAuth)"
    Write-Host "  PasswordNeverExpires  : $($u.PasswordNeverExpires)"
    Write-Host "  SPN                   : $($u.ServicePrincipalName -join ', ')"
    Write-Host "  SupportedEncTypes     : $($u.'msDS-SupportedEncryptionTypes')"
    Write-Host "  ACE d'audit (lecture) : $sacl"
    if ($sam -eq 'adm-sauvegarde') {
      Write-Host "  objectGUID            : $($u.ObjectGUID)"
      Show-AlerteGuid $u.ObjectGUID
    }
  }
  return
}

# --- OU (normalement deja creees par setup-vulns.ps1) ---
New-LabOU Lab $dn
New-LabOU Services $ou

# --- 1. S17 : leurre AS-REP roasting (regle 100121) ---
Set-Leurre 'svc-legacy-backup' 'Sauvegarde legacy' $true
Set-ADAccountControl svc-legacy-backup -DoesNotRequirePreAuth $true

# --- 2. S18 : leurre Kerberoasting (regle 100132), SPN + RC4 ---
Set-Leurre 'svc-mssql-legacy' 'Instance SQL legacy (sauvegardes)' $true
Set-ADAccountControl svc-mssql-legacy -DoesNotRequirePreAuth $false
Set-ADUser svc-mssql-legacy -Replace @{
  'servicePrincipalName'          = $SpnSql
  'msDS-SupportedEncryptionTypes' = 4
}

# --- 3. S20 : leurre d'ACL (regle 100157), desactive + SACL sans heritage ---
Set-Leurre 'adm-sauvegarde' 'Compte de sauvegarde (legacy)' $false
Set-ADAccountControl adm-sauvegarde -DoesNotRequirePreAuth $false
$u = Get-Leurre 'adm-sauvegarde'
$leurreDn = $u.DistinguishedName
if (-not (Test-SaclLecture $leurreDn)) {
  $acl = Get-Acl "AD:$leurreDn" -Audit
  $regle = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    $Tous,
    [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
    [System.Security.AccessControl.AuditFlags]::Success,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
  $acl.AddAuditRule($regle)
  Set-Acl -Path "AD:$leurreDn" -AclObject $acl
  Write-Host "  SACL posee (Tout le monde, ReadProperty, succes)"
} else {
  Write-Host "  SACL deja presente"
}

Write-Host "[+] Leurres en place. Controle : .\setup-leurres.ps1 -Verifier" -ForegroundColor Green
Write-Host "    objectGUID adm-sauvegarde : $($u.ObjectGUID)"
Show-AlerteGuid $u.ObjectGUID
