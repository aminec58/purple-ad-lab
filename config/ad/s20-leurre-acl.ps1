# config/ad/s20-leurre-acl.ps1 : leurre d'ACL pour le scenario 5 (chemin vers Domain Admin)
# A executer sur DC01, en administrateur du domaine.
#
# Cree un compte desactive et attirant (adm-sauvegarde) dans OU=Services,OU=Lab
# et pose sur cet objet une SACL : audit en succes de la lecture de proprietes
# par Tout le monde (S-1-1-0). Un SharpHound / BloodHound qui enumere l'annuaire
# lit l'objet et provoque un evenement 4662 sur DC01.
#
# Prerequis d'audit : la SACL ne produit des 4662 que si la sous-categorie
# "Acces au service d'annuaire" (Audit Directory Service Access) est auditee en
# succes. C'est deja le cas via config/gpo/setup-audit-gpo.ps1 (GUID 923b, succes
# et echec). Sans cela, aucun evenement.
#
# IDEMPOTENT : ne recree ni le compte ni la regle d'audit si elles existent.
# Retour arriere : Remove-ADUser adm-sauvegarde, ou restaurer le snapshot DC.
Import-Module ActiveDirectory
$ErrorActionPreference = "Stop"
$dom = Get-ADDomain
$dn  = $dom.DistinguishedName
$ouServices = "OU=Services,OU=Lab,$dn"
$sam = "adm-sauvegarde"

# Mot de passe aleatoire long (jamais affiche, jamais stocke).
function New-RandomPwd {
  $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  $jeu = ([char[]](33..126))
  $b = New-Object byte[] 1
  $c = for ($i = 0; $i -lt 40; $i++) { do { $rng.GetBytes($b) } while ($b[0] -ge 190); $jeu[$b[0] % $jeu.Count] }
  (-join $c) + "aA1!"
}

# --- 1. Compte leurre desactive ---
$u = Get-ADUser -Filter "SamAccountName -eq '$sam'" -ErrorAction SilentlyContinue
if (-not $u) {
  $sec = ConvertTo-SecureString (New-RandomPwd) -AsPlainText -Force
  New-ADUser -Name $sam -SamAccountName $sam -UserPrincipalName "$sam@purplelab.local" `
    -Path $ouServices -Description "Compte de sauvegarde (legacy)" `
    -AccountPassword $sec -Enabled $false -PasswordNeverExpires $true
  Write-Host "  Leurre cree : $sam (desactive)"
} else {
  Write-Host "  Leurre deja present : $sam"
}
$u = Get-ADUser $sam -Properties ObjectGUID
$leurreDn = $u.DistinguishedName

# --- 2. SACL : audit succes, Tout le monde, ReadProperty, sans heritage ---
$tous = New-Object System.Security.Principal.SecurityIdentifier("S-1-1-0")
$acl  = Get-Acl "AD:$leurreDn" -Audit
$existe = $acl.GetAuditRules($true, $false, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
  $_.IdentityReference -eq $tous -and
  ($_.ActiveDirectoryRights -band [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty) -and
  ($_.AuditFlags -band [System.Security.AccessControl.AuditFlags]::Success) -and
  $_.InheritanceType -eq [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None
}
if (-not $existe) {
  $regle = New-Object System.DirectoryServices.ActiveDirectoryAuditRule(
    $tous,
    [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty,
    [System.Security.AccessControl.AuditFlags]::Success,
    [System.DirectoryServices.ActiveDirectorySecurityInheritance]::None)
  $acl.AddAuditRule($regle)
  Set-Acl -Path "AD:$leurreDn" -AclObject $acl
  Write-Host "  SACL posee (Tout le monde, ReadProperty, succes)"
} else {
  Write-Host "  SACL deja presente"
}

# --- 3. Infos pour la regle Wazuh 4662 (objectName = %{GUID}) ---
Write-Host "[+] Leurre en place." -ForegroundColor Green
Write-Host "    DN         : $leurreDn"
Write-Host "    objectGUID : $($u.ObjectGUID)"
