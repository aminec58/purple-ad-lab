# remediation/s20-remediation-path-to-da.ps1 : casse le chemin vers Domain Admin (scenario 5)
# A executer sur DC01, en administrateur du domaine.
#
#   .\s20-remediation-path-to-da.ps1             applique la remediation
#   .\s20-remediation-path-to-da.ps1 -Verifier   affiche l'etat, ne change rien
#
# Actions sur svc-web :
#   a) retrait de l'ACE GenericAll du groupe PURPLELAB\Helpdesk,
#   b) delegation contrainte videe (msDS-AllowedToDelegateTo) et transition
#      de protocole coupee (TrustedToAuthForDelegation = false),
#   c) compte marque "sensible et ne peut pas etre delegue".
#
# IDEMPOTENT : rejouable sans effet de bord.
# Retour a l'etat vulnerable : relancer config/ad/setup-vulns.ps1 (idempotent
# depuis e1af82a, il repose ACL et delegation), ou restaurer le snapshot DC
# clean-baseline-2026-11-23.
param([switch]$Verifier)
Import-Module ActiveDirectory
$ErrorActionPreference = "Stop"

$svc = Get-ADUser svc-web -Properties 'msDS-AllowedToDelegateTo', TrustedToAuthForDelegation, AccountNotDelegated
$svcWebDn = $svc.DistinguishedName

function Show-Etat {
  Write-Host "--- Etat de svc-web ---"
  $u = Get-ADUser svc-web -Properties 'msDS-AllowedToDelegateTo', TrustedToAuthForDelegation, AccountNotDelegated
  Write-Host "  msDS-AllowedToDelegateTo     : $(@($u.'msDS-AllowedToDelegateTo') -join ', ')"
  Write-Host "  TrustedToAuthForDelegation   : $($u.TrustedToAuthForDelegation)"
  Write-Host "  AccountNotDelegated          : $($u.AccountNotDelegated)"
  Write-Host "  ACE restantes de Helpdesk :"
  $ace = (Get-Acl "AD:$($u.DistinguishedName)").Access | Where-Object { $_.IdentityReference -like '*\Helpdesk' }
  if ($ace) {
    $ace | ForEach-Object { Write-Host "    $($_.IdentityReference) : $($_.ActiveDirectoryRights) ($($_.AccessControlType))" }
  } else {
    Write-Host "    aucune"
  }
}

if ($Verifier) {
  Show-Etat
  return
}

# --- a) Retrait de l'ACE Helpdesk (meme mecanique dsacls que setup-vulns.ps1) ---
dsacls $svcWebDn /R "PURPLELAB\Helpdesk" | Out-Null
Write-Host "  ACE Helpdesk retiree sur svc-web"

# --- b) Delegation contrainte supprimee ---
Set-ADAccountControl svc-web -TrustedToAuthForDelegation $false
Set-ADUser svc-web -Clear 'msDS-AllowedToDelegateTo'
Write-Host "  Delegation videe"

# --- c) Compte sensible, non delegable (aucun autre usage dans le lab) ---
Set-ADAccountControl svc-web -AccountNotDelegated $true
Write-Host "  svc-web marque non delegable"

Write-Host "[+] Chemin vers Domain Admin coupe." -ForegroundColor Green
Show-Etat
