# config/clients/setup-rdp-client01.ps1 : bureau a distance sur CLIENT01 (Acte 2)
# OUVERTURE VOLONTAIRE, lab isole uniquement (VMnet2 host-only, 10.10.10.0/24).
# Elle sert d'acces initial avec un compte valide, j.dupont (T1078, T1021.001).
# A lancer sur CLIENT01, en administrateur local.
#
#   .\setup-rdp-client01.ps1             ouvre le RDP ou le remet dans l'etat voulu
#   .\setup-rdp-client01.ps1 -Verifier   releve l'etat sans rien ecrire
#   .\setup-rdp-client01.ps1 -Retirer    referme : RDP desactive, regles pare-feu
#                                        du script supprimees, j.dupont sorti du
#                                        groupe des utilisateurs du Bureau a distance
#
# Le groupe de regles pare-feu integre "Bureau a distance" n'est pas active : deux
# regles propres au lab limitent le port 3389 au reseau 10.10.10.0/24.
# NLA reste active. IDEMPOTENT : rejouable.
param([switch]$Verifier, [switch]$Retirer)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$Compte = 'PURPLELAB\j.dupont'
$SidGroupe = 'S-1-5-32-555'   # utilisateurs du Bureau a distance (nom localise)
$Reseau = '10.10.10.0/24'
$Port = 3389
$CleTS = 'HKLM:\System\CurrentControlSet\Control\Terminal Server'
$CleRdp = "$CleTS\WinStations\RDP-Tcp"
$GroupeIntegre = '@FirewallAPI.dll,-28752'   # regles integrees Bureau a distance
$Regles = [ordered]@{ 'PurpleLab-RDP-TCP' = 'TCP'; 'PurpleLab-RDP-UDP' = 'UDP' }

# --- Garde-fous ---
if ($Verifier -and $Retirer) { throw "-Verifier et -Retirer ne se combinent pas." }
if ($env:COMPUTERNAME -ne 'CLIENT01') {
  throw "Script reserve a CLIENT01 (machine courante : $env:COMPUTERNAME)."
}
$identite = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object System.Security.Principal.WindowsPrincipal($identite)
if (-not $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "A lancer dans une session elevee (administrateur local)."
}

# SID du compte, ou $null s'il ne se resout pas (DC eteint, horloge decalee).
function Get-SidCompte {
  try {
    $nt = New-Object System.Security.Principal.NTAccount($Compte)
    $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
  } catch { $null }
}

# SID des membres du groupe. Get-LocalGroupMember echoue sur des SID orphelins :
# repli sur ADSI.
function Get-SidMembres {
  try {
    Get-LocalGroupMember -SID $SidGroupe | ForEach-Object { $_.SID.Value }
  } catch {
    $sid = New-Object System.Security.Principal.SecurityIdentifier($SidGroupe)
    $nom = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
    $groupe = [ADSI]"WinNT://$env:COMPUTERNAME/$nom,group"
    foreach ($m in @($groupe.Invoke('Members'))) {
      $octets = $m.GetType().InvokeMember('objectSid', 'GetProperty', $null, $m, $null)
      (New-Object System.Security.Principal.SecurityIdentifier($octets, 0)).Value
    }
  }
}

function Show-Etat {
  $deny = (Get-ItemProperty $CleTS).fDenyTSConnections
  $nla = (Get-ItemProperty $CleRdp).UserAuthentication
  $ecoute = Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
  Write-Host "  RDP active            : $(if ($deny -eq 0) { 'oui' } else { 'non' })"
  Write-Host "  NLA                   : $(if ($nla -eq 1) { 'active' } else { 'INACTIVE' })"
  Write-Host "  Service TermService   : $((Get-Service TermService).Status)"
  Write-Host "  Ecoute TCP $Port       : $(if ($ecoute) { 'oui' } else { 'non' })"
  foreach ($nom in $Regles.Keys) {
    $r = Get-NetFirewallRule -Name $nom -ErrorAction SilentlyContinue
    if (-not $r) {
      Write-Host "  Regle $nom : absente"
      continue
    }
    $p = $r | Get-NetFirewallPortFilter
    $a = $r | Get-NetFirewallAddressFilter
    Write-Host "  Regle $nom : activee $($r.Enabled), $($r.Direction) $($r.Action), $($p.Protocol)/$($p.LocalPort), source $($a.RemoteAddress -join ', '), profils $($r.Profile)"
  }
  $integrees = @(Get-NetFirewallRule -Group $GroupeIntegre -ErrorAction SilentlyContinue |
    Where-Object { $_.Enabled -eq 'True' })
  Write-Host "  Regles integrees RDP  : $($integrees.Count) activee(s) (attendu : 0)"
  $sidCompte = Get-SidCompte
  if (-not $sidCompte) {
    Write-Host "  $Compte membre : indetermine (compte non resolu, DC joignable ?)"
  } elseif (@(Get-SidMembres) -contains $sidCompte) {
    Write-Host "  $Compte membre : oui"
  } else {
    Write-Host "  $Compte membre : non"
  }
}

# --- Verification seule (aucune ecriture) ---
if ($Verifier) {
  Show-Etat
  return
}

# --- Retrait ---
if ($Retirer) {
  Set-ItemProperty $CleTS -Name fDenyTSConnections -Value 1 -Type DWord
  Write-Host "  RDP desactive"
  foreach ($nom in $Regles.Keys) {
    if (Get-NetFirewallRule -Name $nom -ErrorAction SilentlyContinue) {
      Remove-NetFirewallRule -Name $nom
      Write-Host "  Regle supprimee : $nom"
    }
  }
  # En dernier : seule etape qui depend de la resolution du compte de domaine.
  $sidCompte = Get-SidCompte
  if (-not $sidCompte) {
    throw "RDP referme, mais $Compte non resolu : relancer -Retirer avec le DC joignable."
  }
  if (@(Get-SidMembres) -contains $sidCompte) {
    Remove-LocalGroupMember -SID $SidGroupe -Member $sidCompte
    Write-Host "  $Compte retire du groupe"
  }
  Write-Host "[+] Bureau a distance referme."
  Show-Etat
  return
}

# --- Application ---
# Compte verifie avant toute ecriture : pas d'ouverture a moitie si le DC manque.
$sidCompte = Get-SidCompte
if (-not $sidCompte) { throw "$Compte non resolu : DC01 joignable et horloge a l'heure ?" }

# NLA d'abord, pour ne jamais ouvrir sans elle.
Set-ItemProperty $CleRdp -Name UserAuthentication -Value 1 -Type DWord

# Regles : creees si absentes, sinon remises dans l'etat voulu.
foreach ($nom in $Regles.Keys) {
  $valeurs = @{
    Direction     = 'Inbound'
    Action        = 'Allow'
    Enabled       = 'True'
    Profile       = 'Any'
    Protocol      = $Regles[$nom]
    LocalPort     = $Port
    RemotePort    = 'Any'
    LocalAddress  = 'Any'
    RemoteAddress = $Reseau
    Program       = 'Any'
    Service       = 'Any'
  }
  if (Get-NetFirewallRule -Name $nom -ErrorAction SilentlyContinue) {
    Set-NetFirewallRule -Name $nom @valeurs
    Write-Host "  Regle remise en etat : $nom"
  } else {
    New-NetFirewallRule -Name $nom -DisplayName $nom @valeurs | Out-Null
    Write-Host "  Regle creee : $nom"
  }
}

if (@(Get-SidMembres) -contains $sidCompte) {
  Write-Host "  $Compte deja membre du groupe"
} else {
  try {
    Add-LocalGroupMember -SID $SidGroupe -Member $Compte
    Write-Host "  $Compte ajoute au groupe"
  } catch [Microsoft.PowerShell.Commands.MemberExistsException] {
    Write-Host "  $Compte deja membre du groupe"
  }
}

Set-ItemProperty $CleTS -Name fDenyTSConnections -Value 0 -Type DWord
if ((Get-Service TermService).Status -ne 'Running') { Start-Service TermService }
Write-Host "  RDP active, service TermService demarre"

Write-Host "[+] Bureau a distance ouvert pour $Compte depuis $Reseau." -ForegroundColor Green
Write-Host "    Refermer : .\setup-rdp-client01.ps1 -Retirer"
Show-Etat
