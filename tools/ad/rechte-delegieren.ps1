<#
SPDX-License-Identifier: AGPL-3.0-only

.SYNOPSIS
  Delegiert dem Dienstkonto von OpenExclusa genau die Rechte, die es braucht,
  auf ausgewählten Organisationseinheiten. Prüft vorher, ob das Konto zu viel
  darf, und zeigt hinterher, was gesetzt ist.

.DESCRIPTION
  OpenExclusa liest und ändert Konten nur in OUs, die in der Oberfläche
  freigegeben sind. Damit das im AD auch klappt, braucht das Dienstkonto
  delegierte Rechte auf genau diesen OUs, nie Domänen-Admin oder
  Konten-Operatoren.

  Modus "Lesen" (OU nur zum Lesen freigegeben):
    nichts zu tun: Authentifizierte Benutzer dürfen Konten im AD lesen. Das
    Skript prüft nur, dass das Konto die OU sieht.

  Modus "Aendern" (OU zum Ändern freigegeben), auf Benutzerobjekten darunter:
    - Benutzer anlegen (nicht löschen)
    - Kennwort zurücksetzen (erweitertes Recht)
    - lockoutTime, userAccountControl, pwdLastSet, accountExpires lesen und
      schreiben (entsperren, deaktivieren, Kennwortwechsel, Ablaufdatum)
    - Angaben schreiben: givenName, sn, displayName, mail, title,
      department, telephoneNumber, mobile, physicalDeliveryOfficeName,
      description, userPrincipalName, sAMAccountName
    Alles nur für Objekte der Klasse "user", vererbt an untergeordnete OUs.

  Modus "GruppenAnlegen" (OU, in der Admins aus OpenExclusa Gruppen anlegen):
    - Objekte der Klasse "group" in der OU und darunter anlegen (kein Löschen)
    Zusätzlich zum Modus "Gruppen", wenn OpenExclusa die neuen Gruppen auch
    vergeben soll.

  Modus "Gruppen" (OU mit Gruppen, die OpenExclusa beim Anlegen zuordnet):
    - "member" an Gruppenobjekten darunter schreiben
    Das gilt für JEDE Gruppe in dieser OU und darunter. In eine solche OU
    gehören deshalb nur Gruppen, die der First Level vergeben soll: keine
    Gruppen, die in OpenExclusa eine Rolle vergeben, keine Admin-Gruppen des
    Hauses, keine Gruppen von Dienstkonten. OpenExclusa schützt, was es
    erkennt oder was auf der Schutzliste steht; das Recht im Verzeichnis
    besteht trotzdem.

  Modus "Verschieben" (zusätzlich zu "Aendern", nur wenn der Wechsel
  zwischen OUs genutzt wird), auf jeder beteiligten OU:
    - Benutzer aus der OU entfernen (Löschen untergeordneter Benutzer; nötig
      für das Verschieben, OpenExclusa selbst löscht keine Konten)
    - "name" und "cn" an Benutzern darunter schreiben (Umbenennen beim
      Verschieben, der Name bleibt gleich)

  Die Rechte werden über die festen GUIDs des Schemas gesetzt, nicht über
  Anzeigenamen. Das Skript funktioniert daher auch auf deutschsprachigen
  Domänencontrollern. Es entfernt nichts, was es nicht selbst angelegt hat,
  außer mit -Entfernen (dann genau seine eigenen Einträge).

  Voraussetzungen: Windows PowerShell 5.1 oder PowerShell 7, Modul
  ActiveDirectory (RSAT), ausgeführt von einem Konto, das die Berechtigungen
  der OUs ändern darf (z. B. Domänen-Admin, einmalig für die Einrichtung).

.PARAMETER Dienstkonto
  sAMAccountName des Dienstkontos, z. B. svc-exclusa.

.PARAMETER OU
  Eine oder mehrere OUs (Distinguished Name), z. B.
  "OU=Test,OU=Beispiel,DC=firma,DC=example".

.PARAMETER Modus
  Aendern (Standard), Lesen oder Gruppen.

.PARAMETER DienstkontoAnlegen
  Legt das Dienstkonto an, wenn es fehlt (in -DienstkontoOU), mit einem
  zufälligen Kennwort, das einmal angezeigt wird.

.PARAMETER Entfernen
  Entfernt die von diesem Skript gesetzten Einträge für das Dienstkonto auf
  den angegebenen OUs wieder.

.PARAMETER Pruefen
  Ändert nichts: zeigt nur, was das Dienstkonto auf den OUs heute darf, und
  warnt bei zu viel Rechten.

.EXAMPLE
  # Probe: was würde passieren?
  .\rechte-delegieren.ps1 -Dienstkonto svc-exclusa -OU "OU=Test,OU=Beispiel,DC=firma,DC=example" -WhatIf

.EXAMPLE
  # Test-OU zum Ändern, Gruppen-OU für die Zuordnung
  .\rechte-delegieren.ps1 -Dienstkonto svc-exclusa -OU "OU=Test,OU=Beispiel,DC=firma,DC=example"
  .\rechte-delegieren.ps1 -Dienstkonto svc-exclusa -OU "OU=Gruppen,OU=Beispiel,DC=firma,DC=example" -Modus Gruppen

.EXAMPLE
  # Nur nachsehen
  .\rechte-delegieren.ps1 -Dienstkonto svc-exclusa -OU "OU=Test,OU=Beispiel,DC=firma,DC=example" -Pruefen
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)][string]$Dienstkonto,
    [Parameter(Mandatory = $true)][string[]]$OU,
    [ValidateSet('Aendern', 'Lesen', 'Gruppen', 'GruppenAnlegen', 'Verschieben')][string]$Modus = 'Aendern',
    [switch]$DienstkontoAnlegen,
    [string]$DienstkontoOU,
    [switch]$Entfernen,
    [switch]$Pruefen
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

# Feste GUIDs aus dem AD-Schema (gleich in jeder Domäne und jeder Sprache).
$G = @{
    user               = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'
    group              = [guid]'bf967a9c-0de6-11d0-a285-00aa003049e2'
    ResetPassword      = [guid]'00299570-246d-11d0-a768-00aa006e0529'
    lockoutTime        = [guid]'28630ebf-41d5-11d1-a9c1-0000f80367c1'
    userAccountControl = [guid]'bf967a68-0de6-11d0-a285-00aa003049e2'
    pwdLastSet         = [guid]'bf967a0a-0de6-11d0-a285-00aa003049e2'
    member             = [guid]'bf9679c0-0de6-11d0-a285-00aa003049e2'
    givenName          = [guid]'f0f8ff8e-1191-11d0-a060-00aa006c33ed'
    sn                 = [guid]'bf967a41-0de6-11d0-a285-00aa003049e2'
    displayName        = [guid]'bf967953-0de6-11d0-a285-00aa003049e2'
    mail               = [guid]'bf967961-0de6-11d0-a285-00aa003049e2'
    title              = [guid]'bf967a55-0de6-11d0-a285-00aa003049e2'
    department         = [guid]'bf96794f-0de6-11d0-a285-00aa003049e2'
    telephoneNumber    = [guid]'bf967a49-0de6-11d0-a285-00aa003049e2'
    userPrincipalName  = [guid]'28630ebb-41d5-11d1-a9c1-0000f80367c1'
    sAMAccountName     = [guid]'3e0abfd0-126a-11d0-a060-00aa006c33ed'
    accountExpires     = [guid]'bf967915-0de6-11d0-a285-00aa003049e2'
    description        = [guid]'bf967950-0de6-11d0-a285-00aa003049e2'
    physicalDeliveryOfficeName = [guid]'bf9679f7-0de6-11d0-a285-00aa003049e2'
    mobile             = [guid]'f0f8ffa3-1191-11d0-a060-00aa006c33ed'
    name               = [guid]'bf967a0e-0de6-11d0-a285-00aa003049e2'
    cn                 = [guid]'bf96793f-0de6-11d0-a285-00aa003049e2'
}
$Leer = [guid]::Empty

# Privilegierte Gruppen (RID): Ist das Dienstkonto darin, verweigert
# OpenExclusa jede Änderung. Das Skript bricht dann ab.
$Privilegiert = @{ 512 = 'Domänen-Admins'; 518 = 'Schema-Admins'; 519 = 'Organisations-Admins'; 520 = 'Richtlinien-Ersteller';
    526 = 'Schlüssel-Admins'; 527 = 'Organisations-Schlüssel-Admins'; 544 = 'Administratoren'; 548 = 'Konten-Operatoren';
    549 = 'Server-Operatoren'; 550 = 'Druck-Operatoren'; 551 = 'Sicherungs-Operatoren' }

function Schreibe([string]$Art, [string]$Text) {
    $farbe = @{ ok = 'Green'; warn = 'Yellow'; krit = 'Red'; info = 'Gray' }[$Art]
    $zeichen = @{ ok = '[ok]   '; warn = '[!]    '; krit = '[STOP] '; info = '       ' }[$Art]
    Write-Host ($zeichen + $Text) -ForegroundColor $farbe
}

# --- Dienstkonto ---------------------------------------------------------------

$konto = Get-ADUser -Filter "sAMAccountName -eq '$Dienstkonto'" -Properties adminCount, memberOf, objectSid -ErrorAction SilentlyContinue
if (-not $konto) {
    if (-not $DienstkontoAnlegen) { throw "Dienstkonto '$Dienstkonto' nicht gefunden. Mit -DienstkontoAnlegen -DienstkontoOU '…' anlegen lassen." }
    if (-not $DienstkontoOU) { throw '-DienstkontoOU fehlt (z. B. "OU=Dienste,DC=firma,DC=example").' }
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $kennwort = [Convert]::ToBase64String($bytes).TrimEnd('=') + 'aA1!'
    if ($PSCmdlet.ShouldProcess($Dienstkonto, "Dienstkonto in $DienstkontoOU anlegen")) {
        New-ADUser -Name "Dienst OpenExclusa" -SamAccountName $Dienstkonto -Path $DienstkontoOU -Enabled $true `
            -AccountPassword (ConvertTo-SecureString $kennwort -AsPlainText -Force) -PasswordNeverExpires $true `
            -CannotChangePassword $true -Description 'Dienstkonto für OpenExclusa (nur delegierte Rechte)'
        Schreibe ok "Dienstkonto angelegt. Kennwort (nur jetzt sichtbar, in OpenExclusa unter Verzeichnis eintragen):"
        Write-Host "        $kennwort"
        $konto = Get-ADUser $Dienstkonto -Properties adminCount, memberOf, objectSid
    } else { return }
}
Schreibe info "Dienstkonto: $($konto.DistinguishedName)"

$tokens = (Get-ADUser $konto -Properties tokenGroups).tokenGroups
$zuviel = @()
foreach ($tg in $tokens) {
    $rid = [int]($tg.Value.Split('-')[-1])
    if ($Privilegiert.ContainsKey($rid) -and (($rid -ge 544) -eq $tg.Value.StartsWith("S-1-5-32-"))) { $zuviel += $Privilegiert[$rid] }
}
if ($zuviel.Count) {
    Schreibe krit ("Das Dienstkonto ist Mitglied von: " + ($zuviel -join ', ') + ". OpenExclusa sperrt damit jede Änderung. Bitte erst entfernen.")
    if (-not $Pruefen) { exit 2 }
} else { Schreibe ok 'keine privilegierte Gruppe' }
if ($konto.adminCount -eq 1) {
    Schreibe warn 'adminCount=1: Das Konto war in einer geschützten Gruppe; AdminSDHolder überschreibt seine Berechtigungen. Nach dem Entfernen aus der Gruppe adminCount auf 0 setzen.'
}

$sid = [System.Security.Principal.SecurityIdentifier]$konto.SID
$ident = [System.Security.Principal.IdentityReference]$sid
$Allow = [System.Security.AccessControl.AccessControlType]::Allow
$Alle = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
$Kinder = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::Descendents
$R = [System.DirectoryServices.ActiveDirectoryRights]

function Regeln([string]$m) {
    $r = @()
    switch ($m) {
        'Aendern' {
            # Benutzer anlegen in der OU und darunter (kein Löschen).
            $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, $R::CreateChild, $Allow, $G.user, $Alle)
            # Kennwort zurücksetzen an Benutzern darunter.
            $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, $R::ExtendedRight, $Allow, $G.ResetPassword, $Kinder, $G.user)
            foreach ($a in 'lockoutTime', 'userAccountControl', 'pwdLastSet', 'accountExpires') {
                $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, ($R::ReadProperty -bor $R::WriteProperty), $Allow, $G[$a], $Kinder, $G.user)
            }
            foreach ($a in 'givenName', 'sn', 'displayName', 'mail', 'title', 'department', 'telephoneNumber', 'userPrincipalName', 'sAMAccountName',
                'description', 'physicalDeliveryOfficeName', 'mobile') {
                $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, $R::WriteProperty, $Allow, $G[$a], $Kinder, $G.user)
            }
        }
        'Gruppen' {
            $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, ($R::ReadProperty -bor $R::WriteProperty), $Allow, $G.member, $Kinder, $G.group)
        }
        'GruppenAnlegen' {
            # Gruppen anlegen in der OU und darunter (kein Löschen). Wer ein
            # Objekt anlegt, ist sein Besitzer und kann es danach pflegen.
            $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, $R::CreateChild, $Allow, $G.group, $Alle)
        }
        'Verschieben' {
            # Verschieben = aus der alten OU entfernen und in der neuen anlegen.
            $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, $R::DeleteChild, $Allow, $G.user, $Alle)
            foreach ($a in 'name', 'cn') {
                $r += New-Object System.DirectoryServices.ActiveDirectoryAccessRule($ident, $R::WriteProperty, $Allow, $G[$a], $Kinder, $G.user)
            }
        }
    }
    return $r
}

function Eigene($acl) {
    $acl.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
        Where-Object { $_.IdentityReference -eq $sid -and -not $_.IsInherited }
}

function Bericht([string]$dn) {
    $acl = Get-Acl -Path ("AD:" + $dn)
    $alle = $acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object { $_.IdentityReference -eq $sid }
    if (-not $alle) { Schreibe info "  keine eigenen Einträge für das Dienstkonto"; return }
    foreach ($e in $alle) {
        $was = $e.ObjectType
        $name = ($G.GetEnumerator() | Where-Object { $_.Value -eq $was } | Select-Object -First 1).Key
        if (-not $name) { $name = if ($was -eq $Leer) { 'alle Attribute' } else { $was } }
        $breit = ($e.ActiveDirectoryRights -band ($R::GenericAll -bor $R::WriteDacl -bor $R::WriteOwner -bor $R::Delete -bor $R::DeleteTree)) -ne 0 -or
            (($e.ActiveDirectoryRights -band $R::WriteProperty) -ne 0 -and $was -eq $Leer)
        $art = if ($breit) { 'warn' } else { 'info' }
        $vererbt = if ($e.IsInherited) { ' (geerbt)' } else { '' }
        Schreibe $art ("  {0}: {1}{2}" -f $name, $e.ActiveDirectoryRights, $vererbt)
    }
    if ($alle | Where-Object { ($_.ActiveDirectoryRights -band ($R::GenericAll -bor $R::WriteDacl -bor $R::WriteOwner)) -ne 0 }) {
        Schreibe warn '  Vollzugriff, Berechtigungen ändern oder Besitz übernehmen: mehr als OpenExclusa braucht.'
    }
}

# --- OUs -----------------------------------------------------------------------

foreach ($dn in $OU) {
    $ziel = Get-ADObject -Identity $dn -Properties objectClass -ErrorAction SilentlyContinue
    if (-not $ziel) { Schreibe krit "OU nicht gefunden: $dn"; continue }
    if ($ziel.ObjectClass -notin 'organizationalUnit', 'container') { Schreibe krit "Keine OU: $dn"; continue }
    if ($ziel.DistinguishedName -match '^OU=Domain Controllers,') { Schreibe krit "Die OU der Domänencontroller wird nie freigegeben."; continue }
    Write-Host ''
    Schreibe info "OU: $dn  (Modus $Modus)"
    if ($Modus -eq 'Gruppen' -and -not $Entfernen) {
        Schreibe warn '  Das Dienstkonto darf danach die Mitglieder JEDER Gruppe in dieser OU ändern.'
        Schreibe warn '  Gruppen, die in OpenExclusa eine Rolle vergeben, Admin-Gruppen und Gruppen von Dienstkonten'
        Schreibe warn '  gehören nicht hierher (sonst: in OpenExclusa auf die Schutzliste, besser in eine andere OU).'
    }

    if ($Pruefen -or $Modus -eq 'Lesen') {
        Bericht $dn
        if ($Modus -eq 'Lesen') { Schreibe ok '  Lesen braucht keine eigenen Rechte (Authentifizierte Benutzer lesen Konten).' }
        continue
    }

    $acl = Get-Acl -Path ("AD:" + $dn)
    $soll = Regeln $Modus
    if ($Entfernen) {
        $weg = 0
        foreach ($e in Eigene $acl) {
            foreach ($s in $soll) {
                if ($e.ActiveDirectoryRights -eq $s.ActiveDirectoryRights -and $e.ObjectType -eq $s.ObjectType -and
                    $e.InheritedObjectType -eq $s.InheritedObjectType -and $e.InheritanceType -eq $s.InheritanceType) {
                    [void]$acl.RemoveAccessRuleSpecific($e); $weg++
                }
            }
        }
        if ($weg -and $PSCmdlet.ShouldProcess($dn, "$weg Einträge des Dienstkontos entfernen")) {
            Set-Acl -Path ("AD:" + $dn) -AclObject $acl
            Schreibe ok "  $weg Einträge entfernt"
        } elseif (-not $weg) { Schreibe info '  nichts zu entfernen' }
        continue
    }

    $neu = 0
    $vorhanden = @(Eigene $acl)
    foreach ($s in $soll) {
        $da = $vorhanden | Where-Object { ($_.ActiveDirectoryRights -band $s.ActiveDirectoryRights) -eq $s.ActiveDirectoryRights -and
            $_.ObjectType -eq $s.ObjectType -and $_.InheritedObjectType -eq $s.InheritedObjectType -and $_.InheritanceType -eq $s.InheritanceType }
        if (-not $da) { $acl.AddAccessRule($s); $neu++ }
    }
    if ($neu -eq 0) { Schreibe ok '  alle Rechte sind schon gesetzt' }
    elseif ($PSCmdlet.ShouldProcess($dn, "$neu Rechte für $Dienstkonto delegieren")) {
        Set-Acl -Path ("AD:" + $dn) -AclObject $acl
        Schreibe ok "  $neu Rechte delegiert"
    }
    Bericht $dn
}

Write-Host ''
Schreibe info 'Danach in OpenExclusa unter Verwaltung › Active Directory die Rechteprüfung ansehen.'
Schreibe info 'Hinweis: Die AD-Replikation kann einige Minuten dauern, bis alle Domänencontroller die Rechte kennen.'
