"""Neacon 0.9.5: Skriptkatalog – geprüfte Vorlagen für Windows und Linux, per Klick in die eigene Bibliothek.

Jeder Eintrag landet beim Übernehmen als normales Skript in der Bibliothek der Organisation (Spalte ``catalog_key``)
und wird wie jedes andere Skript signiert und nur nach Freigabe ausgeführt. Konventionen:

* Prüf-Skripte enden mit Rückgabewert 1, wenn sie eine Auffälligkeit finden – der Lauf erscheint dann rot.
* Windows-Skripte laufen als SYSTEM in Windows PowerShell 5.1 (keine PowerShell-7-Syntax).
* Linux-Skripte laufen als root in Bash.
* ``changes`` = das Skript verändert etwas am Gerät (Updates, Aufräumen, Neustart …).
"""
from __future__ import annotations

from textwrap import dedent

CATEGORIES = ["Sicherheit", "Updates", "Diagnose", "Hardware", "Netzwerk", "Wartung & Aufräumen", "Docker", "Neustart"]


def _e(key, category, name, description, shell, timeout, body, changes=False):
    return {"key": key, "category": category, "name": name, "description": description, "shell": shell,
            "timeout": timeout, "body": dedent(body).lstrip("\n"), "changes": changes}


# PowerShell-Hilfszeile: Tabellen nicht auf 80 Zeichen abschneiden (Ausgabe geht in eine Datei, nicht in eine Konsole)
_TBL = "Format-Table -AutoSize | Out-String -Width 220"

CATALOG: list[dict] = [
    # ================================================================== Windows · Sicherheit
    _e("win-defender-status", "Sicherheit", "Defender-Status prüfen (Windows)",
       "Echtzeitschutz, Alter der Signaturen und Funde der letzten 30 Tage. Rückgabe 1 bei abgeschaltetem Schutz, "
       "Signaturen älter als 3 Tage oder aktiven Funden.", "powershell", 120, rf"""
        $s = Get-MpComputerStatus
        $problem = $false
        "Echtzeitschutz:      {{0}}" -f $s.RealTimeProtectionEnabled
        "Virenschutz aktiv:   {{0}}" -f $s.AntivirusEnabled
        "Manipulationsschutz: {{0}}" -f $s.IsTamperProtected
        "Signaturen vom:      {{0}} (Version {{1}})" -f $s.AntivirusSignatureLastUpdated, $s.AntivirusSignatureVersion
        "Letzte Schnellprüfung: {{0}}" -f $s.QuickScanEndTime
        "Letzte vollständige Prüfung: {{0}}" -f $s.FullScanEndTime
        if (-not $s.RealTimeProtectionEnabled -or -not $s.AntivirusEnabled) {{ "`n!! Echtzeitschutz ist AUS."; $problem = $true }}
        if ($s.AntivirusSignatureAge -gt 3) {{ "`n!! Signaturen sind $($s.AntivirusSignatureAge) Tage alt."; $problem = $true }}
        $since = (Get-Date).AddDays(-30)
        $hits = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object {{ $_.InitialDetectionTime -gt $since }})
        "`nFunde der letzten 30 Tage: $($hits.Count)"
        if ($hits.Count) {{
            $names = @{{}}
            Get-MpThreat -ErrorAction SilentlyContinue | ForEach-Object {{ $names[$_.ThreatID] = $_.ThreatName }}
            $hits | Sort-Object InitialDetectionTime -Descending | Select-Object -First 20 InitialDetectionTime,
                @{{n='Bedrohung';e={{$names[$_.ThreatID]}}}}, ActionSuccess, @{{n='Datei';e={{($_.Resources | Select-Object -First 1)}}}} | {_TBL}
            if (@(Get-MpThreat -ErrorAction SilentlyContinue | Where-Object {{ $_.IsActive }}).Count) {{ "!! Es gibt aktive Bedrohungen."; $problem = $true }}
        }}
        if ($problem) {{ exit 1 }}
        """),
    _e("win-defender-quickscan", "Sicherheit", "Defender: Signaturen aktualisieren und Schnellprüfung (Windows)",
       "Holt die neuesten Signaturen und startet eine Schnellprüfung. Rückgabe 1, wenn dabei etwas gefunden wurde.",
       "powershell", 3600, rf"""
        $start = Get-Date
        "Signaturen aktualisieren …"
        Update-MpSignature -ErrorAction Continue
        "Signaturen jetzt vom: {{0}}" -f (Get-MpComputerStatus).AntivirusSignatureLastUpdated
        "Schnellprüfung läuft …"
        Start-MpScan -ScanType QuickScan
        "Fertig nach {{0:N0}} Minuten." -f ((Get-Date) - $start).TotalMinutes
        $hits = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object {{ $_.InitialDetectionTime -ge $start }})
        "Neue Funde: $($hits.Count)"
        if ($hits.Count) {{
            $hits | Select-Object InitialDetectionTime, ThreatID, ActionSuccess, @{{n='Datei';e={{($_.Resources | Select-Object -First 1)}}}} | {_TBL}
            exit 1
        }}
        """),
    _e("win-defender-fullscan", "Sicherheit", "Defender: vollständige Prüfung (Windows)",
       "Prüft alle Laufwerke. Dauert je nach Datenmenge lange und belastet das Gerät – am besten außerhalb der Arbeitszeit.",
       "powershell", 3600, r"""
        $start = Get-Date
        Update-MpSignature -ErrorAction SilentlyContinue
        "Vollständige Prüfung läuft (Zeitlimit 60 Minuten) …"
        Start-MpScan -ScanType FullScan
        "Fertig nach {0:N0} Minuten." -f ((Get-Date) - $start).TotalMinutes
        $hits = @(Get-MpThreatDetection -ErrorAction SilentlyContinue | Where-Object { $_.InitialDetectionTime -ge $start })
        "Neue Funde: $($hits.Count)"
        if ($hits.Count) { $hits | Format-List InitialDetectionTime, ThreatID, ActionSuccess, Resources; exit 1 }
        """, changes=False),
    _e("win-bitlocker-status", "Sicherheit", "BitLocker-Status (Windows)",
       "Verschlüsselung aller Laufwerke. Rückgabe 1, wenn das Systemlaufwerk nicht geschützt ist.", "powershell", 60, rf"""
        if (Get-Command Get-BitLockerVolume -ErrorAction SilentlyContinue) {{
            $v = @(Get-BitLockerVolume -ErrorAction SilentlyContinue)
            $v | Select-Object MountPoint, VolumeType, VolumeStatus, ProtectionStatus, EncryptionPercentage, EncryptionMethod,
                @{{n='Schutz';e={{($_.KeyProtector | ForEach-Object {{ $_.KeyProtectorType }}) -join ', '}}}} | {_TBL}
            $os = $v | Where-Object {{ $_.VolumeType -eq 'OperatingSystem' }}
            if (-not $os -or "$($os.ProtectionStatus)" -ne 'On') {{ "!! Das Systemlaufwerk ist nicht durch BitLocker geschützt."; exit 1 }}
            "Systemlaufwerk ist geschützt."
        }} else {{
            "BitLocker-Modul nicht vorhanden (z. B. Windows Home) – Ausgabe von manage-bde:"
            manage-bde -status
        }}
        """),
    _e("win-local-admins", "Sicherheit", "Lokale Administratoren auflisten (Windows)",
       "Mitglieder der lokalen Administratorengruppe (sprachunabhängig über die SID) und ob das eingebaute Administratorkonto aktiv ist.",
       "powershell", 60, rf"""
        $sid = New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-544'
        $group = $sid.Translate([System.Security.Principal.NTAccount]).Value.Split('\')[-1]
        "Gruppe: $group`n"
        try {{
            Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop | Select-Object Name, ObjectClass, PrincipalSource | {_TBL}
        }} catch {{
            # Get-LocalGroupMember scheitert an verwaisten SIDs – dann über ADSI
            ([ADSI]"WinNT://./$group,group").psbase.Invoke('Members') | ForEach-Object {{
                $_.GetType().InvokeMember('ADsPath', 'GetProperty', $null, $_, $null) -replace '^WinNT://', ''
            }}
        }}
        $adm = Get-LocalUser | Where-Object {{ $_.SID.Value -like 'S-1-5-*-500' }}
        if ($adm) {{ "`nEingebautes Administratorkonto '$($adm.Name)': " + $(if ($adm.Enabled) {{ 'AKTIV' }} else {{ 'deaktiviert' }}) }}
        """),
    _e("win-firewall-status", "Sicherheit", "Firewall-Status (Windows)",
       "Zustand der Firewall-Profile (Domäne, Privat, Öffentlich). Rückgabe 1, wenn ein Profil abgeschaltet ist.",
       "powershell", 60, rf"""
        $p = Get-NetFirewallProfile
        $p | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction, LogBlocked | {_TBL}
        "Aktives Netzwerk:"
        Get-NetConnectionProfile | Select-Object Name, InterfaceAlias, NetworkCategory | {_TBL}
        if ($p | Where-Object {{ -not $_.Enabled }}) {{ "!! Mindestens ein Firewall-Profil ist ausgeschaltet."; exit 1 }}
        """),
    _e("win-failed-logons", "Sicherheit", "Fehlgeschlagene Anmeldungen (Windows, 24 h)",
       "Ereignis 4625 aus dem Sicherheitsprotokoll, gruppiert nach Konto und Herkunft. Rückgabe 1 ab 20 Fehlversuchen.",
       "powershell", 120, rf"""
        $ev = @(Get-WinEvent -FilterHashtable @{{LogName='Security'; Id=4625; StartTime=(Get-Date).AddDays(-1)}} -ErrorAction SilentlyContinue)
        "Fehlgeschlagene Anmeldungen in den letzten 24 Stunden: $($ev.Count)"
        if (-not $ev.Count) {{ exit 0 }}
        $rows = foreach ($e in $ev) {{
            $x = [xml]$e.ToXml()
            $d = @{{}}; $x.Event.EventData.Data | ForEach-Object {{ $d[$_.Name] = $_.'#text' }}
            [pscustomobject]@{{ Konto = "$($d.TargetDomainName)\$($d.TargetUserName)"; Herkunft = $d.IpAddress; Arbeitsplatz = $d.WorkstationName; Typ = $d.LogonType }}
        }}
        $rows | Group-Object Konto, Herkunft | Sort-Object Count -Descending | Select-Object -First 25 Count,
            @{{n='Konto, Herkunft';e={{$_.Name}}}} | {_TBL}
        if ($ev.Count -ge 20) {{ exit 1 }}
        """),

    # ================================================================== Windows · Updates
    _e("win-updates-search", "Updates", "Windows-Updates suchen (Windows)",
       "Listet verfügbare, noch nicht installierte Updates – installiert nichts. Rückgabe 1, wenn Updates ausstehen.",
       "powershell", 900, rf"""
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        "Suche nach Updates (kann einige Minuten dauern) …"
        $r = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        "Verfügbar: $($r.Updates.Count)`n"
        $list = foreach ($u in $r.Updates) {{
            [pscustomobject]@{{ KB = ($u.KBArticleIDs | ForEach-Object {{ "KB$_" }}) -join ','; Titel = $u.Title;
                               'MB' = [math]::Round($u.MaxDownloadSize / 1MB); Wichtigkeit = $u.MsrcSeverity; Neustart = $u.InstallationBehavior.RebootBehavior -ne 0 }}
        }}
        if ($list) {{ $list | {_TBL}; exit 1 }}
        "Das Gerät ist auf dem neuesten Stand."
        """),
    _e("win-updates-install", "Updates", "Windows-Updates installieren (Windows)",
       "Lädt alle verfügbaren Software-Updates herunter und installiert sie. Startet NICHT neu – meldet, ob ein Neustart nötig ist.",
       "powershell", 3600, r"""
        $session = New-Object -ComObject Microsoft.Update.Session
        $r = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        if ($r.Updates.Count -eq 0) { "Keine Updates verfügbar."; exit 0 }
        $todo = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($u in $r.Updates) {
            if (-not $u.EulaAccepted) { $u.AcceptEula() }
            [void]$todo.Add($u); "• $($u.Title)"
        }
        "`nHerunterladen …"
        $dl = $session.CreateUpdateDownloader(); $dl.Updates = $todo; [void]$dl.Download()
        "Installieren …"
        $inst = $session.CreateUpdateInstaller(); $inst.Updates = $todo
        $res = $inst.Install()
        $codes = @{0='nicht begonnen'; 1='läuft'; 2='erfolgreich'; 3='erfolgreich mit Fehlern'; 4='fehlgeschlagen'; 5='abgebrochen'}
        for ($i = 0; $i -lt $todo.Count; $i++) {
            "{0,-28} {1}" -f $codes[[int]$res.GetUpdateResult($i).ResultCode], $todo.Item($i).Title
        }
        "`nGesamt: $($codes[[int]$res.ResultCode])"
        if ($res.RebootRequired) { "Hinweis: Neustart erforderlich." }
        if ($res.ResultCode -ge 4) { exit 1 }
        """, changes=True),
    _e("win-winget-list", "Updates", "Programm-Updates anzeigen (winget, Windows)",
       "Zeigt, für welche installierten Programme winget neuere Versionen kennt. Installiert nichts.", "powershell", 300, r"""
        $wg = Get-ChildItem "$env:ProgramFiles\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe" -ErrorAction SilentlyContinue |
              Sort-Object FullName -Descending | Select-Object -First 1
        if (-not $wg) { $wg = Get-Command winget.exe -ErrorAction SilentlyContinue }
        if (-not $wg) { "winget ist auf diesem Gerät nicht installiert (App-Installer aus dem Microsoft Store)."; exit 0 }
        & $wg.FullName upgrade --include-unknown --accept-source-agreements --disable-interactivity 2>&1 | Where-Object { $_ -notmatch '^\s*[-\\|/]\s*$' }
        """),
    _e("win-pending-reboot", "Updates", "Steht ein Neustart aus? (Windows)",
       "Letzter Systemstart und ob Windows Update, Komponenten-Updates oder Dateiumbenennungen einen Neustart erwarten. Rückgabe 1 bei ausstehendem Neustart.",
       "powershell", 60, r"""
        $os = Get-CimInstance Win32_OperatingSystem
        "Letzter Start: {0} (vor {1:N1} Tagen)" -f $os.LastBootUpTime, ((Get-Date) - $os.LastBootUpTime).TotalDays
        $why = @()
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $why += 'Komponenten-Update (CBS)' }
        if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $why += 'Windows Update' }
        $pfr = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue).PendingFileRenameOperations
        if ($pfr) { $why += 'ausstehende Dateiumbenennungen' }
        if ($why) { "!! Neustart ausstehend: " + ($why -join ', '); exit 1 }
        "Kein Neustart ausstehend."
        """),

    # ================================================================== Windows · Diagnose
    _e("win-systeminfo", "Diagnose", "Systeminfo (Windows)",
       "Betriebssystem, Laufzeit, angemeldete Benutzer, freier Speicher.", "powershell", 120, rf"""
        $os = Get-CimInstance Win32_OperatingSystem
        "{{0}} {{1}} (Build {{2}})" -f $os.Caption, $os.OSArchitecture, $os.BuildNumber
        "Laufzeit: {{0}}" -f ((Get-Date) - $os.LastBootUpTime)
        "Arbeitsspeicher frei: {{0:N1}} von {{1:N1}} GB" -f ($os.FreePhysicalMemory / 1MB), ($os.TotalVisibleMemorySize / 1MB)
        "`nAngemeldet:"; query user 2>$null
        Get-PSDrive -PSProvider FileSystem | Select-Object Name, @{{n='Frei GB';e={{[math]::Round($_.Free/1GB,1)}}}},
            @{{n='Belegt GB';e={{[math]::Round($_.Used/1GB,1)}}}} | {_TBL}
        """),
    _e("win-eventlog-errors", "Diagnose", "Fehler im Ereignisprotokoll (Windows, 24 h)",
       "Kritische Ereignisse und Fehler aus System und Anwendung der letzten 24 Stunden, nach Häufigkeit gruppiert.",
       "powershell", 300, rf"""
        $ev = @(Get-WinEvent -FilterHashtable @{{LogName='System','Application'; Level=1,2; StartTime=(Get-Date).AddDays(-1)}} -ErrorAction SilentlyContinue)
        "Kritisch/Fehler in den letzten 24 Stunden: $($ev.Count)"
        if (-not $ev.Count) {{ exit 0 }}
        $ev | Group-Object LogName, ProviderName, Id | Sort-Object Count -Descending | Select-Object -First 25 | ForEach-Object {{
            $last = $_.Group | Sort-Object TimeCreated -Descending | Select-Object -First 1
            $msg = "$($last.Message)".Split("`n")[0].Trim()
            if ($msg.Length -gt 140) {{ $msg = $msg.Substring(0, 140) + '…' }}
            [pscustomobject]@{{ Anzahl = $_.Count; Zuletzt = $last.TimeCreated.ToString('dd.MM. HH:mm'); Quelle = "$($last.LogName)/$($last.ProviderName)"; ID = $last.Id; Meldung = $msg }}
        }} | {_TBL}
        """),
    _e("win-crashes", "Diagnose", "Abstürze und Bluescreens (Windows, 30 Tage)",
       "Unerwartete Herunterfahren (Kernel-Power 41, Ereignis 6008), Bluescreens (BugCheck 1001) und abgestürzte Programme.",
       "powershell", 180, rf"""
        $since = (Get-Date).AddDays(-30)
        $sys = @(Get-WinEvent -FilterHashtable @{{LogName='System'; Id=41,6008,1001; StartTime=$since}} -ErrorAction SilentlyContinue)
        "Unerwartetes Herunterfahren / Bluescreens: $($sys.Count)"
        $sys | Select-Object -First 20 @{{n='Zeit';e={{$_.TimeCreated.ToString('dd.MM. HH:mm')}}}}, Id, ProviderName,
            @{{n='Meldung';e={{"$($_.Message)".Split("`n")[0]}}}} | {_TBL}
        $app = @(Get-WinEvent -FilterHashtable @{{LogName='Application'; Id=1000,1002; StartTime=$since}} -ErrorAction SilentlyContinue)
        "Abgestürzte/hängende Programme: $($app.Count)"
        $app | ForEach-Object {{ $_.Properties[0].Value }} | Group-Object | Sort-Object Count -Descending | Select-Object -First 15 Count, Name | {_TBL}
        if (Test-Path "$env:SystemRoot\Minidump") {{ "Speicherabbilder:"; Get-ChildItem "$env:SystemRoot\Minidump" | Select-Object Name, LastWriteTime | {_TBL} }}
        """),
    _e("win-top-processes", "Diagnose", "Prozesse mit der höchsten Last (Windows)",
       "Die zehn Prozesse mit der meisten CPU-Zeit (über 5 Sekunden gemessen) und dem meisten Arbeitsspeicher.", "powershell", 60, rf"""
        $cores = (Get-CimInstance Win32_ComputerSystem).NumberOfLogicalProcessors
        $a = @{{}}; Get-Process | ForEach-Object {{ $a[$_.Id] = $_.TotalProcessorTime.TotalSeconds }}
        Start-Sleep -Seconds 5
        "CPU (Durchschnitt der letzten 5 Sekunden):"
        Get-Process | ForEach-Object {{
            if ($a.ContainsKey($_.Id)) {{ [pscustomobject]@{{ Prozess = $_.ProcessName; PID = $_.Id; 'CPU %' = [math]::Round(($_.TotalProcessorTime.TotalSeconds - $a[$_.Id]) / 5 / $cores * 100, 1) }} }}
        }} | Sort-Object 'CPU %' -Descending | Select-Object -First 10 | {_TBL}
        "Arbeitsspeicher:"
        Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 10 ProcessName, Id, @{{n='MB';e={{[math]::Round($_.WorkingSet64/1MB)}}}} | {_TBL}
        """),
    _e("win-large-files", "Diagnose", "Größte Dateien und Ordner finden (Windows, C:)",
       "Die 25 größten Dateien unter C:\\ und die Belegung der Benutzerordner. Kann einige Minuten dauern.", "powershell", 900, rf"""
        "Größte Dateien auf C:\ …"
        Get-ChildItem C:\ -Recurse -File -Force -ErrorAction SilentlyContinue |
            Where-Object {{ $_.FullName -notmatch '^C:\\(pagefile|hiberfil|swapfile)\.sys$' }} |
            Sort-Object Length -Descending | Select-Object -First 25 @{{n='GB';e={{[math]::Round($_.Length/1GB,2)}}}}, LastWriteTime, FullName | {_TBL}
        "Benutzerordner:"
        Get-ChildItem C:\Users -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {{
            $sum = (Get-ChildItem $_.FullName -Recurse -File -Force -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
            [pscustomobject]@{{ Ordner = $_.Name; GB = [math]::Round($sum / 1GB, 1) }}
        }} | Sort-Object GB -Descending | {_TBL}
        """),

    # ================================================================== Windows · Hardware
    _e("win-disk-health", "Hardware", "Festplatten-Zustand / SMART (Windows)",
       "Zustand, Temperatur, Verschleiß und Lesefehler aller physischen Laufwerke. Rückgabe 1 bei einem Laufwerk, das nicht „Healthy“ ist oder einen Ausfall vorhersagt.",
       "powershell", 120, rf"""
        $problem = $false
        $disks = @(Get-PhysicalDisk)
        $disks | ForEach-Object {{
            $c = $_ | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue
            [pscustomobject]@{{ Laufwerk = $_.FriendlyName; Typ = $_.MediaType; Bus = $_.BusType; GB = [math]::Round($_.Size/1GB);
                Zustand = $_.HealthStatus; 'Temp °C' = $c.Temperature; 'Verschleiß %' = $c.Wear; Betriebsstunden = $c.PowerOnHours;
                Lesefehler = $c.ReadErrorsUncorrected }}
            if ("$($_.HealthStatus)" -ne 'Healthy') {{ $problem = $true }}
        }} | {_TBL}
        $pred = @(Get-CimInstance -Namespace root\wmi -ClassName MSStorageDriver_FailurePredictStatus -ErrorAction SilentlyContinue)
        foreach ($p in $pred) {{ if ($p.PredictFailure) {{ "!! SMART sagt einen Ausfall voraus: $($p.InstanceName)"; $problem = $true }} }}
        if ($problem) {{ "!! Mindestens ein Laufwerk ist auffällig – Datensicherung prüfen."; exit 1 }}
        "Alle Laufwerke unauffällig."
        """),
    _e("win-battery-report", "Hardware", "Akku-Zustand (Windows-Notebook)",
       "Ausgelegte und aktuelle volle Ladekapazität aus dem Akkubericht (powercfg) – daraus der Verschleiß. Rückgabe 1 unter 60 % Restkapazität.",
       "powershell", 120, r"""
        $f = Join-Path $env:TEMP "neacon-battery.xml"
        powercfg /batteryreport /xml /output "$f" | Out-Null
        if (-not (Test-Path $f)) { "Kein Akkubericht – vermutlich hat das Gerät keinen Akku."; exit 0 }
        [xml]$x = Get-Content $f -Raw
        Remove-Item $f -Force -ErrorAction SilentlyContinue
        $bat = @($x.BatteryReport.Batteries.Battery)
        if (-not $bat.Count -or -not $bat[0]) { "Kein Akku gefunden."; exit 0 }
        $low = $false
        foreach ($b in $bat) {
            $design = [double]$b.DesignCapacity; $full = [double]$b.FullChargeCapacity
            $pct = if ($design) { [math]::Round($full / $design * 100) } else { 0 }
            "Akku:            {0} {1}" -f $b.Manufacturer, $b.Id
            "Ausgelegt:       {0:N0} mWh" -f $design
            "Voll geladen:    {0:N0} mWh ({1} %)" -f $full, $pct
            "Ladezyklen:      {0}" -f $b.CycleCount
            if ($pct -and $pct -lt 60) { $low = $true }
        }
        $now = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($now) { "Aktuell geladen: {0} %" -f $now.EstimatedChargeRemaining }
        if ($low) { "!! Der Akku hat weniger als 60 % seiner ursprünglichen Kapazität – Austausch erwägen."; exit 1 }
        """),

    # ================================================================== Windows · Netzwerk
    _e("win-network-check", "Netzwerk", "DNS-Cache leeren und Netzwerk prüfen (Windows)",
       "ipconfig /flushdns, aktive Adapter, dann Gateway, Internet und Namensauflösung testen. Rückgabe 1, wenn etwas nicht erreichbar ist.",
       "powershell", 90, rf"""
        ipconfig /flushdns | Out-Null; "DNS-Cache geleert.`n"
        Get-NetIPConfiguration | Where-Object {{ $_.NetAdapter.Status -eq 'Up' }} | ForEach-Object {{
            [pscustomobject]@{{ Adapter = $_.InterfaceAlias; IPv4 = ($_.IPv4Address.IPAddress -join ', '); Gateway = ($_.IPv4DefaultGateway.NextHop -join ', ');
                               DNS = ($_.DNSServer | Where-Object AddressFamily -eq 2 | ForEach-Object {{ $_.ServerAddresses }}) -join ', ' }}
        }} | {_TBL}
        $ok = $true
        $gw = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1).NextHop
        foreach ($t in @(@('Gateway', $gw), @('Internet (1.1.1.1)', '1.1.1.1'))) {{
            if (-not $t[1]) {{ "{{0,-22}} kein Ziel" -f $t[0]; $ok = $false; continue }}
            $r = Test-Connection $t[1] -Count 2 -ErrorAction SilentlyContinue
            if ($r) {{ "{{0,-22}} erreichbar ({{1}} ms)" -f $t[0], [math]::Round(($r | Measure-Object ResponseTime -Average).Average) }}
            else {{ "{{0,-22}} NICHT erreichbar" -f $t[0]; $ok = $false }}
        }}
        try {{ $n = Resolve-DnsName microsoft.com -Type A -ErrorAction Stop | Select-Object -First 1; "{{0,-22}} ok ({{1}})" -f 'Namensauflösung', $n.IPAddress }}
        catch {{ "{{0,-22}} FEHLER" -f 'Namensauflösung'; $ok = $false }}
        if (-not $ok) {{ exit 1 }}
        """),
    _e("win-network-reset", "Netzwerk", "Netzwerkstapel zurücksetzen (Windows)",
       "Winsock- und TCP/IP-Zurücksetzung, DNS-Cache leeren, DNS neu registrieren. Wirksam erst nach einem Neustart; "
       "die Verbindung zu Neacon bleibt bis dahin bestehen. Feste IP-Einstellungen bleiben erhalten.", "powershell", 120, r"""
        ipconfig /flushdns
        ipconfig /registerdns
        netsh winsock reset
        netsh int ip reset "$env:TEMP\neacon-ipreset.log"
        netsh int ipv6 reset "$env:TEMP\neacon-ipv6reset.log"
        "`nFertig. Bitte das Gerät neu starten (z. B. mit dem Skript 'Neustart mit 10 Minuten Vorwarnung')."
        """, changes=True),
    _e("win-time-sync", "Netzwerk", "Uhrzeit synchronisieren (Windows)",
       "Zeitdienst starten, sofort synchronisieren und Quelle/Abweichung anzeigen.", "powershell", 90, r"""
        if ((Get-Service w32time).Status -ne 'Running') { Start-Service w32time }
        w32tm /resync /force
        "`n"; w32tm /query /status
        """, changes=True),

    # ================================================================== Windows · Wartung
    _e("win-cleanup", "Wartung & Aufräumen", "Temporäre Dateien und Papierkorb leeren (Windows)",
       "Löscht Dateien älter als 7 Tage aus den Temp-Ordnern von Windows und allen Benutzern, leert die Papierkörbe "
       "und den Übermittlungscache der Übermittlungsoptimierung. Zeigt den gewonnenen Platz.", "powershell", 1800, r"""
        $before = (Get-PSDrive C).Free
        $cut = (Get-Date).AddDays(-7)
        $dirs = @("$env:SystemRoot\Temp") + (Get-ChildItem C:\Users -Directory -Force -ErrorAction SilentlyContinue |
                 ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
        foreach ($d in $dirs) {
            if (-not (Test-Path $d)) { continue }
            $files = @(Get-ChildItem $d -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut })
            $files | Remove-Item -Force -ErrorAction SilentlyContinue
            Get-ChildItem $d -Recurse -Directory -Force -ErrorAction SilentlyContinue | Sort-Object { $_.FullName.Length } -Descending |
                Where-Object { -not (Get-ChildItem $_.FullName -Force -ErrorAction SilentlyContinue) } | Remove-Item -Force -ErrorAction SilentlyContinue
            "{0,6} Dateien  {1}" -f $files.Count, $d
        }
        Clear-RecycleBin -Force -ErrorAction SilentlyContinue
        "Papierkörbe geleert."
        if (Get-Command Delete-DeliveryOptimizationCache -ErrorAction SilentlyContinue) { Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue; "Übermittlungsoptimierung geleert." }
        "`nGewonnen: {0:N2} GB (frei auf C: jetzt {1:N1} GB)" -f (((Get-PSDrive C).Free - $before) / 1GB), ((Get-PSDrive C).Free / 1GB)
        """, changes=True),
    _e("win-sfc-dism", "Wartung & Aufräumen", "Systemdateien prüfen und reparieren (DISM + SFC, Windows)",
       "Repariert zuerst den Komponentenspeicher (DISM /RestoreHealth), dann die Systemdateien (sfc /scannow). Dauert 15–45 Minuten.",
       "powershell", 3600, r"""
        "DISM /RestoreHealth …"
        DISM.exe /Online /Cleanup-Image /RestoreHealth /English | Where-Object { $_ -and $_ -notmatch '^\[=*\s*[\d.]+%' }
        "DISM Rückgabe: $LASTEXITCODE`n"
        "sfc /scannow …"
        [Console]::OutputEncoding = [System.Text.Encoding]::Unicode      # sfc schreibt UTF-16
        $out = sfc.exe /scannow
        $code = $LASTEXITCODE
        [Console]::OutputEncoding = [System.Text.Encoding]::UTF8
        $out | Where-Object { $_ -and $_ -notmatch '\d+\s*%' } | ForEach-Object { $_.Trim() }
        "SFC Rückgabe: $code"
        if ($code -ne 0) { exit 1 }
        """, changes=True),
    _e("win-gpupdate", "Wartung & Aufräumen", "Gruppenrichtlinien aktualisieren (Windows)",
       "gpupdate /force für die Computerrichtlinien (Benutzerrichtlinien greifen bei der nächsten Anmeldung).", "powershell", 300, r"""
        gpupdate /target:computer /force
        "`nAngewendete Computerrichtlinien:"
        gpresult /scope computer /r | Select-String -Pattern 'Angewendete Gruppenrichtlinienobjekte|Applied Group Policy Objects' -Context 0,12
        """, changes=True),
    _e("win-print-spooler", "Wartung & Aufräumen", "Druckerwarteschlange neu starten (Windows)",
       "Hängende Druckaufträge löschen und den Spooler neu starten.", "powershell", 120, r"""
        Stop-Service Spooler -Force
        Remove-Item "$env:SystemRoot\System32\spool\PRINTERS\*" -Force -ErrorAction SilentlyContinue
        Start-Service Spooler
        Get-Service Spooler | Format-List Name, Status
        """, changes=True),

    # ================================================================== Windows · Neustart
    _e("win-reboot-warning", "Neustart", "Neustart mit 10 Minuten Vorwarnung (Windows)",
       "Kündigt den Neustart allen angemeldeten Benutzern an und startet nach 10 Minuten neu. Abbrechen mit „Geplanten Neustart abbrechen“.",
       "powershell", 60, r"""
        shutdown.exe /r /t 600 /d p:4:1 /c "Wartung: Dieser Computer wird in 10 Minuten neu gestartet. Bitte offene Dateien speichern."
        if ($LASTEXITCODE -eq 0) { "Neustart für {0:HH:mm} Uhr geplant." -f (Get-Date).AddMinutes(10) } else { "shutdown.exe meldet $LASTEXITCODE"; exit 1 }
        """, changes=True),
    _e("win-reboot-cancel", "Neustart", "Geplanten Neustart abbrechen (Windows)",
       "Bricht einen mit shutdown.exe geplanten Neustart ab.", "powershell", 30, r"""
        shutdown.exe /a
        if ($LASTEXITCODE -eq 0) { "Geplanter Neustart abgebrochen." } else { "Es war kein Neustart geplant (Rückgabe $LASTEXITCODE)." }
        """, changes=True),

    # ================================================================== Linux · Diagnose
    _e("lx-systeminfo", "Diagnose", "Systeminfo (Linux)",
       "Distribution, Kernel, Laufzeit, Last, Arbeitsspeicher, Dateisysteme, angemeldete Benutzer.", "bash", 60, r"""
        . /etc/os-release 2>/dev/null && echo "System:  ${PRETTY_NAME:-unbekannt}"
        echo "Kernel:  $(uname -r) ($(uname -m))"
        echo "Laufzeit: $(uptime -p 2>/dev/null || uptime)"
        echo "Last:    $(cut -d' ' -f1-3 /proc/loadavg)  (CPUs: $(nproc))"
        echo
        free -h
        echo
        df -h -x tmpfs -x devtmpfs -x squashfs -x overlay
        echo
        echo "Angemeldet:"; who || true
        """),
    _e("lx-failed-units", "Diagnose", "Fehlgeschlagene Dienste (Linux)",
       "systemctl --failed mit den letzten Protokollzeilen jedes fehlgeschlagenen Dienstes. Rückgabe 1, wenn es welche gibt.",
       "bash", 60, r"""
        if ! systemctl list-units --no-legend >/dev/null 2>&1; then echo "systemd ist auf diesem Gerät nicht aktiv."; exit 0; fi
        mapfile -t units < <(systemctl list-units --state=failed --no-legend --plain | awk '{print $1}')
        if [ "${#units[@]}" -eq 0 ]; then echo "Keine fehlgeschlagenen Dienste."; exit 0; fi
        echo "Fehlgeschlagen: ${#units[@]}"
        systemctl --failed --no-pager
        for u in "${units[@]}"; do
            echo; echo "=== $u ==="
            journalctl -u "$u" -n 15 --no-pager -q
        done
        exit 1
        """),
    _e("lx-journal-errors", "Diagnose", "Fehler im Systemprotokoll (Linux, 24 h)",
       "Meldungen der Stufe „Fehler“ und schlimmer aus dem Journal der letzten 24 Stunden – Häufigkeit je Dienst und die letzten Einträge.",
       "bash", 120, r"""
        n=$(journalctl -p err --since "24 hours ago" -q --no-pager | wc -l)
        echo "Fehlermeldungen in den letzten 24 Stunden: $n"
        [ "$n" -eq 0 ] && exit 0
        echo; echo "Häufigste Quellen:"
        journalctl -p err --since "24 hours ago" -q --no-pager -o json --output-fields=SYSLOG_IDENTIFIER,_SYSTEMD_UNIT \
            | sed -n 's/.*"\(_SYSTEMD_UNIT\|SYSLOG_IDENTIFIER\)":"\([^"]*\)".*/\2/p' | sort | uniq -c | sort -rn | head -n 15
        echo; echo "Letzte 40 Einträge:"
        journalctl -p err --since "24 hours ago" -q --no-pager | tail -n 40
        """),
    _e("lx-top-processes", "Diagnose", "Prozesse mit der höchsten Last (Linux)",
       "Die zehn Prozesse mit der meisten CPU-Last und dem meisten Arbeitsspeicher, dazu Last und Speicherdruck.", "bash", 60, r"""
        echo "Last: $(cut -d' ' -f1-3 /proc/loadavg)  (CPUs: $(nproc))"
        [ -r /proc/pressure/memory ] && echo "Speicherdruck: $(head -n1 /proc/pressure/memory)"
        echo; echo "CPU:"
        ps -eo pid,user,%cpu,%mem,etime,comm --sort=-%cpu | head -n 11
        echo; echo "Arbeitsspeicher:"
        ps -eo pid,user,%mem,rss,comm --sort=-rss | head -n 11 | awk 'NR==1{print; next}{printf "%7s %-10s %5s %8.0f MB %s\n",$1,$2,$3,$4/1024,$5}'
        """),
    _e("lx-disk-usage", "Diagnose", "Speicherplatz und große Ordner (Linux)",
       "Belegung aller Dateisysteme, Inodes und die größten Ordner unter /var und /home. Rückgabe 1 ab 90 % Belegung.", "bash", 300, r"""
        df -h -x tmpfs -x devtmpfs -x squashfs -x overlay
        echo; echo "Inodes:"; df -i -x tmpfs -x devtmpfs -x squashfs -x overlay | awk 'NR==1 || $5+0 >= 50'
        for d in /var /home; do
            [ -d "$d" ] || continue
            echo; echo "Größte Ordner unter $d:"
            du -xh --max-depth=3 "$d" 2>/dev/null | sort -rh | head -n 12
        done
        if df -P -x tmpfs -x devtmpfs -x squashfs -x overlay | awk 'NR>1 && $5+0 >= 90 {f=1} END {exit !f}'; then
            echo; echo "!! Mindestens ein Dateisystem ist zu 90 % oder mehr belegt."; exit 1
        fi
        """),
    _e("lx-ssh-logins", "Sicherheit", "SSH-Anmeldungen (Linux, 24 h)",
       "Fehlgeschlagene SSH-Anmeldungen nach Herkunft gruppiert und die letzten erfolgreichen Anmeldungen. Rückgabe 1 ab 20 Fehlversuchen.",
       "bash", 60, r"""
        log=$(journalctl --since "24 hours ago" -q --no-pager -t sshd -t sshd-session 2>/dev/null)
        if [ -z "$log" ] && [ -r /var/log/auth.log ]; then log=$(grep -a 'sshd' /var/log/auth.log | tail -n 5000); fi
        fails=$(printf '%s\n' "$log" | grep -E 'Failed password|Invalid user|authentication failure' || true)
        n=$(printf '%s' "$fails" | grep -c . || true)
        echo "Fehlgeschlagene Anmeldungen (24 h): $n"
        if [ "$n" -gt 0 ]; then
            echo; echo "Nach Herkunft:"
            printf '%s\n' "$fails" | grep -oE 'from [0-9a-fA-F:.]+' | awk '{print $2}' | sort | uniq -c | sort -rn | head -n 15
        fi
        echo; echo "Erfolgreiche Anmeldungen (24 h):"
        printf '%s\n' "$log" | grep -E 'Accepted (password|publickey|keyboard-interactive)' | tail -n 15 || true
        echo; echo "Zuletzt angemeldet:"; last -n 10 -w 2>/dev/null | head -n 10 || true
        [ "$n" -ge 20 ] && exit 1
        exit 0
        """),
    _e("lx-open-ports", "Sicherheit", "Offene Ports (Linux)",
       "Alle Ports, auf denen das Gerät lauscht, mit Prozess – getrennt nach „nur lokal“ und „von außen erreichbar“.", "bash", 60, r"""
        command -v ss >/dev/null || { echo "Das Programm ss fehlt (Paket iproute2)."; exit 0; }
        echo "Von außen erreichbar (lauscht nicht nur auf localhost):"
        ss -H -tulpn | awk '$5 !~ /^(127\.|\[::1\]|::1)/' | awk '{printf "  %-5s %-28s %s\n", $1, $5, $7}' | sort -u
        echo; echo "Nur lokal:"
        ss -H -tulpn | awk '$5 ~ /^(127\.|\[::1\]|::1)/' | awk '{printf "  %-5s %-28s %s\n", $1, $5, $7}' | sort -u
        if command -v ufw >/dev/null 2>&1; then echo; ufw status verbose; fi
        if command -v firewall-cmd >/dev/null 2>&1; then echo; firewall-cmd --list-all 2>/dev/null; fi
        """),
    _e("lx-cert-expiry", "Sicherheit", "Ablauf von Zertifikaten (Linux)",
       "Prüft Zertifikate unter /etc/letsencrypt, /etc/ssl/private, Webserver-Ordnern und die TLS-Ports dieses Geräts. Rückgabe 1, wenn eines in weniger als 21 Tagen abläuft.",
       "bash", 120, r"""
        warn=21; bad=0; now=$(date +%s)
        check() {  # $1 = Bezeichnung, PEM über stdin
            local end days
            end=$(openssl x509 -noout -enddate 2>/dev/null | cut -d= -f2) || return
            [ -n "$end" ] || return
            days=$(( ( $(date -d "$end" +%s) - now ) / 86400 ))
            printf '%5s Tage  %s\n' "$days" "$1"
            [ "$days" -lt "$warn" ] && bad=1
        }
        echo "Zertifikatsdateien:"
        while IFS= read -r f; do
            grep -q 'BEGIN CERTIFICATE' "$f" 2>/dev/null && check "$f" < "$f"
        done < <(find /etc/letsencrypt/live /etc/ssl/private /etc/nginx /etc/apache2 /etc/httpd /etc/haproxy /opt \
                      -maxdepth 4 \( -name '*.pem' -o -name '*.crt' \) ! -name 'chain*' ! -name '*privkey*' 2>/dev/null | sort -u)
        echo; echo "TLS-Ports auf diesem Gerät:"
        command -v ss >/dev/null || echo "  (ss fehlt – Paket iproute2)"
        for p in $(ss -H -tln 2>/dev/null | awk '{print $4}' | grep -oE '[0-9]+$' | sort -un); do
            case "$p" in 443|465|636|853|993|995|8443|9443) ;; *) continue ;; esac
            pem=$(timeout 5 openssl s_client -connect "127.0.0.1:$p" -servername "$(hostname -f)" </dev/null 2>/dev/null | openssl x509 2>/dev/null)
            [ -n "$pem" ] && printf '%s\n' "$pem" | check "Port $p"
        done
        if [ "$bad" -eq 1 ]; then echo; echo "!! Mindestens ein Zertifikat läuft in weniger als $warn Tagen ab."; exit 1; fi
        """),

    # ================================================================== Linux · Updates
    _e("lx-updates-list", "Updates", "Verfügbare Updates anzeigen (Linux)",
       "Paketlisten aktualisieren und ausstehende Updates zeigen (apt, dnf oder zypper) – installiert nichts. Rückgabe 1, wenn Updates ausstehen.",
       "bash", 600, r"""
        if command -v apt-get >/dev/null; then
            apt-get update -qq
            list=$(apt list --upgradable 2>/dev/null | tail -n +2)
            n=$(printf '%s' "$list" | grep -c . || true)
            sec=$(printf '%s\n' "$list" | grep -c -- '-security' || true)
            echo "Verfügbar: $n (davon Sicherheitsupdates: $sec)"; echo
            printf '%s\n' "$list"
        elif command -v dnf >/dev/null; then
            list=$(dnf -q check-update 2>/dev/null | awk 'NF==3')
            n=$(printf '%s' "$list" | grep -c . || true)
            echo "Verfügbar: $n"; echo; printf '%s\n' "$list"
            echo; dnf -q updateinfo summary 2>/dev/null || true
        elif command -v zypper >/dev/null; then
            zypper -q refresh >/dev/null
            list=$(zypper -q list-updates | tail -n +3)
            n=$(printf '%s' "$list" | grep -c . || true)
            echo "Verfügbar: $n"; echo; printf '%s\n' "$list"
        else
            echo "Kein unterstützter Paketmanager gefunden."; exit 0
        fi
        [ "${n:-0}" -gt 0 ] && exit 1
        exit 0
        """),
    _e("lx-updates-install", "Updates", "Updates einspielen (Linux)",
       "Alle Updates installieren (apt, dnf oder zypper), ohne Rückfragen. Startet nicht neu – meldet, ob ein Neustart nötig ist.",
       "bash", 3600, r"""
        set -o pipefail
        if command -v apt-get >/dev/null; then
            export DEBIAN_FRONTEND=noninteractive
            apt-get update -q
            apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold upgrade
        elif command -v dnf >/dev/null; then
            dnf -y -q upgrade
        elif command -v zypper >/dev/null; then
            zypper -n -q update
        else
            echo "Kein unterstützter Paketmanager gefunden."; exit 1
        fi
        rc=$?
        echo
        if [ -f /var/run/reboot-required ]; then echo "Hinweis: Neustart erforderlich."
        elif command -v needs-restarting >/dev/null && ! needs-restarting -r >/dev/null 2>&1; then echo "Hinweis: Neustart erforderlich."
        else echo "Kein Neustart nötig."; fi
        exit $rc
        """, changes=True),
    _e("lx-reboot-required", "Updates", "Steht ein Neustart aus? (Linux)",
       "Prüft, ob nach Updates ein Neustart nötig ist und ob der laufende Kernel dem installierten entspricht. Rückgabe 1 bei ausstehendem Neustart.",
       "bash", 60, r"""
        echo "Laufzeit: $(uptime -p 2>/dev/null)"
        echo "Kernel läuft: $(uname -r)"
        need=0
        if [ -f /var/run/reboot-required ]; then
            need=1; echo "Neustart angefordert von:"; sed 's/^/  /' /var/run/reboot-required.pkgs 2>/dev/null | sort -u
        fi
        if command -v needs-restarting >/dev/null && ! needs-restarting -r >/dev/null 2>&1; then need=1; needs-restarting -r; fi
        newest=$(ls -1 /lib/modules 2>/dev/null | sort -V | tail -n 1)
        [ -n "$newest" ] && echo "Neuester installierter Kernel: $newest"
        if [ -n "$newest" ] && [ "$newest" != "$(uname -r)" ]; then need=1; echo "Ein neuerer Kernel ist installiert."; fi
        if [ "$need" -eq 1 ]; then echo "!! Neustart ausstehend."; exit 1; fi
        echo "Kein Neustart ausstehend."
        """),

    # ================================================================== Linux · Hardware
    _e("lx-smart", "Hardware", "Festplatten-Zustand / SMART (Linux)",
       "SMART-Gesamtzustand, Temperatur und wichtige Fehlerzähler aller Laufwerke (benötigt smartmontools). Rückgabe 1 bei einem auffälligen Laufwerk.",
       "bash", 180, r"""
        if ! command -v smartctl >/dev/null; then
            echo "smartctl fehlt. Installieren mit: apt install smartmontools  bzw.  dnf install smartmontools"
            lsblk -d -o NAME,MODEL,SIZE,ROTA,TYPE
            exit 0
        fi
        bad=0
        if [ -z "$(smartctl --scan)" ]; then echo "Keine Laufwerke mit SMART gefunden (z. B. virtuelle Maschine oder RAID-Controller)."; exit 0; fi
        while read -r dev rest; do
            [ -n "$dev" ] || continue
            type=$(printf '%s' "$rest" | grep -oE '\-d [^ ]+' || true)
            echo "=== $dev $(smartctl -i $type "$dev" | awk -F: '/Device Model|Model Number|Product/{gsub(/^ +/,"",$2); print $2; exit}') ==="
            out=$(smartctl -H -A $type "$dev" 2>&1); rc=$?
            printf '%s\n' "$out" | grep -E 'overall-health|SMART Health Status|Temperature|Reallocated_Sector|Current_Pending|Offline_Uncorrectable|Percentage Used|Media and Data Integrity|Power_On_Hours|Power On Hours|Critical Warning' || true
            if printf '%s' "$out" | grep -qE 'FAILED|FAILING_NOW' || [ $((rc & 8)) -ne 0 ]; then bad=1; echo "!! Laufwerk auffällig"; fi
            echo
        done < <(smartctl --scan)
        if [ "$bad" -eq 1 ]; then echo "!! Mindestens ein Laufwerk ist auffällig – Datensicherung prüfen."; exit 1; fi
        echo "Alle Laufwerke unauffällig."
        """),

    # ================================================================== Linux · Netzwerk
    _e("lx-network-check", "Netzwerk", "Netzwerk prüfen (Linux)",
       "Adressen, Standardroute, Gateway, Internet und Namensauflösung. Rückgabe 1, wenn etwas nicht erreichbar ist.", "bash", 60, r"""
        command -v ip >/dev/null || { echo "Das Programm ip fehlt (Paket iproute2)."; exit 0; }
        ip -br addr | grep -v '^lo '
        echo; ip route show default
        gw=$(ip route show default | awk '/default/{print $3; exit}')
        ok=1; echo
        for t in "Gateway:$gw" "Internet:1.1.1.1"; do
            name=${t%%:*}; host=${t#*:}
            if [ -z "$host" ]; then printf '%-16s kein Ziel\n' "$name"; ok=0; continue; fi
            if ping -c 2 -W 2 "$host" >/dev/null 2>&1; then printf '%-16s erreichbar (%s)\n' "$name" "$host"
            else printf '%-16s NICHT erreichbar (%s)\n' "$name" "$host"; ok=0; fi
        done
        if getent hosts debian.org >/dev/null; then printf '%-16s ok\n' "Namensauflösung"; else printf '%-16s FEHLER\n' "Namensauflösung"; ok=0; fi
        command -v resolvectl >/dev/null && { echo; resolvectl dns 2>/dev/null | grep -v ': *$' || true; }
        [ "$ok" -eq 1 ] || exit 1
        """),
    _e("lx-time-sync", "Netzwerk", "Uhrzeit und Zeitsynchronisierung (Linux)",
       "Zeitzone, ob die Uhr synchronisiert ist und gegen welche Server. Rückgabe 1, wenn die Uhr nicht synchronisiert ist.", "bash", 60, r"""
        timedatectl status
        if command -v chronyc >/dev/null; then echo; chronyc tracking; echo; chronyc sources
        elif systemctl is-active -q systemd-timesyncd; then echo; timedatectl timesync-status 2>/dev/null || true; fi
        [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null)" = "yes" ] || { echo; echo "!! Uhr ist nicht synchronisiert."; exit 1; }
        """),

    # ================================================================== Linux · Wartung
    _e("lx-cleanup", "Wartung & Aufräumen", "Aufräumen: Paket-Cache, alte Pakete, Journal (Linux)",
       "Entfernt nicht mehr benötigte Pakete, leert den Paket-Cache und kürzt das Journal auf 14 Tage. Zeigt den gewonnenen Platz.",
       "bash", 900, r"""
        before=$(df -P / | awk 'NR==2{print $4}')
        if command -v apt-get >/dev/null; then
            DEBIAN_FRONTEND=noninteractive apt-get -y -q autoremove --purge
            apt-get -q clean
        elif command -v dnf >/dev/null; then
            dnf -y -q autoremove; dnf -q clean all
        elif command -v zypper >/dev/null; then
            zypper -n -q clean --all
        fi
        journalctl --vacuum-time=14d -q 2>/dev/null || journalctl --vacuum-time=14d
        find /tmp /var/tmp -xdev -type f -atime +10 -delete 2>/dev/null || true
        after=$(df -P / | awk 'NR==2{print $4}')
        echo
        echo "Gewonnen auf /: $(( (after - before) / 1024 )) MB, frei jetzt: $(df -h --output=avail / | tail -n1 | tr -d ' ')"
        """, changes=True),

    # ================================================================== Docker
    _e("lx-docker-status", "Docker", "Docker-Container prüfen (Linux)",
       "Alle Container mit Zustand und Health-Check, Neustart-Schleifen und Platzbedarf. Rückgabe 1 bei ungesunden oder ständig neu startenden Containern.",
       "bash", 120, r"""
        if ! command -v docker >/dev/null; then echo "Docker ist nicht installiert."; exit 0; fi
        if ! docker info >/dev/null 2>&1; then echo "!! Der Docker-Dienst läuft nicht."; systemctl status docker --no-pager -n 10 2>/dev/null; exit 1; fi
        docker ps -a --format 'table {{.Names}}\t{{.Status}}\t{{.Image}}\t{{.RunningFor}}'
        bad=0
        unhealthy=$(docker ps --filter health=unhealthy --format '{{.Names}}')
        restarting=$(docker ps --filter status=restarting --format '{{.Names}}')
        exited=$(docker ps -a --filter status=exited --format '{{.Names}} {{.Status}}' | grep -v 'Exited (0)' || true)
        [ -n "$unhealthy" ] && { echo; echo "!! Ungesund: $unhealthy"; bad=1; }
        [ -n "$restarting" ] && { echo; echo "!! Startet ständig neu: $restarting"; bad=1; }
        [ -n "$exited" ] && { echo; echo "Mit Fehler beendet:"; printf '  %s\n' "$exited"; }
        echo; docker system df
        exit $bad
        """),
    _e("lx-docker-prune", "Docker", "Docker aufräumen (Linux)",
       "Entfernt gestoppte Container, nicht verwendete Images, Netzwerke und den Build-Cache. Volumes (Daten) bleiben unangetastet.",
       "bash", 900, r"""
        if ! command -v docker >/dev/null; then echo "Docker ist nicht installiert."; exit 0; fi
        if ! docker info >/dev/null 2>&1; then echo "Der Docker-Dienst läuft nicht."; exit 1; fi
        echo "Vorher:"; docker system df
        echo
        docker system prune -a -f
        echo; echo "Nachher:"; docker system df
        """, changes=True),

    # ================================================================== Linux · Neustart
    _e("lx-reboot-warning", "Neustart", "Neustart mit 10 Minuten Vorwarnung (Linux)",
       "Kündigt den Neustart allen angemeldeten Benutzern an und startet nach 10 Minuten neu. Abbrechen mit „Geplanten Neustart abbrechen“.",
       "bash", 30, r"""
        shutdown -r +10 "Wartung: Neustart in 10 Minuten. Bitte Arbeit speichern." && echo "Neustart für $(date -d '+10 min' +%H:%M) Uhr geplant."
        """, changes=True),
    _e("lx-reboot-cancel", "Neustart", "Geplanten Neustart abbrechen (Linux)",
       "Bricht einen mit shutdown geplanten Neustart ab.", "bash", 30, r"""
        shutdown -c "Neustart abgebrochen." && echo "Geplanter Neustart abgebrochen."
        """, changes=True),
]

BY_KEY = {e["key"]: e for e in CATALOG}
assert len(BY_KEY) == len(CATALOG), "doppelter Katalogschlüssel"
assert len({e["name"].lower() for e in CATALOG}) == len(CATALOG), "doppelter Katalogname"


def platform(entry: dict) -> str:
    return "windows" if entry["shell"] in ("powershell", "cmd") else "linux"


def grouped(platform_filter: str = "") -> list[tuple[str, list[dict]]]:
    out = []
    for cat in CATEGORIES:
        items = [e for e in CATALOG if e["category"] == cat and (not platform_filter or platform(e) == platform_filter)]
        if items:
            out.append((cat, items))
    return out
