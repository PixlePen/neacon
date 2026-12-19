; Neacon Agent – Windows-Installer (NSIS, Modern UI 2) · Nolden.Tech
;
; Interaktiv: Server-Adresse und Registrierungscode werden abgefragt.
; Unbeaufsichtigt (GPO, RMM, Skript):
;   Neacon-Agent-Setup-<version>.exe /S /SERVER=https://neacon.example.de /CODE=NEAC-XXXX-XXXX-XXXX [/MESH=1]
;   /MESH=1 installiert zusätzlich die Fernwartung (MeshCentral-Agent) für die Organisation des Agenten.
;   /NOSCRIPTS=1 sperrt Skripte aus Neacon auf diesem Gerät (Datei no-scripts im Konfigurationsordner).
; Update: Setup erneut ausführen – ohne /CODE bleibt die bestehende Registrierung erhalten.
;
; Defines vom Build-Skript: VERSION, SRCDIR, ARTDIR, OUTFILE

Unicode true
SetCompressor /SOLID lzma
ManifestDPIAware true

!define APPNAME   "Neacon Agent"
!define COMPANY   "Nolden.Tech"
!define WEBSITE   "https://www.nolden.tech"
!define SVC       "NeaconAgent"
!define UNINSTKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\NoldenTech.NeaconAgent"

Name "${APPNAME}"
Caption "${APPNAME} ${VERSION} – Setup"
BrandingText "${COMPANY} · bauen · testen · verstehen · verbessern"
OutFile "${OUTFILE}"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\Nolden.Tech\Neacon Agent"
ShowInstDetails show

VIProductVersion "${VERSION}.0"
VIAddVersionKey /LANG=1031 "ProductName" "${APPNAME}"
VIAddVersionKey /LANG=1031 "CompanyName" "${COMPANY}"
VIAddVersionKey /LANG=1031 "FileDescription" "${APPNAME} Setup"
VIAddVersionKey /LANG=1031 "FileVersion" "${VERSION}"
VIAddVersionKey /LANG=1031 "ProductVersion" "${VERSION}"
VIAddVersionKey /LANG=1031 "LegalCopyright" "© Dennis Nolden · Nolden.Tech"

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "nsDialogs.nsh"
!include "x64.nsh"
!include "StrFunc.nsh"
${StrStr}
${UnStrStr}

!define MUI_ICON   "${ARTDIR}\neacon.ico"
!define MUI_UNICON "${ARTDIR}\neacon.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "${ARTDIR}\header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "${ARTDIR}\header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${ARTDIR}\welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${ARTDIR}\welcome.bmp"
!define MUI_ABORTWARNING

Var SERVER
Var CODE
Var CFGDIR
Var HasConfig
Var hServer
Var hCode
Var MESH
Var hMesh
Var NOSCRIPTS

!define MUI_WELCOMEPAGE_TITLE "Neacon Agent ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "Der Neacon Agent verbindet dieses Gerät mit deinem Neacon Server.$\r$\n$\r$\n• meldet Erreichbarkeit (Heartbeat) und Inventar$\r$\n• prüft als Standort-Probe Hosts und Dienste im Netz vor Ort$\r$\n• verbindet sich nur ausgehend per HTTPS – kein offener Port$\r$\n• führt Skripte nur aus, wenn deine Organisation sie einschaltet – und nur vom eigenen Server signiert$\r$\n$\r$\nDu brauchst die Adresse deines Neacon Servers und einen Registrierungscode (Server → Agenten → „Agent hinzufügen“)."
!insertmacro MUI_PAGE_WELCOME
Page custom AgentPage AgentPageLeave
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "Neacon Agent läuft"
!define MUI_FINISHPAGE_TEXT "Der Agent ist als Windows-Dienst „Neacon Agent“ installiert und meldet sich in wenigen Sekunden beim Server.$\r$\n$\r$\nProtokoll: %ProgramData%\Nolden.Tech\Neacon Agent\agent.log"
!define MUI_FINISHPAGE_LINK "nolden.tech besuchen"
!define MUI_FINISHPAGE_LINK_LOCATION "${WEBSITE}"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "German"

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "Der Neacon Agent benötigt ein 64-Bit-Windows." /SD IDOK
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $CFGDIR "$APPDATA\Nolden.Tech\Neacon Agent"
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/SERVER=" $SERVER
  ClearErrors
  ${GetOptions} $R0 "/CODE=" $CODE
  ClearErrors
  ${GetOptions} $R0 "/NOSCRIPTS=" $NOSCRIPTS
  ClearErrors
  ${GetOptions} $R0 "/MESH=" $MESH
  ${If} $MESH != "1"
    StrCpy $MESH "0"
  ${EndIf}
  StrCpy $HasConfig "0"
  ${If} ${FileExists} "$CFGDIR\agent.json"
    StrCpy $HasConfig "1"
  ${EndIf}
  ${If} ${Silent}
  ${AndIf} $HasConfig == "0"
    ${If} $SERVER == ""
    ${OrIf} $CODE == ""
      SetErrorLevel 2
      Abort
    ${EndIf}
  ${EndIf}
FunctionEnd

Function AgentPage
  !insertmacro MUI_HEADER_TEXT "Mit Neacon Server verbinden" "Adresse und einmaligen Registrierungscode eingeben."
  nsDialogs::Create 1018
  Pop $0
  ${NSD_CreateLabel} 0 0 100% 12u "Adresse des Neacon Servers:"
  Pop $0
  ${NSD_CreateText} 0 14u 100% 13u "$SERVER"
  Pop $hServer
  ${NSD_CreateLabel} 0 36u 100% 12u "Registrierungscode (NEAC-XXXX-XXXX-XXXX, 24 h gültig):"
  Pop $0
  ${NSD_CreateText} 0 50u 100% 13u "$CODE"
  Pop $hCode
  ${If} $HasConfig == "1"
    ${NSD_CreateLabel} 0 76u 100% 30u "Dieses Gerät ist bereits registriert. Felder leer lassen, um die bestehende Registrierung zu behalten (Update). Nur für eine neue Registrierung ausfüllen."
    Pop $0
  ${Else}
    ${NSD_CreateLabel} 0 76u 100% 30u "Den Code erzeugst du im Neacon Server unter „Agenten → Agent hinzufügen“. Er bindet dieses Gerät an eine Organisation und ist nur einmal verwendbar."
    Pop $0
  ${EndIf}
  ${NSD_CreateCheckbox} 0 106u 100% 12u "Fernwartung (MeshCentral) mitinstallieren"
  Pop $hMesh
  ${If} $MESH == "1"
    ${NSD_Check} $hMesh
  ${EndIf}
  ${NSD_CreateLabel} 12u 119u 95% 20u "Techniker deines Neacon Servers können sich dann auf dieses Gerät schalten (Bildschirm, Terminal, Dateien). Der Benutzer sieht dabei einen Hinweis."
  Pop $0
  nsDialogs::Show
FunctionEnd

Function AgentPageLeave
  ${NSD_GetText} $hServer $SERVER
  ${NSD_GetText} $hCode $CODE
  ${NSD_GetState} $hMesh $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $MESH "1"
  ${Else}
    StrCpy $MESH "0"
  ${EndIf}
  ${If} $HasConfig == "1"
  ${AndIf} $CODE == ""
    Return
  ${EndIf}
  StrCpy $0 $SERVER 8
  ${If} $0 != "https://"
    MessageBox MB_ICONEXCLAMATION "Bitte die Server-Adresse mit https:// angeben, z. B. https://neacon.nolden.tech"
    Abort
  ${EndIf}
  ${If} $CODE == ""
    MessageBox MB_ICONEXCLAMATION "Bitte den Registrierungscode eingeben."
    Abort
  ${EndIf}
FunctionEnd

Section "Neacon Agent" SecMain
  SectionIn RO
  SetRegView 64
  SetShellVarContext all
  DetailPrint "Stoppe vorhandenen Dienst …"
  nsExec::Exec 'sc.exe stop ${SVC}'
  StrCpy $R1 0
  ${Do}
    nsExec::ExecToStack 'sc.exe query ${SVC}'
    Pop $R2
    Pop $R3
    ${If} $R2 != "0"
      ${Break}
    ${EndIf}
    ${StrStr} $R4 $R3 "STOPPED"
    ${If} $R4 != ""
      ${Break}
    ${EndIf}
    Sleep 1000
    IntOp $R1 $R1 + 1
  ${LoopUntil} $R1 >= 30

  SetOutPath "$INSTDIR"
  File /r "${SRCDIR}\*.*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  ; Konfigurationsordner nur für SYSTEM und Administratoren (enthält die Zugangsdaten)
  CreateDirectory "$CFGDIR"
  nsExec::Exec 'icacls.exe "$CFGDIR" /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F'

  ${If} $CODE != ""
    DetailPrint "Registriere beim Neacon Server …"
    nsExec::ExecToStack '"$INSTDIR\python.exe" -I -m app.agent enroll --server "$SERVER" --code "$CODE" --force'
    Pop $0
    Pop $1
    DetailPrint "$1"
    ${If} $0 != "0"
      MessageBox MB_ICONSTOP "Registrierung fehlgeschlagen:$\r$\n$\r$\n$1$\r$\nBitte Server-Adresse und Code prüfen (Code nur einmal und 24 h gültig) und das Setup erneut ausführen." /SD IDOK
      SetErrorLevel 3
      Abort
    ${EndIf}
  ${EndIf}

  ${If} $NOSCRIPTS == "1"
    FileOpen $0 "$CFGDIR\no-scripts" w
    FileWrite $0 "Skripte aus Neacon sind auf diesem Gerät gesperrt (Setup /NOSCRIPTS=1)."
    FileClose $0
  ${EndIf}

  ; 0.9.4: SNMP-Traps von Geräten im lokalen Netz (UDP 162) – nur wenn der Agent als Standort-Probe empfängt
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Neacon Agent SNMP-Traps"'
  ; 1.1: Syslog von Netzwerkgeräten (UDP 514) für das SIEM – nur bei Standort-Proben, nur aus freigegebenen Netzen
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Neacon Agent Syslog"'
  nsExec::Exec 'netsh advfirewall firewall add rule name="Neacon Agent Syslog" dir=in action=allow protocol=UDP localport=514 program="$INSTDIR\python.exe" profile=domain,private'
  nsExec::Exec 'netsh advfirewall firewall add rule name="Neacon Agent SNMP-Traps" dir=in action=allow protocol=UDP localport=162 program="$INSTDIR\python.exe" profile=domain,private'

  DetailPrint "Richte Windows-Dienst ein …"
  nsExec::Exec 'sc.exe query ${SVC}'
  Pop $0
  ${If} $0 == "0"
    nsExec::Exec 'sc.exe config ${SVC} binPath= "\"$INSTDIR\NeaconAgentService.exe\"" start= delayed-auto'
  ${Else}
    nsExec::Exec 'sc.exe create ${SVC} binPath= "\"$INSTDIR\NeaconAgentService.exe\"" start= delayed-auto DisplayName= "Neacon Agent"'
  ${EndIf}
  nsExec::Exec 'sc.exe description ${SVC} "Neacon Agent von Nolden.Tech: Heartbeat, Inventar und Standort-Probe für den Neacon Server. Verbindet sich nur ausgehend per HTTPS."'
  nsExec::Exec 'sc.exe failure ${SVC} reset= 86400 actions= restart/10000/restart/30000/restart/60000'
  nsExec::Exec 'sc.exe start ${SVC}'

  ${If} $MESH == "1"
    DetailPrint "Installiere Fernwartung (MeshCentral) …"
    nsExec::ExecToStack '"$INSTDIR\python.exe" -I -m app.agent remote-install'
    Pop $0
    Pop $1
    DetailPrint "$1"
    ${If} $0 != "0"
      MessageBox MB_ICONEXCLAMATION "Der Neacon Agent läuft, aber die Fernwartung konnte nicht installiert werden:$\r$\n$\r$\n$1$\r$\nSpäter erneut versuchen: Setup noch einmal ausführen (Felder leer lassen) und „Fernwartung mitinstallieren“ anhaken." /SD IDOK
    ${EndIf}
  ${EndIf}

  WriteRegStr HKLM "${UNINSTKEY}" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTKEY}" "Publisher" "${COMPANY}"
  WriteRegStr HKLM "${UNINSTKEY}" "URLInfoAbout" "${WEBSITE}"
  WriteRegStr HKLM "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\NeaconAgentService.exe"
  WriteRegStr HKLM "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  WriteRegDWORD HKLM "${UNINSTKEY}" "EstimatedSize" $0
SectionEnd

Function un.onInit
  SetRegView 64
  SetShellVarContext all
  StrCpy $CFGDIR "$APPDATA\Nolden.Tech\Neacon Agent"
FunctionEnd

Section "Uninstall"
  DetailPrint "Stoppe Dienst …"
  nsExec::Exec 'sc.exe stop ${SVC}'
  StrCpy $R1 0
  ${Do}
    nsExec::ExecToStack 'sc.exe query ${SVC}'
    Pop $R2
    Pop $R3
    ${If} $R2 != "0"
      ${Break}
    ${EndIf}
    ${UnStrStr} $R4 $R3 "STOPPED"
    ${If} $R4 != ""
      ${Break}
    ${EndIf}
    Sleep 1000
    IntOp $R1 $R1 + 1
  ${LoopUntil} $R1 >= 30
  DetailPrint "Melde beim Neacon Server ab …"
  nsExec::ExecToLog '"$INSTDIR\python.exe" -I -m app.agent unenroll'
  ${If} ${FileExists} "$INSTDIR\NeaconFernwartung.exe"
    DetailPrint "Entferne Fernwartung …"
    nsExec::ExecToLog '"$INSTDIR\NeaconFernwartung.exe" -fulluninstall'
  ${EndIf}
  nsExec::Exec 'sc.exe delete ${SVC}'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Neacon Agent SNMP-Traps"'
  nsExec::Exec 'netsh advfirewall firewall delete rule name="Neacon Agent Syslog"'
  RMDir /r "$INSTDIR"
  RMDir /r "$CFGDIR"
  RMDir "$APPDATA\Nolden.Tech"
  DeleteRegKey HKLM "${UNINSTKEY}"
SectionEnd
