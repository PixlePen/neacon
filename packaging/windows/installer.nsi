; Neacon – Windows-Installer (NSIS, Modern UI 2)
; Nolden.Tech · bauen · testen · verstehen · verbessern
;
; Erwartete Defines (vom Build-Skript gesetzt):
;   VERSION   z. B. 0.3.0
;   SRCDIR    Ordner mit der fertigen Programmstruktur (Neacon.exe, python313.dll, app\, Lib\ …)
;   ARTDIR    Ordner mit neacon.ico, welcome.bmp, header.bmp
;   OUTFILE   Zieldatei des Setups

Unicode true
SetCompressor /SOLID lzma
SetCompressorDictSize 32
ManifestDPIAware true

!define APPNAME     "Neacon"
!define COMPANY     "Nolden.Tech"
!define WEBSITE     "https://www.nolden.tech"
!define WINTITLE    "Neacon · Nolden.Tech"
!define UNINSTKEY   "Software\Microsoft\Windows\CurrentVersion\Uninstall\NoldenTech.Neacon"
!define APPKEY      "Software\Nolden.Tech\Neacon"

Name "${APPNAME}"
Caption "${APPNAME} ${VERSION} – Setup"
BrandingText "${COMPANY} · bauen · testen · verstehen · verbessern"
OutFile "${OUTFILE}"
; Installation pro Benutzer: keine Administratorrechte nötig.
RequestExecutionLevel user
InstallDir "$LOCALAPPDATA\Programs\Neacon"
InstallDirRegKey HKCU "${APPKEY}" "InstallDir"
ShowInstDetails nevershow
ShowUninstDetails nevershow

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
!include "WinMessages.nsh"

; ---------------------------------------------------------------- Optik
!define MUI_ICON   "${ARTDIR}\neacon.ico"
!define MUI_UNICON "${ARTDIR}\neacon.ico"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "${ARTDIR}\header.bmp"
!define MUI_HEADERIMAGE_UNBITMAP "${ARTDIR}\header.bmp"
!define MUI_WELCOMEFINISHPAGE_BITMAP "${ARTDIR}\welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "${ARTDIR}\welcome.bmp"
!define MUI_BGCOLOR "06100C"
!define MUI_TEXTCOLOR "EAFFF1"
!define MUI_ABORTWARNING

; ---------------------------------------------------------------- Seiten
!define MUI_WELCOMEPAGE_TITLE "Willkommen bei Neacon ${VERSION}"
!define MUI_WELCOMEPAGE_TEXT "Neacon ist das lokale Netzwerk-Inventar und Live-Monitoring von Nolden.Tech für Homelabs und kleine Netzwerke.$\r$\n$\r$\n• Geräte und Dienste erfassen$\r$\n• Erreichbarkeit automatisch prüfen$\r$\n• Ausfälle nachvollziehbar protokollieren$\r$\n$\r$\nNeacon läuft vollständig lokal – ohne Cloud-Konto. Für die Installation sind keine Administratorrechte nötig."
!insertmacro MUI_PAGE_WELCOME

!define MUI_LICENSEPAGE_TEXT_TOP "Bitte lies die Hinweise zur verantwortungsvollen Nutzung."
!define MUI_LICENSEPAGE_CHECKBOX
!define MUI_LICENSEPAGE_CHECKBOX_TEXT "Ich nutze Neacon nur für Netze, die ich verwalte oder prüfen darf."
!insertmacro MUI_PAGE_LICENSE "${ARTDIR}\HINWEISE.txt"

!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES

!define MUI_FINISHPAGE_TITLE "Neacon ist bereit"
!define MUI_FINISHPAGE_TEXT "Neacon wurde erfolgreich installiert. Du findest es im Startmenü unter „Nolden.Tech“.$\r$\n$\r$\nDeine Daten liegen unter %LOCALAPPDATA%\Nolden.Tech\Neacon."
!define MUI_FINISHPAGE_RUN "$INSTDIR\Neacon.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Neacon jetzt starten"
!define MUI_FINISHPAGE_LINK "nolden.tech besuchen"
!define MUI_FINISHPAGE_LINK_LOCATION "${WEBSITE}"
!define MUI_FINISHPAGE_LINK_COLOR "41FF8A"
!insertmacro MUI_PAGE_FINISH

!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "German"

; ---------------------------------------------------------------- Hilfen
!macro CLOSE_RUNNING
  ; Ab 0.4.0 läuft Neacon im Tray weiter – sauber über die eigene Beenden-Funktion stoppen.
  IfFileExists "$INSTDIR\Neacon.exe" 0 +2
    ExecWait '"$INSTDIR\Neacon.exe" --quit'
  ; Ältere Versionen (Fenster ohne Tray) bzw. falls noch ein Fenster offen ist
  FindWindow $0 "" "${WINTITLE}"
  ${If} $0 <> 0
    MessageBox MB_OKCANCEL|MB_ICONINFORMATION "Neacon ist noch geöffnet.$\r$\nBitte beende Neacon (Tray-Symbol → „Neacon beenden“) und klicke dann auf OK." IDOK +2
    Abort
    FindWindow $0 "" "${WINTITLE}"
    ${If} $0 <> 0
      SendMessage $0 ${WM_CLOSE} 0 0
      Sleep 2500
    ${EndIf}
  ${EndIf}
!macroend

Function .onInit
  !insertmacro CLOSE_RUNNING
FunctionEnd

Function un.onInit
  !insertmacro CLOSE_RUNNING
FunctionEnd

; ---------------------------------------------------------------- Installation
Section "Neacon (erforderlich)" SecMain
  SectionIn RO
  SetOutPath "$INSTDIR"
  ; Alte Programmdateien entfernen (Daten liegen getrennt unter %LOCALAPPDATA%\Nolden.Tech\Neacon)
  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\Lib"
  File /r "${SRCDIR}\*.*"

  WriteUninstaller "$INSTDIR\Uninstall Neacon.exe"

  CreateDirectory "$SMPROGRAMS\Nolden.Tech"
  CreateShortcut "$SMPROGRAMS\Nolden.Tech\Neacon.lnk" "$INSTDIR\Neacon.exe" "" "$INSTDIR\Neacon.exe" 0 SW_SHOWNORMAL "" "Netzwerk-Inventar und Live-Monitoring"
  CreateShortcut "$SMPROGRAMS\Nolden.Tech\Neacon deinstallieren.lnk" "$INSTDIR\Uninstall Neacon.exe"

  WriteRegStr HKCU "${APPKEY}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${APPKEY}" "Version" "${VERSION}"

  WriteRegStr HKCU "${UNINSTKEY}" "DisplayName" "Neacon"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINSTKEY}" "Publisher" "${COMPANY}"
  WriteRegStr HKCU "${UNINSTKEY}" "URLInfoAbout" "${WEBSITE}"
  WriteRegStr HKCU "${UNINSTKEY}" "DisplayIcon" "$INSTDIR\Neacon.exe"
  WriteRegStr HKCU "${UNINSTKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTKEY}" "UninstallString" '"$INSTDIR\Uninstall Neacon.exe"'
  WriteRegStr HKCU "${UNINSTKEY}" "QuietUninstallString" '"$INSTDIR\Uninstall Neacon.exe" /S'
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTKEY}" "NoRepair" 1
  ${GetSize} "$INSTDIR" "/S=0K" $0 $1 $2
  IntFmt $0 "0x%08X" $0
  WriteRegDWORD HKCU "${UNINSTKEY}" "EstimatedSize" "$0"
SectionEnd

Section "Desktop-Verknüpfung" SecDesktop
  CreateShortcut "$DESKTOP\Neacon.lnk" "$INSTDIR\Neacon.exe" "" "$INSTDIR\Neacon.exe" 0 SW_SHOWNORMAL "" "Netzwerk-Inventar und Live-Monitoring"
SectionEnd

Section /o "Mit Windows starten" SecAutostart
  CreateShortcut "$SMSTARTUP\Neacon.lnk" "$INSTDIR\Neacon.exe" "--minimized" "$INSTDIR\Neacon.exe" 0 SW_SHOWMINIMIZED
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${SecMain} "Programmdateien inkl. eingebetteter Python-Laufzeit."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecDesktop} "Verknüpfung auf dem Desktop anlegen."
  !insertmacro MUI_DESCRIPTION_TEXT ${SecAutostart} "Neacon bei der Anmeldung automatisch starten, damit das Monitoring durchgehend läuft."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Function .onInstSuccess
  ; WebView2 (Programmfenster) prüfen – auf Windows 10/11 meist vorhanden.
  ReadRegStr $0 HKLM "SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${If} $0 == ""
    ReadRegStr $0 HKCU "Software\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}" "pv"
  ${EndIf}
  ${If} $0 == ""
  ${OrIf} $0 == "0.0.0.0"
    IfSilent +2
    MessageBox MB_ICONINFORMATION "Hinweis: Die Microsoft Edge WebView2 Runtime wurde nicht gefunden.$\r$\n$\r$\nNeacon öffnet sich dann automatisch in Microsoft Edge im App-Modus. Für das eigene Programmfenster kannst du die WebView2 Runtime kostenlos bei Microsoft installieren."
  ${EndIf}
FunctionEnd

; ---------------------------------------------------------------- Deinstallation
Section "Uninstall"
  Delete "$DESKTOP\Neacon.lnk"
  Delete "$SMSTARTUP\Neacon.lnk"
  Delete "$SMPROGRAMS\Nolden.Tech\Neacon.lnk"
  Delete "$SMPROGRAMS\Nolden.Tech\Neacon deinstallieren.lnk"
  RMDir "$SMPROGRAMS\Nolden.Tech"

  RMDir /r "$INSTDIR\app"
  RMDir /r "$INSTDIR\Lib"
  Delete "$INSTDIR\*.*"
  RMDir "$INSTDIR"

  DeleteRegKey HKCU "${UNINSTKEY}"
  DeleteRegKey HKCU "${APPKEY}"
  DeleteRegKey /ifempty HKCU "Software\Nolden.Tech"

  IfSilent done
  MessageBox MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 "Sollen auch deine Neacon-Daten (Hosts, Verlauf, Scans, Logs) gelöscht werden?$\r$\n$\r$\nOrdner: $LOCALAPPDATA\Nolden.Tech\Neacon" IDNO done
  RMDir /r "$LOCALAPPDATA\Nolden.Tech\Neacon"
  RMDir "$LOCALAPPDATA\Nolden.Tech"
  done:
SectionEnd
