; SPDX-License-Identifier: GPL-3.0-or-later
; Custom NSIS installer/uninstaller hooks for Nettle (per-machine install).

!define NETTLE_BACKUP_DIR "$TEMP\nettle-upgrade-backup"

Function EnableNettleAutostart
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Nettle" '"$INSTDIR\Nettle.exe" --hidden'
FunctionEnd

!macro NSIS_HOOK_PREFINISHPAGE
  !ifdef MUI_FINISHPAGE_SHOWREADME
    !undef MUI_FINISHPAGE_SHOWREADME
  !endif
  !ifdef MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
    !undef MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
  !endif
  !ifdef MUI_FINISHPAGE_SHOWREADME_TEXT
    !undef MUI_FINISHPAGE_SHOWREADME_TEXT
  !endif
  !ifdef MUI_FINISHPAGE_SHOWREADME_FUNCTION
    !undef MUI_FINISHPAGE_SHOWREADME_FUNCTION
  !endif
  !define MUI_FINISHPAGE_SHOWREADME ""
  !define MUI_FINISHPAGE_SHOWREADME_NOTCHECKED
  !define MUI_FINISHPAGE_SHOWREADME_TEXT "Start Nettle hidden in the tray at Windows sign-in"
  !define MUI_FINISHPAGE_SHOWREADME_FUNCTION EnableNettleAutostart
!macroend

!macro NSIS_HOOK_PREINSTALL
  ; If upgrading an existing installation, back up binaries and stop the service first.
  RMDir /r "${NETTLE_BACKUP_DIR}"
  IfFileExists "$INSTDIR\nettle-service.exe" 0 +8
    CreateDirectory "${NETTLE_BACKUP_DIR}"
    CopyFiles /SILENT "$INSTDIR\nettle-service.exe" "${NETTLE_BACKUP_DIR}\nettle-service.exe"
    IfFileExists "$INSTDIR\Nettle.exe" 0 +2
      CopyFiles /SILENT "$INSTDIR\Nettle.exe" "${NETTLE_BACKUP_DIR}\Nettle.exe"
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" stop'
    Pop $0
    Pop $1
    Sleep 1500
!macroend

!macro NettleRollbackAndAbort _REASON
  DetailPrint "Nettle setup failed: ${_REASON}"
  IfFileExists "${NETTLE_BACKUP_DIR}\nettle-service.exe" 0 +7
    DetailPrint "Rolling back to previous Nettle binaries..."
    CopyFiles /SILENT "${NETTLE_BACKUP_DIR}\nettle-service.exe" "$INSTDIR\nettle-service.exe"
    IfFileExists "${NETTLE_BACKUP_DIR}\Nettle.exe" 0 +2
      CopyFiles /SILENT "${NETTLE_BACKUP_DIR}\Nettle.exe" "$INSTDIR\Nettle.exe"
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" start'
    Pop $2
    Pop $3
  RMDir /r "${NETTLE_BACKUP_DIR}"
  IfSilent +2 0
    MessageBox MB_OK|MB_ICONSTOP "Nettle installation failed: ${_REASON}"
  Abort "Nettle installation failed: ${_REASON}"
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ; 1. Install Windows service ("Nettle", Automatic Delayed, LocalSystem)
  nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" install'
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro NettleRollbackAndAbort "nettle-service install failed (exit $0): $1"
  ${EndIf}

  ; 2. Ensure Interactive Users (*S-1-5-4) can read %ProgramData%\Nettle\api.token if already present
  IfFileExists "$COMMONPROGRAMDATA\Nettle\api.token" 0 +4
    nsExec::ExecToStack 'icacls "$COMMONPROGRAMDATA\Nettle\api.token" /grant "*S-1-5-4:(R)"'
    Pop $0
    Pop $1

  ; 3. Start the service and wait up to 15s for /v1/status to respond with api.token
  nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" start'
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro NettleRollbackAndAbort "nettle-service start failed (exit $0): $1"
  ${EndIf}

  nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$$tokPath = Join-Path $$env:ProgramData ''Nettle\api.token''; for ($$i=0; $$i -lt 30; $$i++) { if (Test-Path $$tokPath) { $$tok = (Get-Content $$tokPath -Raw).Trim(); try { $$r = Invoke-RestMethod -Uri ''http://127.0.0.1:47821/v1/status'' -Headers @{ Authorization = ''Bearer '' + $$tok } -TimeoutSec 2; if ($$r.version) { exit 0 } } catch {} } Start-Sleep -Milliseconds 500 }; exit 1"'
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro NettleRollbackAndAbort "Nettle service did not respond on /v1/status within 15 seconds."
  ${EndIf}

  ; 4. Ensure Start Menu shortcut exists and has AppUserModelID = com.nettle.desktop
  IfFileExists "$SMPROGRAMS\Nettle.lnk" +2 0
    CreateShortcut "$SMPROGRAMS\Nettle.lnk" "$INSTDIR\Nettle.exe" "" "$INSTDIR\Nettle.exe" 0

  RMDir /r "${NETTLE_BACKUP_DIR}"
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop and remove the Windows service
  IfFileExists "$INSTDIR\nettle-service.exe" 0 +6
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" stop'
    Pop $0
    Pop $1
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" uninstall'
    Pop $0
    Pop $1

  ; Ask: Remove Nettle's firewall rules? (default YES; silent /S = YES)
  ${If} ${Silent}
    StrCpy $4 "YES"
  ${Else}
    MessageBox MB_YESNO|MB_ICONQUESTION "Remove Nettle's firewall rules?" IDYES +3 IDNO 0
      StrCpy $4 "NO"
      Goto +2
      StrCpy $4 "YES"
  ${EndIf}

  ${If} $4 == "YES"
    StrCpy $5 "0"
    IfFileExists "$INSTDIR\nettle-service.exe" 0 +4
      nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" panic'
      Pop $5
      Pop $6
    ${If} $5 != "0"
      nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Remove-NetFirewallRule -Group ''Nettle'' -ErrorAction SilentlyContinue"'
      Pop $0
      Pop $1
    ${EndIf}
  ${Else}
    IfSilent +2 0
      MessageBox MB_OK|MB_ICONINFORMATION "Nettle's Windows Firewall rules were kept. To remove them later, open Windows Defender Firewall (wf.msc) or run in an elevated PowerShell: Remove-NetFirewallRule -Group 'Nettle'"
  ${EndIf}

  ; Ask: Delete traffic history and settings? (default NO; silent /S = NO)
  ${If} ${Silent}
    StrCpy $7 "NO"
  ${Else}
    MessageBox MB_YESNO|MB_DEFBUTTON2|MB_ICONQUESTION "Delete your traffic history and settings (%ProgramData%\Nettle)?" IDYES 0 IDNO +3
      StrCpy $7 "YES"
      Goto +2
      StrCpy $7 "NO"
  ${EndIf}

  ${If} $7 == "YES"
    RMDir /r "$COMMONPROGRAMDATA\Nettle"
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Nettle"
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "Nettle"
!macroend
