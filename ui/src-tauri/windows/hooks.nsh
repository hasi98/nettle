; SPDX-License-Identifier: GPL-3.0-or-later
; Custom NSIS installer/uninstaller hooks for Nettle (per-machine install).

!define NETTLE_BACKUP_DIR "$TEMP\nettle-upgrade-backup"

!macro NSIS_HOOK_PREFINISHPAGE
  ; Tauri defines MAINBINARYNAME after including this file.
  Function EnableNettleAutostart
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Nettle" '"$INSTDIR\${MAINBINARYNAME}.exe" --hidden'
  FunctionEnd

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
  ${If} ${FileExists} "$INSTDIR\nettle-service.exe"
    CreateDirectory "${NETTLE_BACKUP_DIR}"
    CopyFiles /SILENT "$INSTDIR\nettle-service.exe" "${NETTLE_BACKUP_DIR}\nettle-service.exe"
    IfFileExists "$INSTDIR\${MAINBINARYNAME}.exe" 0 +2
      CopyFiles /SILENT "$INSTDIR\${MAINBINARYNAME}.exe" "${NETTLE_BACKUP_DIR}\${MAINBINARYNAME}.exe"
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" stop'
    Pop $0
    Pop $1
    ; The stop command only requests shutdown. Wait for Nettle to release its files.
    nsExec::ExecToStack '"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "$$svc = Get-Service Nettle -ErrorAction SilentlyContinue; if ($$svc) { $$svc.WaitForStatus([System.ServiceProcess.ServiceControllerStatus]::Stopped, [TimeSpan]::FromSeconds(15)) } else { exit 0 }"'
    Pop $0
    Pop $1
    ${If} $0 != 0
      IfSilent +2 0
        MessageBox MB_OK|MB_ICONSTOP "Could not confirm Nettle stopped. Close Nettle and retry setup."
      Abort "Could not confirm Nettle stopped."
    ${EndIf}
  ${EndIf}
!macroend

!macro NettleRollbackAndAbort _REASON
  DetailPrint "Nettle setup failed: ${_REASON}"
  Delete "$INSTDIR\windivert\WinDivert64.sys.new"
  Delete "$INSTDIR\windivert\WinDivert.dll.new"
  ${If} ${FileExists} "${NETTLE_BACKUP_DIR}\nettle-service.exe"
    DetailPrint "Rolling back to previous Nettle binaries..."
    CopyFiles /SILENT "${NETTLE_BACKUP_DIR}\nettle-service.exe" "$INSTDIR\nettle-service.exe"
    IfFileExists "${NETTLE_BACKUP_DIR}\${MAINBINARYNAME}.exe" 0 +2
      CopyFiles /SILENT "${NETTLE_BACKUP_DIR}\${MAINBINARYNAME}.exe" "$INSTDIR\${MAINBINARYNAME}.exe"
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" start'
    Pop $2
    Pop $3
  ${EndIf}
  RMDir /r "${NETTLE_BACKUP_DIR}"
  IfSilent +2 0
    MessageBox MB_OK|MB_ICONSTOP "Nettle installation failed: ${_REASON}"
  Abort "Nettle installation failed: ${_REASON}"
!macroend

; Tauri extracts these resources as .new. A running WinDivert driver can
; deny writes even after Nettle exits. Never stop a shared kernel driver.
!macro NettleInstallWinDivert _FILE
  StrCpy $2 "$INSTDIR\windivert\${_FILE}"
  StrCpy $3 "$2.new"
  StrCpy $0 "1"
  ${If} ${FileExists} "$2"
    nsExec::ExecToStack '"$SYSDIR\fc.exe" /B "$2" "$3"'
    Pop $0
    Pop $1
  ${EndIf}
  ${If} $0 == "0"
    DetailPrint "Reusing identical ${_FILE}"
    Delete "$3"
  ${ElseIf} $0 == "1"
    ; MOVEFILE_REPLACE_EXISTING leaves the original intact on a sharing violation.
    System::Call 'kernel32::MoveFileExW(w r3, w r2, i 1) i.r0'
    ${If} $0 == "0"
      !insertmacro NettleRollbackAndAbort "Cannot replace ${_FILE}. Restart Windows and retry setup."
    ${EndIf}
  ${Else}
    !insertmacro NettleRollbackAndAbort "Cannot compare ${_FILE} (exit $0). Restart Windows and retry setup."
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  !insertmacro NettleInstallWinDivert "WinDivert64.sys"
  !insertmacro NettleInstallWinDivert "WinDivert.dll"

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

  nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" wait-ready'
  Pop $0
  Pop $1
  ${If} $0 != 0
    !insertmacro NettleRollbackAndAbort "$1"
  ${EndIf}

  ; 4. Ensure Start Menu shortcut exists and has AppUserModelID = com.nettle.desktop
  IfFileExists "$SMPROGRAMS\Nettle.lnk" +2 0
    CreateShortcut "$SMPROGRAMS\Nettle.lnk" "$INSTDIR\${MAINBINARYNAME}.exe" "" "$INSTDIR\${MAINBINARYNAME}.exe" 0

  RMDir /r "${NETTLE_BACKUP_DIR}"
!macroend

!macro NettleRemoveWinDivert _FILE
  StrCpy $2 "$INSTDIR\windivert\${_FILE}"
  ClearErrors
  Delete "$2"
  ${If} ${Errors}
    ; Only defer deletion under a unique name. Reinstalling before a
    ; reboot must never cause Windows to delete the newly installed file.
    ClearErrors
    GetTempFileName $3 "$INSTDIR\windivert"
    ${IfNot} ${Errors}
      System::Call 'kernel32::MoveFileExW(w r2, w r3, i 1) i.r0'
      Delete /REBOOTOK "$3"
      ${If} $0 == "0"
        DetailPrint "Leaving locked ${_FILE} in place."
      ${EndIf}
    ${EndIf}
  ${EndIf}
  ClearErrors
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  ; Stop and remove the Windows service
  ${If} ${FileExists} "$INSTDIR\nettle-service.exe"
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" stop'
    Pop $0
    Pop $1
    nsExec::ExecToStack '"$INSTDIR\nettle-service.exe" uninstall'
    Pop $0
    Pop $1
  ${EndIf}

  !insertmacro NettleRemoveWinDivert "WinDivert.dll"
  !insertmacro NettleRemoveWinDivert "WinDivert64.sys"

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
      nsExec::ExecToStack 'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Remove-NetFirewallRule -Group Nettle -ErrorAction SilentlyContinue"'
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
