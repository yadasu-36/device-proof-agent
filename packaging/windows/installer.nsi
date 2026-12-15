Unicode true
!include "MUI2.nsh"
!include "x64.nsh"

Name "Device Proof Agent"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\Device Proof Agent"
RequestExecutionLevel user
SetCompressor /SOLID lzma
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceProofAgent"
!ifdef CROSS_SIGNER
    !uninstfinalize 'python3 "${CROSS_SIGNER}" uninstaller "%1"' = 0
!else
    !uninstfinalize '"${SIGNTOOL}" sign /fd SHA256 /sha1 "${SIGNING_THUMBPRINT}" /s My "%1"' = 0
!endif

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
    ${IfNot} ${RunningX64}
        MessageBox MB_ICONSTOP "Device Proof Agent requires 64-bit Windows."
        Abort
    ${EndIf}
    SetRegView 64
    StrCpy $INSTDIR "$LOCALAPPDATA\Programs\Device Proof Agent"
FunctionEnd

!macro StopAgent
    System::Call 'kernel32::SetEnvironmentVariableW(w "DPA_PROCESS_PATH", w "$INSTDIR\device-proof-agent.exe")'
    ExecWait `"$SYSDIR\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command "Get-Process -Name device-proof-agent -ErrorAction SilentlyContinue | Where-Object { $$_.Path -eq $$env:DPA_PROCESS_PATH } | ForEach-Object { Stop-Process -InputObject $$_ -Force -ErrorAction Stop; $$_.WaitForExit() }; exit 0"` $0
    ${If} $0 != 0
        Abort "Unable to stop Device Proof Agent."
    ${EndIf}
!macroend

Section "Install"
    !insertmacro StopAgent
    SetOutPath "$INSTDIR"
    File /oname=LICENSE "../../LICENSE"
    File /oname=agent.new.exe "${AGENT_BINARY}"
    File /oname=config.defaults.json "${CONFIG_FILE}"
    ClearErrors
    ExecWait '"$INSTDIR\agent.new.exe" --init-tls "$INSTDIR\loopback.cer"' $0
    IfErrors failed
    ${If} $0 != 0
        Goto failed
    ${EndIf}
    IfFileExists "$INSTDIR\config.json" configuration_exists
        CopyFiles /SILENT "$INSTDIR\config.defaults.json" "$INSTDIR\config.json"
    configuration_exists:
    ExecWait '"$INSTDIR\agent.new.exe" --config "$INSTDIR\config.json" --check-config' $0
    ReadRegStr $1 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DeviceProofAgent"
    ${If} $0 != 0
    ${AndIf} $1 != ""
        Goto failed
    ${EndIf}
    Delete "$INSTDIR\agent.old.exe"
    ClearErrors
    IfFileExists "$INSTDIR\device-proof-agent.exe" 0 replace_binary
        Rename "$INSTDIR\device-proof-agent.exe" "$INSTDIR\agent.old.exe"
        IfErrors failed
    replace_binary:
    Rename "$INSTDIR\agent.new.exe" "$INSTDIR\device-proof-agent.exe"
    IfErrors rollback
    ${If} $0 == 0
        Exec '"$INSTDIR\device-proof-agent.exe" --config "$INSTDIR\config.json"'
        IfErrors rollback
    ${EndIf}
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "Device Proof Agent"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "Device Proof Agent contributors"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
    WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '$\"$INSTDIR\Uninstall.exe$\" /S'
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1
    CreateDirectory "$SMPROGRAMS\Device Proof Agent"
    CreateShortcut "$SMPROGRAMS\Device Proof Agent\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
    ${If} $0 == 0
        WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DeviceProofAgent" '$\"$INSTDIR\device-proof-agent.exe$\" --config $\"$INSTDIR\config.json$\"'
    ${Else}
        DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DeviceProofAgent"
        DetailPrint "Configure the HTTPS origin, challenge and encryption public keys, and browser trust for loopback.cer before use."
    ${EndIf}
    Delete "$INSTDIR\agent.old.exe"
    Goto done
    rollback:
        Delete "$INSTDIR\device-proof-agent.exe"
        Rename "$INSTDIR\agent.old.exe" "$INSTDIR\device-proof-agent.exe"
    failed:
        Delete "$INSTDIR\agent.new.exe"
        ReadRegStr $1 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DeviceProofAgent"
        ${If} $1 != ""
            Exec '"$INSTDIR\device-proof-agent.exe" --config "$INSTDIR\config.json"'
        ${EndIf}
        Abort "Device Proof Agent installation failed."
    done:
SectionEnd

Section "Uninstall"
    SetRegView 64
    StrCpy $INSTDIR "$LOCALAPPDATA\Programs\Device Proof Agent"
    !insertmacro StopAgent
    ExecWait '"$INSTDIR\device-proof-agent.exe" --remove-tls' $0
    ${If} $0 != 0
        Abort "Unable to remove local TLS credentials."
    ${EndIf}
    Delete "$INSTDIR\loopback.cer"
    Delete "$INSTDIR\LICENSE"
    Delete "$INSTDIR\agent.old.exe"
    Delete "$INSTDIR\agent.new.exe"
    DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DeviceProofAgent"
    DeleteRegKey HKCU "${UNINSTALL_KEY}"
    Delete "$INSTDIR\device-proof-agent.exe"
    Delete "$INSTDIR\config.json"
    Delete "$INSTDIR\config.defaults.json"
    Delete "$INSTDIR\Uninstall.exe"
    Delete "$SMPROGRAMS\Device Proof Agent\Uninstall.lnk"
    RMDir "$SMPROGRAMS\Device Proof Agent"
    RMDir "$INSTDIR"
SectionEnd
