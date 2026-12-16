Unicode true
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

!if "${APP_ARCH}" == "x64"
    !define NATIVE_ARCH IsNativeAMD64
    !define REG_VIEW 64
!else if "${APP_ARCH}" == "x86"
    !define NATIVE_ARCH IsNativeIA32
    !define REG_VIEW 32
!else
    !error "Specify APP_ARCH as x64 or x86."
!endif

Name "Device Proof Agent"
OutFile "${OUTPUT_FILE}"
RequestExecutionLevel admin
!if "${APP_ARCH}" == "x64"
    InstallDir "$PROGRAMFILES64\Device Proof Agent"
!else
    InstallDir "$PROGRAMFILES32\Device Proof Agent"
!endif
!define SERVICE_KEY "SYSTEM\CurrentControlSet\Services\DeviceProofAgent"
!define SERVICE_PATH '$\"$INSTDIR\device-proof-agent.exe$\" --service --config $\"$INSTDIR\config.json$\"'
!define CHROME_HOST "Software\Google\Chrome\NativeMessagingHosts\org.deviceproof.agent"
!define EDGE_HOST "Software\Microsoft\Edge\NativeMessagingHosts\org.deviceproof.agent"
!define HOST_FILE "$INSTDIR\org.deviceproof.agent.json"
Var Existing
Var Running
Var OldStart
Var HadTrust
Var Renew
Var Installed
Var ConfigPlaced
Var Failure
Var LogAgent
Var InstallStage
SetCompressor /SOLID lzma
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\DeviceProofAgent"
!ifdef CROSS_SIGNER
    !uninstfinalize 'python3 "${CROSS_SIGNER}" uninstaller "%1"' = 0
!else
    !uninstfinalize '"${SIGNTOOL}" sign /fd SHA256 ${TIMESTAMP_OPTIONS} /sha1 "${SIGNING_THUMBPRINT}" /s My "%1"' = 0
    !ifdef RELEASE_BUILD
        !uninstfinalize '"${SIGNTOOL}" verify /pa /all /tw "%1"' = 0
    !endif
!endif

!ifdef VERIFY_WINDOW
    !ifdef CONFIG_FILE
        !error "The generic installer must not include a deployment profile."
    !endif
    !define MUI_FINISHPAGE_TEXT "设备验证服务已启动，内网动态验证已启用。无需另外导入配置。"
!else ifdef BROWSER_BUNDLE
    !include "../native/extension.nsh"
    !ifdef OFFLINE_EXTENSION
        !define MUI_FINISHPAGE_TEXT "已安装本机服务和浏览器连接程序，安全扩展已存放到本机。请重启 Chrome 或 Edge。受管浏览器将按企业策略加载扩展。若未启用，请联系管理员。"
    !else
        !define MUI_FINISHPAGE_TEXT "已安装本机服务与浏览器连接程序。请重启 Chrome 或 Edge，并按浏览器提示启用安全扩展。受管电脑由 IT 分发扩展。"
    !endif
!endif
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

Function .onInit
    ${IfNot} ${AtLeastWin7}
        MessageBox MB_ICONSTOP "Device Proof Agent requires Windows 7 SP1 or later."
        Abort
    ${EndIf}
    ${If} ${IsWin7}
    ${AndIfNot} ${AtLeastServicePack} 1
        MessageBox MB_ICONSTOP "Please install Windows 7 Service Pack 1 or later."
        Abort
    ${EndIf}
    ${IfNot} ${${NATIVE_ARCH}}
        MessageBox MB_ICONSTOP "This installer requires Windows ${APP_ARCH}. Please download the matching installer."
        Abort
    ${EndIf}
    SetRegView ${REG_VIEW}
    SetShellVarContext all
    !if "${APP_ARCH}" == "x64"
        StrCpy $INSTDIR "$PROGRAMFILES64\Device Proof Agent"
    !else
        StrCpy $INSTDIR "$PROGRAMFILES32\Device Proof Agent"
    !endif
    ${IfNot} ${FileExists} "$SYSDIR\ucrtbase.dll"
        MessageBox MB_ICONSTOP "Install the Microsoft Universal C Runtime (KB2999226 or later) and try again."
        Abort
    ${EndIf}
    ReadRegStr $0 HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "DeviceProofAgent"
    ${If} $0 != ""
        MessageBox MB_ICONSTOP "A per-user installation is active. Preserve its original signing identity and complete the device migration before installing the system service."
        Abort
    ${EndIf}
    !ifdef VERIFY_WINDOW
        MessageBox MB_OKCANCEL|MB_ICONINFORMATION "将安装本机设备验证服务并启用内网动态验证。升级会保留设备身份和原有 HTTPS 入口。" /SD IDOK IDOK +2
    !else ifdef OFFLINE_EXTENSION
        MessageBox MB_OKCANCEL|MB_ICONINFORMATION "将安装设备验证服务、Chrome 和 Edge 连接程序及离线安全扩展。浏览器按企业策略启用扩展。" /SD IDOK IDOK +2
    !else ifdef NATIVE_MESSAGING
        MessageBox MB_OKCANCEL|MB_ICONINFORMATION "安装包将启动设备验证服务，注册 Chrome 和 Edge 连接程序。若已配置商店分发，浏览器将请求安装安全扩展，您可在浏览器中确认或拒绝。" /SD IDOK IDOK +2
    !else
        MessageBox MB_OKCANCEL|MB_ICONINFORMATION "Device Proof Agent will run at startup as a Windows service. Setup will authorize only this computer's HTTPS certificate for 127.0.0.1 in Trusted People. Administrators can maintain or uninstall the service." /SD IDCANCEL IDOK +2
    !endif
        Abort
FunctionEnd

!macro RunChecked COMMAND LABEL
    ClearErrors
    ExecWait '${COMMAND}' $0
    IfErrors ${LABEL}
    IntCmp $0 0 +2
        Goto ${LABEL}
!macroend

; Only invoke the payload extracted by this installer. Never pass raw errors,
; command lines, environment data or deployment values to the log writer.
!macro InstallEvent EVENT
    ${If} $LogAgent != ""
        ExecWait '"$LogAgent" --installer-event ${EVENT}' $R9
        ClearErrors
    ${EndIf}
!macroend

!macro ServiceState
    StrCpy $Running "unknown"
    System::Call 'advapi32::OpenSCManagerW(p 0,p 0,i 1)p.r1'
    System::Call 'advapi32::OpenServiceW(p r1,w "DeviceProofAgent",i 4)p.r2'
    System::Alloc 28
    Pop $3
    System::Call 'advapi32::QueryServiceStatus(p r2,p r3)i.r4'
    ${If} $4 != 0
        System::Call '*$3(i,i.r4)'
        ${If} $4 == 4
            StrCpy $Running "yes"
        ${ElseIf} $4 == 1
            StrCpy $Running "no"
        ${EndIf}
    ${EndIf}
    System::Free $3
    System::Call 'advapi32::CloseServiceHandle(p r2)'
    System::Call 'advapi32::CloseServiceHandle(p r1)'
!macroend

!macro CheckHost KEY
    ReadRegStr $0 HKLM "${KEY}" ""
    ${If} $0 != ""
    ${AndIf} $0 != "${HOST_FILE}"
        Goto refuse
    ${EndIf}
!macroend

!macro RemoveHost KEY
    ReadRegStr $0 HKLM "${KEY}" ""
    ${If} $0 == "${HOST_FILE}"
        DeleteRegValue HKLM "${KEY}" ""
        DeleteRegKey /ifempty HKLM "${KEY}"
    ${EndIf}
!macroend

Section "Install"
    StrCpy $Renew "no"
    StrCpy $Failure "Unable to verify the existing system service."
    !ifndef VERIFY_WINDOW
    !ifdef NATIVE_MESSAGING
        SetRegView 32
        !insertmacro CheckHost "${CHROME_HOST}"
        !insertmacro CheckHost "${EDGE_HOST}"
        SetRegView ${REG_VIEW}
    !endif
    !endif
    ReadRegStr $0 HKLM "${SERVICE_KEY}" "ImagePath"
    ${If} $0 != ""
        StrCmp $0 '${SERVICE_PATH}' 0 refuse
        ReadRegStr $0 HKLM "${SERVICE_KEY}" "ObjectName"
        StrCmp $0 "NT SERVICE\DeviceProofAgent" 0 refuse
        ReadRegDWORD $OldStart HKLM "${SERVICE_KEY}" "Start"
        !insertmacro ServiceState
        StrCmp $Running "unknown" refuse
        StrCpy $Existing "yes"
        IfFileExists "$INSTDIR\device-proof-agent.exe" 0 refuse
        !ifdef VERIFY_WINDOW
            ${If} $Running == "yes"
                IfFileExists "$INSTDIR\config.json" 0 refuse
            ${EndIf}
        !else
            IfFileExists "$INSTDIR\config.json" 0 refuse
        !endif
    ${Else}
        IfFileExists "$INSTDIR\device-proof-agent.exe" refuse
        !ifndef VERIFY_WINDOW
            IfFileExists "$INSTDIR\config.json" refuse
        !endif
    ${EndIf}
    IfFileExists "$INSTDIR\agent.old.exe" refuse
    IfFileExists "$INSTDIR\agent.new.exe" refuse
    IfFileExists "$INSTDIR\config.old.json" refuse
    IfFileExists "$INSTDIR\config.new.json" refuse
    IfFileExists "$INSTDIR\previous-trust.cer" refuse
    IfFileExists "$INSTDIR\previous-transport\*.*" refuse
    IfFileExists "$INSTDIR\installed-trust.cer" 0 +2
        StrCpy $HadTrust "yes"
    SetOutPath "$INSTDIR"
    StrCpy $Failure "Unable to prepare the service log directory."
    ClearErrors
    CreateDirectory "$INSTDIR\Logs"
    IfErrors refuse
    System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR\Logs")i.R8'
    IntOp $R8 $R8 & 0x410
    IntCmp $R8 0x10 +2
        Goto refuse
    !insertmacro RunChecked '"$SYSDIR\icacls.exe" "$INSTDIR\Logs" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /L' refuse
    ClearErrors
    File /oname=agent.new.exe "${AGENT_BINARY}"
    IfErrors failed
    StrCpy $LogAgent "$INSTDIR\agent.new.exe"
    !insertmacro InstallEvent begin
    StrCpy $InstallStage configure
    StrCpy $Failure "Invalid deployment configuration or incompatible origins and public keys."
    !ifdef VERIFY_WINDOW
        !insertmacro RunChecked '"$INSTDIR\agent.new.exe" --prepare-window-config' failed
    !else
        File /oname=config.new.json "${CONFIG_FILE}"
        ${If} $Existing == "yes"
            !insertmacro RunChecked '"$INSTDIR\agent.new.exe" --config "$INSTDIR\config.new.json" --check-config --check-upgrade "$INSTDIR\config.json"' failed
        ${Else}
            !insertmacro RunChecked '"$INSTDIR\agent.new.exe" --config "$INSTDIR\config.new.json" --check-config' failed
        ${EndIf}
    !endif
    ${If} $Running == "yes"
        StrCpy $InstallStage stop
        StrCpy $Failure "Cannot stop the previous service."
        !insertmacro RunChecked '"$SYSDIR\net.exe" stop DeviceProofAgent' failed
    ${EndIf}
    !ifndef NATIVE_MESSAGING
        StrCpy $InstallStage port
        StrCpy $Failure "Port 47321 is occupied. Check for an existing installation."
        !insertmacro RunChecked '"$INSTDIR\agent.new.exe" --check-port' restore
    !endif
    StrCpy $InstallStage files
    StrCpy $Failure "Unable to update service files."
    ClearErrors
    ${If} $Existing == "yes"
        Rename "$INSTDIR\device-proof-agent.exe" "$INSTDIR\agent.old.exe"
        IfErrors restore
    ${EndIf}
    ${If} ${FileExists} "$INSTDIR\config.json"
        Rename "$INSTDIR\config.json" "$INSTDIR\config.old.json"
        IfErrors restore
    ${EndIf}
    Rename "$INSTDIR\agent.new.exe" "$INSTDIR\device-proof-agent.exe"
    IfErrors restore
    StrCpy $LogAgent "$INSTDIR\device-proof-agent.exe"
    Rename "$INSTDIR\config.new.json" "$INSTDIR\config.json"
    IfErrors restore
    StrCpy $ConfigPlaced "yes"
    StrCpy $InstallStage register
    StrCpy $Failure "Unable to register the Windows service."
    ${If} $Existing == "yes"
        !insertmacro RunChecked '"$SYSDIR\sc.exe" config DeviceProofAgent start= auto' restore
        !ifndef NATIVE_MESSAGING
        ExecWait '"$INSTDIR\device-proof-agent.exe" --check-renewal "$INSTDIR\transport\loopback.cer"' $0
        ${If} $0 == 0
            ClearErrors
            Rename "$INSTDIR\transport" "$INSTDIR\previous-transport"
            IfErrors restore
            StrCpy $Renew "yes"
            ${If} $HadTrust == "yes"
                Rename "$INSTDIR\installed-trust.cer" "$INSTDIR\previous-trust.cer"
                IfErrors restore
            ${EndIf}
        ${EndIf}
        !endif
    ${Else}
        System::Call 'advapi32::OpenSCManagerW(p 0,p 0,i 3)p.r1'
        System::Call 'advapi32::CreateServiceW(p r1,w "DeviceProofAgent",w "Device Proof Agent",i 4,i 16,i 2,i 1,w `${SERVICE_PATH}`,p 0,p 0,p 0,w "NT SERVICE\DeviceProofAgent",p 0)p.r2'
        System::Call 'advapi32::CloseServiceHandle(p r1)'
        StrCmp $2 0 restore
        System::Call 'advapi32::CloseServiceHandle(p r2)'
        StrCpy $Installed "yes"
    ${EndIf}
    !insertmacro InstallEvent registered
    StrCpy $InstallStage permissions
    StrCpy $Failure "Unable to grant the service access to its log directory."
    !insertmacro RunChecked '"$SYSDIR\icacls.exe" "$INSTDIR\Logs" /grant:r "NT SERVICE\DeviceProofAgent:(OI)(CI)M" /L' rollback
    !ifndef NATIVE_MESSAGING
        StrCpy $InstallStage tls
        StrCpy $Failure "Unable to prepare the local certificate directory."
        CreateDirectory "$INSTDIR\transport"
        !insertmacro RunChecked '"$SYSDIR\icacls.exe" "$INSTDIR\transport" /grant "NT SERVICE\DeviceProofAgent:(OI)(CI)M"' rollback
    !endif
    StrCpy $InstallStage start
    StrCpy $Failure "Unable to start the service. Check the hardware provider and local TLS credentials."
    !insertmacro RunChecked '"$SYSDIR\net.exe" start DeviceProofAgent' rollback
    StrCpy $InstallStage self_check
    !ifdef VERIFY_WINDOW
        StrCpy $Failure "Local verification window startup failed. Check port 47322."
        !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --check-running' rollback
    !else ifdef NATIVE_MESSAGING
        StrCpy $Failure "Local service verification or browser registration failed."
        !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --check-running' rollback
        StrCpy $InstallStage register
        !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --write-registration' rollback
        SetRegView 32
        ClearErrors
        WriteRegStr HKLM "${CHROME_HOST}" "" "${HOST_FILE}"
        WriteRegStr HKLM "${EDGE_HOST}" "" "${HOST_FILE}"
        SetRegView ${REG_VIEW}
        IfErrors rollback
    !else
    StrCpy $InstallStage tls
    StrCpy $Failure "Local certificate authorization failed. Check the computer policy or contact IT."
    !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --service-trust authorize' rollback
    StrCpy $InstallStage self_check
    StrCpy $Failure "HTTPS, device key provider, origin or version verification failed. Check the computer policy and retry."
    !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --config "$INSTDIR\config.json" --check-service "$INSTDIR\transport\loopback.cer"' rollback
    !endif
    StrCpy $InstallStage files
    StrCpy $Failure "Unable to finish installing the service files."
    File /oname=LICENSE "../../LICENSE"
    ClearErrors
    WriteUninstaller "$INSTDIR\Uninstall.exe"
    IfErrors rollback
    WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "Device Proof Agent"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${APP_VERSION}"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "Publisher" "Device Proof Agent contributors"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
    WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
    WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
    CreateDirectory "$SMPROGRAMS\Device Proof Agent"
    CreateShortcut "$SMPROGRAMS\Device Proof Agent\Uninstall.lnk" "$INSTDIR\Uninstall.exe"
    ${If} $Renew == "yes"
        !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --service-trust renewed' cleanup_error
        Delete "$INSTDIR\previous-transport\loopback.dpapi"
        Delete "$INSTDIR\previous-transport\loopback.cer"
        RMDir "$INSTDIR\previous-transport"
    ${EndIf}
    !ifdef VERIFY_WINDOW
        ${If} $Existing == "yes"
            SetRegView 32
            !insertmacro RemoveHost "${CHROME_HOST}"
            !insertmacro RemoveHost "${EDGE_HOST}"
            SetRegView ${REG_VIEW}
            Delete "${HOST_FILE}"
            Delete "$INSTDIR\Browser\extension.crx"
            Delete "$INSTDIR\Browser\extension.zip"
            Delete "$INSTDIR\Browser\updates.xml"
            RMDir "$INSTDIR\Browser"
        ${EndIf}
    !else ifdef BROWSER_BUNDLE
        !insertmacro BundleExtension
    !endif
    Delete "$INSTDIR\agent.old.exe"
    Delete "$INSTDIR\config.old.json"
    IfFileExists "$INSTDIR\agent.old.exe" cleanup_error
    IfFileExists "$INSTDIR\config.old.json" cleanup_error
    Goto done
    rollback:
        !insertmacro InstallEvent $InstallStage
        StrCpy $InstallStage restore
        !insertmacro InstallEvent rollback
        ExecWait '"$SYSDIR\net.exe" stop DeviceProofAgent'
        !ifdef NATIVE_MESSAGING
        ${If} $Installed == "yes"
            SetRegView 32
            !insertmacro RemoveHost "${CHROME_HOST}"
            !insertmacro RemoveHost "${EDGE_HOST}"
            SetRegView ${REG_VIEW}
            Delete "${HOST_FILE}"
        ${EndIf}
        !else
        ${If} $HadTrust != "yes"
        ${OrIf} $Renew == "yes"
            !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --service-trust remove' cleanup_error
        ${EndIf}
        !endif
        ${If} $Installed == "yes"
            !insertmacro RunChecked '"$SYSDIR\sc.exe" delete DeviceProofAgent' cleanup_error
        ${EndIf}
    restore:
        !insertmacro InstallEvent $InstallStage
        StrCpy $LogAgent ""
        ${If} $Renew == "yes"
        ${OrIf} $Installed == "yes"
            Delete "$INSTDIR\transport\loopback.dpapi"
            Delete "$INSTDIR\transport\loopback.cer"
            RMDir "$INSTDIR\transport"
        ${EndIf}
        ${If} $Renew == "yes"
            Rename "$INSTDIR\previous-transport" "$INSTDIR\transport"
            Rename "$INSTDIR\previous-trust.cer" "$INSTDIR\installed-trust.cer"
        ${EndIf}
        ${If} $ConfigPlaced == "yes"
            Delete "$INSTDIR\config.json"
        ${EndIf}
        ${If} ${FileExists} "$INSTDIR\config.old.json"
            ClearErrors
            Rename "$INSTDIR\config.old.json" "$INSTDIR\config.json"
            IfErrors cleanup_error
        ${EndIf}
        IfFileExists "$INSTDIR\agent.old.exe" restore_binary
        StrCmp $Existing "yes" restore_start
        Delete "$INSTDIR\device-proof-agent.exe"
        Goto failed
    restore_binary:
        Delete "$INSTDIR\device-proof-agent.exe"
        ClearErrors
        Rename "$INSTDIR\agent.old.exe" "$INSTDIR\device-proof-agent.exe"
        IfErrors cleanup_error
    restore_start:
        ${If} $OldStart == 3
            ExecWait '"$SYSDIR\sc.exe" config DeviceProofAgent start= demand'
        ${ElseIf} $OldStart == 4
            ExecWait '"$SYSDIR\sc.exe" config DeviceProofAgent start= disabled'
        ${EndIf}
        ${If} $Running == "yes"
            !insertmacro RunChecked '"$SYSDIR\net.exe" start DeviceProofAgent' cleanup_error
            !ifdef NATIVE_MESSAGING
            !ifndef VERIFY_WINDOW
                !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --write-registration' cleanup_error
            !endif
            !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --check-running' cleanup_error
            !else
            !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --config "$INSTDIR\config.json" --check-service "$INSTDIR\transport\loopback.cer"' cleanup_error
            !endif
        ${EndIf}
    failed:
        !insertmacro InstallEvent $InstallStage
        Delete "$INSTDIR\agent.new.exe"
        Delete "$INSTDIR\config.new.json"
    refuse:
        Abort "$Failure"
    cleanup_error:
        !insertmacro InstallEvent cleanup
        Abort "Unable to complete cleanup. The existing recovery files have been preserved for an administrator."
    done:
        !insertmacro InstallEvent complete
SectionEnd

Section "Uninstall"
    SetRegView ${REG_VIEW}
    SetShellVarContext all
    !if "${APP_ARCH}" == "x64"
        StrCpy $INSTDIR "$PROGRAMFILES64\Device Proof Agent"
    !else
        StrCpy $INSTDIR "$PROGRAMFILES32\Device Proof Agent"
    !endif
    ReadRegStr $0 HKLM "${SERVICE_KEY}" "ImagePath"
    StrCmp $0 '${SERVICE_PATH}' 0 un_failed
    !insertmacro ServiceState
    StrCmp $Running "unknown" un_failed
    StrCpy $LogAgent "$INSTDIR\device-proof-agent.exe"
    !insertmacro InstallEvent uninstall
    ${If} $Running == "yes"
        !insertmacro RunChecked '"$SYSDIR\net.exe" stop DeviceProofAgent' un_failed
    ${EndIf}
    !ifdef NATIVE_MESSAGING
        SetRegView 32
        !insertmacro RemoveHost "${CHROME_HOST}"
        !insertmacro RemoveHost "${EDGE_HOST}"
        SetRegView ${REG_VIEW}
        Delete "${HOST_FILE}"
    !else
        !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --service-trust remove' un_failed
        !insertmacro RunChecked '"$INSTDIR\device-proof-agent.exe" --service-trust renewed' un_failed
    !endif
    !insertmacro RunChecked '"$SYSDIR\sc.exe" delete DeviceProofAgent' un_failed
    Delete "$INSTDIR\transport\loopback.cer"
    Delete "$INSTDIR\transport\loopback.dpapi"
    RMDir "$INSTDIR\transport"
    Delete "$INSTDIR\LICENSE"
    Delete "$INSTDIR\agent.old.exe"
    Delete "$INSTDIR\agent.new.exe"
    !ifdef BROWSER_BUNDLE
        !insertmacro UnbundleExtension
    !endif
    DeleteRegKey HKLM "${UNINSTALL_KEY}"
    Delete "$INSTDIR\device-proof-agent.exe"
    Delete "$INSTDIR\config.json"
    Delete "$INSTDIR\config.old.json"
    Delete "$INSTDIR\config.new.json"
    Delete "$INSTDIR\Uninstall.exe"
    Delete "$SMPROGRAMS\Device Proof Agent\Uninstall.lnk"
    RMDir "$SMPROGRAMS\Device Proof Agent"
    RMDir "$INSTDIR"
    Goto un_done
    un_failed:
        Abort "The service or local certificate could not be removed safely. Please contact an administrator."
    un_done:
SectionEnd
