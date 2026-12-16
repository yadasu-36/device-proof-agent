Unicode true
!include "x64.nsh"

Name "Device Proof Agent"
OutFile "${OUTPUT_FILE}"
RequestExecutionLevel admin
CRCCheck force
SetCompress off
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "Device Proof Agent"
VIAddVersionKey "FileDescription" "Device Proof Agent Windows Setup (x64 / x86)"
VIAddVersionKey "FileVersion" "${APP_VERSION}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "LegalCopyright" "Device Proof Agent contributors"

Var Installer
Var Options

Function .onInit
    ; Only the selected installer presents the wizard. Preserve an explicit /S.
    ${If} ${Silent}
        StrCpy $Options " /S"
    ${EndIf}
    SetSilent silent
FunctionEnd

Section
    InitPluginsDir
    ${If} ${IsNativeAMD64}
        StrCpy $Installer "$PLUGINSDIR\DeviceProofAgent-${APP_VERSION}-windows-x64.exe"
        ClearErrors
        File /oname=$Installer "${X64_INSTALLER}"
    ${ElseIf} ${IsNativeIA32}
        StrCpy $Installer "$PLUGINSDIR\DeviceProofAgent-${APP_VERSION}-windows-x86.exe"
        ClearErrors
        File /oname=$Installer "${X86_INSTALLER}"
    ${Else}
        ${If} $Options == ""
            MessageBox MB_ICONSTOP "此安装包仅支持 x64 或 x86 Windows。"
        ${EndIf}
        SetErrorLevel 1633
        Quit
    ${EndIf}
    IfErrors failed
    ExecWait '"$Installer"$Options' $0
    IfErrors failed
    SetErrorLevel $0
    Quit

    failed:
        ${If} $Options == ""
            MessageBox MB_ICONSTOP "无法解压或启动设备验证组件安装程序。"
        ${EndIf}
        SetErrorLevel 2
SectionEnd
