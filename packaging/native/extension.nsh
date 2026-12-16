; Offline delivery is file-only. Browser policy stays with the administrator.
!if /FileExists "${BROWSER_BUNDLE}/extension.crx"
    !define OFFLINE_EXTENSION
    !if /FileExists "${BROWSER_BUNDLE}/chrome.id"
        !error "Conflicting Chrome extension sources"
    !endif
    !if /FileExists "${BROWSER_BUNDLE}/edge.id"
        !error "Conflicting Edge extension sources"
    !endif
    !macro BundleExtension
        SetOutPath "$INSTDIR\Browser"
        File /oname=extension.zip "${BROWSER_BUNDLE}/extension.zip"
        File /oname=extension.crx "${BROWSER_BUNDLE}/extension.crx"
        File /oname=updates.xml "${BROWSER_BUNDLE}/windows-updates.xml"
        SetOutPath "$INSTDIR"
    !macroend

    !macro UnbundleExtension
        Delete "$INSTDIR\Browser\updates.xml"
        Delete "$INSTDIR\Browser\extension.crx"
        Delete "$INSTDIR\Browser\extension.zip"
        RMDir "$INSTDIR\Browser"
    !macroend
!else
!if /FileExists "${BROWSER_BUNDLE}/windows-updates.xml"
    !error "The offline extension is missing"
!endif
; Optional official-store provisioning. The browser owns enablement. Leave
; managed policies and registrations owned by another installer untouched.
!include "${BROWSER_BUNDLE}/stores.nsh"
!define STORE_OWNER "Software\DeviceProofAgent\BrowserRegistration"

!macro AddStore NAME BRANCH ID URL
    ReadRegStr $0 HKLM "${STORE_OWNER}" "${NAME}"
    ${If} $0 != ""
    ${AndIf} $0 != "${ID}"
        DetailPrint "${NAME} extension ID changed. Contact IT before changing distribution channels."
    ${Else}
        ClearErrors
        ReadRegStr $0 HKLM "Software\${BRANCH}\Extensions\${ID}" "update_url"
        ${If} ${Errors}
            ClearErrors
            WriteRegStr HKLM "Software\${BRANCH}\Extensions\${ID}" "update_url" "${URL}"
            ${IfNot} ${Errors}
                WriteRegStr HKLM "${STORE_OWNER}" "${NAME}" "${ID}"
            ${EndIf}
        ${EndIf}
    ${EndIf}
!macroend

!macro RemoveStore NAME BRANCH URL
    ReadRegStr $0 HKLM "${STORE_OWNER}" "${NAME}"
    ${If} $0 != ""
        ReadRegStr $1 HKLM "Software\${BRANCH}\Extensions\$0" "update_url"
        ${If} $1 == "${URL}"
            DeleteRegValue HKLM "Software\${BRANCH}\Extensions\$0" "update_url"
            DeleteRegKey /ifempty HKLM "Software\${BRANCH}\Extensions\$0"
        ${EndIf}
        DeleteRegValue HKLM "${STORE_OWNER}" "${NAME}"
    ${EndIf}
!macroend

!macro BundleExtension
    File /oname=extension.zip "${BROWSER_BUNDLE}/extension.zip"
    SetRegView 32
    !ifdef CHROME_STORE_ID
        !insertmacro AddStore "Chrome" "Google\Chrome" "${CHROME_STORE_ID}" "https://clients2.google.com/service/update2/crx"
    !endif
    !ifdef EDGE_STORE_ID
        !insertmacro AddStore "Edge" "Microsoft\Edge" "${EDGE_STORE_ID}" "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
    !endif
    SetRegView ${REG_VIEW}
!macroend

!macro UnbundleExtension
    SetRegView 32
    !insertmacro RemoveStore "Chrome" "Google\Chrome" "https://clients2.google.com/service/update2/crx"
    !insertmacro RemoveStore "Edge" "Microsoft\Edge" "https://edge.microsoft.com/extensionwebstorebase/v1/crx"
    DeleteRegKey /ifempty HKLM "${STORE_OWNER}"
    SetRegView ${REG_VIEW}
    Delete "$INSTDIR\extension.zip"
!macroend
!endif
