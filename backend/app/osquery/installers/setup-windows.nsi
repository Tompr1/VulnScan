; The single-file installer of osquery for @@CLIENT@@ (v0cday).
;   /S   no window (mass deployment); exit code 0: installed
@@INCLUDE common-windows.nsh@@

Name "osquery for @@CLIENT@@"
VIProductVersion "@@VERSION@@.0"
VIAddVersionKey "ProductName" "osquery for @@CLIENT@@"
VIAddVersionKey "FileDescription" "osquery @@VERSION@@ for @@CLIENT@@ (v0cday)"
VIAddVersionKey "FileVersion" "@@VERSION@@"
VIAddVersionKey "ProductVersion" "@@VERSION@@"
VIAddVersionKey "LegalCopyright" "osquery: the osquery authors"

!define MUI_WELCOMEPAGE_TEXT "This installs osquery @@VERSION@@ and connects this computer to the v0cday platform for @@CLIENT@@.$\r$\n$\r$\nIt then sends its system details, disk encryption state, software and browser extensions once an hour."
!define MUI_FINISHPAGE_TEXT "osquery is installed. This computer appears on the platform within a few minutes.$\r$\n$\r$\nIt can be removed like any other program, in Windows' installed apps."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Function .onInit
  !insertmacro Only64Bit
  StrCpy $INSTDIR "$PROGRAMFILES64\v0cday"
FunctionEnd

Section
  ; Only administrators write in Program Files: nobody changes these files
  ; between now and the moment they run.
  RMDir /r "$INSTDIR\osquery-setup"
  SetOutPath "$INSTDIR\osquery-setup"
  File /r "payload\*.*"
  !insertmacro RunScript "$INSTDIR\osquery-setup\install.ps1" $0
  SetOutPath "$INSTDIR"
  ; It holds the enrollment secret.
  RMDir /r "$INSTDIR\osquery-setup"
  ${If} $0 != "0"
    DetailPrint "osquery was not installed (code $0)."
    MessageBox MB_ICONSTOP "osquery was not installed. The details are in the window behind this message." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}

  WriteUninstaller "$INSTDIR\osquery-uninstall.exe"
  WriteRegStr HKLM "${LISTED}" "DisplayName" "osquery for @@CLIENT@@ (v0cday)"
  WriteRegStr HKLM "${LISTED}" "DisplayVersion" "@@VERSION@@"
  WriteRegStr HKLM "${LISTED}" "Publisher" "v0cday"
  WriteRegStr HKLM "${LISTED}" "UninstallString" '"$INSTDIR\osquery-uninstall.exe"'
  WriteRegStr HKLM "${LISTED}" "QuietUninstallString" '"$INSTDIR\osquery-uninstall.exe" /S'
  WriteRegDWORD HKLM "${LISTED}" "NoModify" 1
  WriteRegDWORD HKLM "${LISTED}" "NoRepair" 1
SectionEnd

Function un.onInit
  !insertmacro Only64Bit
FunctionEnd

Section "Uninstall"
  SetOutPath "$WINDIR"
  ${IfNot} ${FileExists} "$PROGRAMFILES64\v0cday\osquery-updater\osquery-uninstall.ps1"
    ; Already removed by the script itself: only this entry is left.
    Delete "$PROGRAMFILES64\v0cday\osquery-uninstall.exe"
    RMDir "$PROGRAMFILES64\v0cday"
    DeleteRegKey HKLM "${LISTED}"
    Return
  ${EndIf}
  !insertmacro RunScript "$PROGRAMFILES64\v0cday\osquery-updater\osquery-uninstall.ps1" $0
  ${If} $0 != "0"
    DetailPrint "osquery was not completely removed (code $0)."
    MessageBox MB_ICONSTOP "osquery was not completely removed. The details are in the window behind this message." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
SectionEnd
