; Removes osquery installed for @@CLIENT@@ (v0cday), however it was installed.
;   /S   no window (mass deployment); exit code 0: removed
@@INCLUDE common-windows.nsh@@

Name "Remove osquery (@@CLIENT@@)"
!define MUI_WELCOMEPAGE_TITLE "Remove osquery"
!define MUI_WELCOMEPAGE_TEXT "This removes osquery and everything the v0cday platform put on this computer for @@CLIENT@@: its settings, its data and its update program."
!define MUI_FINISHPAGE_TITLE "osquery was removed"
!define MUI_FINISHPAGE_TEXT "osquery was removed from this computer."
!define MUI_INSTFILESPAGE_FINISHHEADER_TEXT "Done"
!define MUI_INSTFILESPAGE_FINISHHEADER_SUBTEXT "osquery was removed from this computer."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"
InstallButtonText "Remove"

Function .onInit
  !insertmacro Only64Bit
FunctionEnd

Section
  ; Only administrators write in Program Files. The script deletes this folder too.
  RMDir /r "$PROGRAMFILES64\v0cday\osquery-setup"
  SetOutPath "$PROGRAMFILES64\v0cday\osquery-setup"
  File "payload\osquery-uninstall.ps1"
  SetOutPath "$WINDIR"
  !insertmacro RunScript "$PROGRAMFILES64\v0cday\osquery-setup\osquery-uninstall.ps1" $0
  RMDir /r "$PROGRAMFILES64\v0cday\osquery-setup"
  RMDir "$PROGRAMFILES64\v0cday"
  ${If} $0 != "0"
    DetailPrint "osquery was not completely removed (code $0)."
    MessageBox MB_ICONSTOP "osquery was not completely removed. The details are in the window behind this message." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
SectionEnd
