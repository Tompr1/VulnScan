Unicode true
ManifestDPIAware true
RequestExecutionLevel admin
SetCompress off
OutFile "result.exe"
BrandingText "v0cday"
ShowInstDetails show
ShowUninstDetails show

!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"

!define LISTED "Software\Microsoft\Windows\CurrentVersion\Uninstall\v0cday-osquery"

; Runs a PowerShell script to its end, its output in the window. NSIS is a
; 32-bit program: Sysnative is where it finds the PowerShell of a 64-bit Windows.
!macro RunScript FILE OUTCOME
  nsExec::ExecToLog '"$WINDIR\Sysnative\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "${FILE}"'
  Pop ${OUTCOME}
!macroend

!macro Only64Bit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "osquery needs a 64-bit version of Windows." /SD IDOK
    SetErrorLevel 2
    Quit
  ${EndIf}
  SetRegView 64
!macroend
