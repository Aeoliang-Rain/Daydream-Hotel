; The current-user installer never claims an existing handler.
!define DDH_KEY "Software\Classes\@SCHEME@"
!define DDH_LAUNCH '$\"$INSTDIR\@BINARY@.exe$\" --notification $\"%1$\"'

!macro NSIS_HOOK_POSTINSTALL
  Push $R7
  ReadRegStr $R7 HKCU "${DDH_KEY}\shell\open\command" ""
  ${If} $R7 == ""
  ${OrIf} $R7 == "${DDH_LAUNCH}"
    WriteRegStr HKCU "${DDH_KEY}" "" "URL:Daydream Hotel"
    WriteRegStr HKCU "${DDH_KEY}" "URL Protocol" ""
    WriteRegStr HKCU "${DDH_KEY}\shell\open\command" "" "${DDH_LAUNCH}"
  ${EndIf}
  Pop $R7
!macroend

!macro NSIS_HOOK_POSTUNINSTALL
  Push $R7
  ReadRegStr $R7 HKCU "${DDH_KEY}\shell\open\command" ""
  ${If} $R7 == "${DDH_LAUNCH}"
    DeleteRegValue HKCU "${DDH_KEY}\shell\open\command" ""
    DeleteRegValue HKCU "${DDH_KEY}" "URL Protocol"
    DeleteRegValue HKCU "${DDH_KEY}" ""
    DeleteRegKey /ifempty HKCU "${DDH_KEY}\shell\open\command"
    DeleteRegKey /ifempty HKCU "${DDH_KEY}\shell\open"
    DeleteRegKey /ifempty HKCU "${DDH_KEY}\shell"
    DeleteRegKey /ifempty HKCU "${DDH_KEY}"
  ${EndIf}
  Pop $R7
!macroend
