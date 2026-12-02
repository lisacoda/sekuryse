; Menu clic droit « Verrouiller avec Sekuryse » sur les fichiers et les dossiers
!macro NSIS_HOOK_POSTINSTALL
  WriteRegStr HKCU "Software\Classes\*\shell\Sekuryse" "" "Verrouiller avec Sekuryse"
  WriteRegStr HKCU "Software\Classes\*\shell\Sekuryse" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
  WriteRegStr HKCU "Software\Classes\*\shell\Sekuryse\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'
  WriteRegStr HKCU "Software\Classes\Directory\shell\Sekuryse" "" "Verrouiller avec Sekuryse"
  WriteRegStr HKCU "Software\Classes\Directory\shell\Sekuryse" "Icon" "$INSTDIR\${MAINBINARYNAME}.exe"
  WriteRegStr HKCU "Software\Classes\Directory\shell\Sekuryse\command" "" '"$INSTDIR\${MAINBINARYNAME}.exe" "%1"'
!macroend

!macro NSIS_HOOK_PREUNINSTALL
  DeleteRegKey HKCU "Software\Classes\*\shell\Sekuryse"
  DeleteRegKey HKCU "Software\Classes\Directory\shell\Sekuryse"
!macroend
