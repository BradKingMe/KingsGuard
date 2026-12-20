!macro kgTrace MESSAGE TEXT
  ReadEnvStr $R8 "KG_INSTALLER_LIFECYCLE_TRACE"
  ${if} $R8 != ""
    FileOpen $R9 "$R8.${MESSAGE}" w
    ${ifNot} ${Errors}
      FileWrite $R9 "${TEXT}$\r$\n"
      FileClose $R9
    ${endIf}
  ${endIf}
!macroend

!macro customInit
  !insertmacro kgTrace "customInit_started" "customInit started"
  ; Older installed versions delete sensor-service.json during their own uninstall.
  ; Stage it in the same ACL-protected directory before electron-builder removes the old app.
  ExpandEnvStrings $R0 "%ProgramData%"
  IfFileExists "$R0\KingsGuard\control\sensor-service.json.update" kg_update_config_staged kg_update_config_not_staged
  kg_update_config_staged:
    IfFileExists "$R0\KingsGuard\control\sensor-service.json" kg_update_config_conflict kg_update_config_done
  kg_update_config_not_staged:
    IfFileExists "$R0\KingsGuard\control\sensor-service.json" kg_update_config_rename kg_update_config_done
  kg_update_config_rename:
    Rename "$R0\KingsGuard\control\sensor-service.json" "$R0\KingsGuard\control\sensor-service.json.update"
    IfErrors kg_update_config_stage_failed
    Goto kg_update_config_done
  kg_update_config_conflict:
    MessageBox MB_ICONSTOP|MB_TOPMOST "KingsGuard found both an active sensor config and an unfinished update backup. Resolve the sensor update state before installing again."
    Abort
  kg_update_config_stage_failed:
    MessageBox MB_ICONSTOP|MB_TOPMOST "KingsGuard could not safely preserve the authorized sensor config. The update has stopped before removing the existing installation."
    Abort
  kg_update_config_done:
  !insertmacro kgTrace "customInit_completed" "customInit completed"
!macroend

!macro customInstall
  !insertmacro kgTrace "customInstall_started" "customInstall started"
  ExpandEnvStrings $R0 "%ProgramData%"
  ; Restore the previous opt-in before the new service starts. The file stays in the
  ; ACL-protected control directory while the old app version is removed.
  IfFileExists "$R0\KingsGuard\control\sensor-service.json.update" kg_restore_sensor_config kg_install_sensor_service
  kg_restore_sensor_config:
    IfFileExists "$R0\KingsGuard\control\sensor-service.json" kg_restore_sensor_config_conflict kg_restore_sensor_config_move
  kg_restore_sensor_config_move:
    Rename "$R0\KingsGuard\control\sensor-service.json.update" "$R0\KingsGuard\control\sensor-service.json"
    IfErrors kg_restore_sensor_config_failed
    Goto kg_install_sensor_service
  kg_restore_sensor_config_conflict:
    MessageBox MB_ICONSTOP|MB_TOPMOST "KingsGuard could not restore the previous sensor config because a new config already exists. The installer will stop."
    Abort
  kg_restore_sensor_config_failed:
    MessageBox MB_ICONSTOP|MB_TOPMOST "KingsGuard could not restore the authorized sensor config. The installer will stop before starting the sensor service."
    Abort
  kg_install_sensor_service:
  nsExec::ExecToLog `"$INSTDIR\resources\runtime\KingsGuardRuntime.exe" --install-sensor-service --config "$R0\KingsGuard\control\sensor-service.json" --status "$R0\KingsGuard\status\sensor-service-status.json"`
  Pop $0
  !insertmacro kgTrace "customInstall_service_result" "customInstall service result $0"
  ${If} $0 != 0
    MessageBox MB_ICONSTOP|MB_TOPMOST "KingsGuard could not install its Windows sensor service. The installer will stop. Run setup again using a Windows administrator account."
    Abort
  ${EndIf}
  !insertmacro kgTrace "customInstall_completed" "customInstall completed"
!macroend

!macro customUnInit
  !insertmacro kgTrace "customUnInit_started" "customUnInit started"
  !insertmacro kgTrace "customUnInit_completed" "customUnInit completed"
!macroend

!macro customUnInstall
  !insertmacro kgTrace "customUnInstall_started" "customUnInstall started"
  nsExec::ExecToLog `"$INSTDIR\resources\runtime\KingsGuardRuntime.exe" --uninstall-sensor-service`
  Pop $0
  !insertmacro kgTrace "customUnInstall_service_result" "customUnInstall service result $0"
  ${If} $0 != 0
    MessageBox MB_ICONSTOP|MB_TOPMOST "KingsGuard could not stop and remove its Windows sensor service. The installer will keep the application files in place. Restart Windows and try uninstalling again."
    Abort
  ${EndIf}
  ; Electron Builder runs the previous uninstaller with --updated during an upgrade.
  ; Keep the machine-protected, explicitly authorized collector config so the new service
  ; resumes the same approved source after the updated runtime is installed.
  ${ifNot} ${isUpdated}
    ExpandEnvStrings $R0 "%ProgramData%"
    Delete "$R0\KingsGuard\control\sensor-service.json"
    Delete "$R0\KingsGuard\control\sensor-service.json.tmp"
    Delete "$R0\KingsGuard\control\sensor-service.json.update"
    Delete "$R0\KingsGuard\status\sensor-service-status.json"
    Delete "$R0\KingsGuard\status\sensor-service-status.json.tmp"
    RMDir "$R0\KingsGuard\control"
    RMDir "$R0\KingsGuard\status"
  ${endIf}
  !insertmacro kgTrace "customUnInstall_completed" "customUnInstall completed"
!macroend
