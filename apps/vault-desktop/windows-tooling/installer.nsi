Unicode true
RequestExecutionLevel user
SetCompressor /SOLID lzma
SetCompressorDictSize 32
Name "Aevotum Vault"
OutFile @OUTPUT@
InstallDir "$LOCALAPPDATA\Programs\Aevotum Vault"
InstallDirRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault" "InstallLocation"
Icon @ICON@
VIProductVersion "@VERSION@.0"
VIAddVersionKey "ProductName" "Aevotum Vault"
VIAddVersionKey "ProductVersion" "@VERSION@"
VIAddVersionKey "FileVersion" "@VERSION@"
VIAddVersionKey "FileDescription" "Aevotum Vault offline installer"
VIAddVersionKey "LegalCopyright" "Aevotum contributors"
Page directory
Page instfiles
UninstPage uninstConfirm
UninstPage instfiles

Section
    SetShellVarContext current
    SetOutPath "$INSTDIR"
    File /r @FILES@
    WriteUninstaller "$INSTDIR\uninstall.exe"
    CreateShortcut "$SMPROGRAMS\Aevotum Vault.lnk" "$INSTDIR\aevotum-vault-desktop.exe"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault" "DisplayName" "Aevotum Vault"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault" "DisplayVersion" "@VERSION@"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault" "Publisher" "Aevotum"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault" "InstallLocation" "$INSTDIR"
    WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault" "UninstallString" '"$INSTDIR\uninstall.exe"'
SectionEnd

Section "Uninstall"
    SetShellVarContext current
    Delete "$SMPROGRAMS\Aevotum Vault.lnk"
    DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\Aevotum Vault"
    !include @UNINSTALL_FILES@
    Delete "$INSTDIR\uninstall.exe"
    RMDir "$INSTDIR"
SectionEnd
