; Universal Miner Sweetspot - Inno Setup installer
; Build from a clean committed checkout. Do not package uncommitted/local files.
; Pass version and paths from CI:
;   ISCC /DAppVersion=1.2.3 /DSourceExe=C:\path\Universal-Miner-Sweetspot.exe /DOutputDir=C:\path\artifact Universal-Miner-Sweetspot.iss

#ifndef AppVersion
  #define AppVersion "1.0.1"
#endif

#ifndef AppName
  #define AppName "Universal Miner Sweetspot"
#endif

#ifndef AppExeName
  #define AppExeName "Universal-Miner-Sweetspot.exe"
#endif

#ifndef SourceExe
  #define SourceExe "..\..\dist\Universal-Miner-Sweetspot.exe"
#endif

#ifndef OutputDir
  #define OutputDir "..\..\artifact"
#endif

[Setup]
AppId={{7F3A9C2E-4D1B-4A8E-9F6C-2B1D8E5A4C73}}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
OutputDir={#OutputDir}
OutputBaseFilename=Universal-Miner-Sweetspot-{#AppVersion}-windows-installer
Compression=lzma2/max
SolidCompression=yes
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern
UninstallDisplayName={#AppName}
VersionInfoVersion={#AppVersion}.0

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; DestName: "{#AppExeName}"; Flags: ignoreversion

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\{#AppExeName}"
Name: "{group}\{cm:UninstallProgram,{#AppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

