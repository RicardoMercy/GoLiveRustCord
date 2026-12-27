#if Ver < EncodeVer(6, 6, 0)
  #error GoLive RustCord requires Inno Setup 6.6.0 or newer for dark Setup and Uninstall.
#endif

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif

[Setup]
AppId=GoLiveRustCord
AppName=GoLive RustCord
AppVersion={#AppVersion}
VersionInfoVersion={#AppVersion}.0
AppPublisher=RicardoMercy
AppPublisherURL=https://github.com/RicardoMercy/GoLiveRustCord
AppUpdatesURL=https://github.com/RicardoMercy/GoLiveRustCord/releases/latest
DefaultDirName={localappdata}\Programs\GoLiveRustCord
DefaultGroupName=GoLive RustCord
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern dark includetitlebar
SetupIconFile=..\assets\GoLiveRustCord.ico
UninstallDisplayIcon={app}\GoLiveRustCord.exe
OutputDir=..\target\release
OutputBaseFilename=GoLiveRustCord-Setup
Compression=lzma2/max
SolidCompression=yes
CloseApplications=force
CloseApplicationsFilter=GoLiveRustCord.exe
RestartApplications=no
DisableDirPage=no
DisableProgramGroupPage=yes
UsePreviousAppDir=yes

[Tasks]
Name: "desktopicon"; Description: "Criar atalho na Área de Trabalho"; GroupDescription: "Atalhos:"; Flags: checkedonce
Name: "autostart"; Description: "Iniciar com o Windows (minimizado na bandeja)"; GroupDescription: "Inicialização:"

[Files]
Source: "..\target\release\GoLiveRustCord.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\GoLive RustCord\GoLive RustCord"; Filename: "{app}\GoLiveRustCord.exe"; IconFilename: "{app}\GoLiveRustCord.exe"
Name: "{autoprograms}\GoLive RustCord\Desinstalar GoLive RustCord"; Filename: "{uninstallexe}"
Name: "{autodesktop}\GoLive RustCord"; Filename: "{app}\GoLiveRustCord.exe"; IconFilename: "{app}\GoLiveRustCord.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GoLiveRustCord"; ValueData: """{app}\GoLiveRustCord.exe"" --start-minimized"; Flags: uninsdeletevalue; Tasks: autostart
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "GoLiveRustCord"; Flags: uninsdeletevalue dontcreatekey
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"; ValueName: "GoLiveRustCord"; Flags: uninsdeletevalue dontcreatekey

[Run]
Filename: "{app}\GoLiveRustCord.exe"; Description: "Iniciar GoLive RustCord"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
Type: files; Name: "{app}\.GoLiveRustCord-old-*.exe"
Type: files; Name: "{app}\.GoLiveRustCord-update-*.tmp"
Type: files; Name: "{app}\.GoLiveRustCord-write-test-*"
