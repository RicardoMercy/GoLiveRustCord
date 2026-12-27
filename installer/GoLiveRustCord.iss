#if Ver < EncodeVer(6, 7, 0)
  #error GoLive RustCord requires Inno Setup 6.7.0 or newer for native dark Setup and PNG branding.
#endif

#ifndef AppVersion
  #define AppVersion "0.4.0"
#endif

[Setup]
AppId=GoLiveRustCord
AppName=GoLive RustCord
AppVersion={#AppVersion}
UninstallDisplayName=GoLive RustCord
VersionInfoVersion={#AppVersion}.0
AppPublisher=RicardoMercy
AppPublisherURL=https://github.com/RicardoMercy/GoLiveRustCord
AppUpdatesURL=https://github.com/RicardoMercy/GoLiveRustCord/releases/latest
DefaultDirName={localappdata}\Programs\GoLiveRustCord
DefaultGroupName=GoLive RustCord
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
WizardStyle=modern dark windows11 includetitlebar
WizardImageFile=wizard-banner-100.png,wizard-banner-125.png,wizard-banner-150.png,wizard-banner-200.png
WizardSmallImageFile=wizard-small-100.png,wizard-small-125.png,wizard-small-150.png,wizard-small-200.png
WizardImageStretch=yes
SetupIconFile=..\assets\GoLiveRustCord.ico
UninstallDisplayIcon={app}\GoLiveRustCord.exe
OutputDir=..\target\release
OutputBaseFilename=GoLiveRustCord-Setup
Compression=lzma2/max
SolidCompression=yes
CloseApplications=no
RestartApplications=no
DisableDirPage=no
DisableProgramGroupPage=yes
UsePreviousAppDir=yes
AlwaysShowDirOnReadyPage=yes

[Languages]
Name: "brazilianportuguese"; MessagesFile: "compiler:Languages\BrazilianPortuguese.isl"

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
Root: HKCU; Subkey: "Software\GoLiveRustCord"; ValueType: string; ValueName: "DataDir"; ValueData: "{code:GetDataDir}"; Flags: uninsdeletekey
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "GoLiveRustCord"; ValueData: """{app}\GoLiveRustCord.exe"" --start-minimized"; Flags: uninsdeletevalue; Tasks: autostart
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueName: "GoLiveRustCord"; Flags: uninsdeletevalue dontcreatekey
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"; ValueName: "GoLiveRustCord"; Flags: uninsdeletevalue dontcreatekey

[Run]
Filename: "{app}\GoLiveRustCord.exe"; Description: "Iniciar GoLive RustCord"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{app}\GoLiveRustCord.exe"; Parameters: "--quit"; Flags: runhidden waituntilterminated; RunOnceId: "GoLiveRustCordQuit"

[UninstallDelete]
Type: files; Name: "{app}\.GoLiveRustCord-old-*.exe"
Type: files; Name: "{app}\.GoLiveRustCord-update-*.tmp"
Type: files; Name: "{app}\.GoLiveRustCord-write-test-*"
Type: dirifempty; Name: "{app}"

[Code]
var
  DataDirLabel: TNewStaticText;
  DataDirEdit: TNewEdit;
  DataDirBrowse: TNewButton;
  DepNoticeLabel: TNewStaticText;
  SavedUninstallDataDir: String;

function HasValidWireSockInDir(Dir: String): Boolean;
var
  ExePath, DllPath: String;
  ExeMS, ExeLS, DllMS, DllLS, MinMS, MinLS: Cardinal;
begin
  Result := False;
  ExePath := AddBackslash(Dir) + 'wiresock-client.exe';
  DllPath := AddBackslash(Dir) + 'wgbooster.dll';
  if not FileExists(ExePath) or not FileExists(DllPath) then
    exit;
  if not GetVersionNumbers(ExePath, ExeMS, ExeLS) then
    exit;
  if not GetVersionNumbers(DllPath, DllMS, DllLS) then
    exit;
  if (ExeMS <> DllMS) or (ExeLS <> DllLS) then
    exit;
  MinMS := (3 shl 16) or 8;
  MinLS := (2 shl 16) or 1;
  Result := (ExeMS > MinMS) or ((ExeMS = MinMS) and (ExeLS >= MinLS));
end;

function IsWireSockInstalled: Boolean;
var
  Pf64, Pf32: String;
begin
  Result := False;
  Pf64 := ExpandConstant('{commonpf64}');
  if HasValidWireSockInDir(Pf64 + '\WireSock Secure Connect\sdk') or
     HasValidWireSockInDir(Pf64 + '\WireSock Secure Connect') or
     HasValidWireSockInDir(Pf64 + '\WireSock VPN Client\sdk') or
     HasValidWireSockInDir(Pf64 + '\WireSock VPN Client') then
  begin
    Result := True;
    exit;
  end;

  Pf32 := ExpandConstant('{commonpf32}');
  if (Pf32 <> '') and (CompareText(Pf32, Pf64) <> 0) then
  begin
    if HasValidWireSockInDir(Pf32 + '\WireSock Secure Connect\sdk') or
       HasValidWireSockInDir(Pf32 + '\WireSock Secure Connect') or
       HasValidWireSockInDir(Pf32 + '\WireSock VPN Client\sdk') or
       HasValidWireSockInDir(Pf32 + '\WireSock VPN Client') then
    begin
      Result := True;
      exit;
    end;
  end;
end;

function NeedsWireSockInstall: Boolean;
begin
  Result := not IsWireSockInstalled;
end;

function DefaultDataDir: String;
var
  Existing: String;
begin
  if RegQueryStringValue(HKCU, 'Software\GoLiveRustCord', 'DataDir', Existing) then
  begin
    Existing := Trim(Existing);
    if (Existing <> '') and PathIsRooted(Existing) and (Pos('"', Existing) = 0) then
    begin
      Result := Existing;
      exit;
    end;
  end;
  Result := ExpandConstant('{localappdata}\GoLiveBypass-RustCord');
end;

function GetDataDir(Param: String): String;
begin
  Result := RemoveBackslashUnlessRoot(Trim(DataDirEdit.Text));
  if Result = '' then
    Result := ExpandConstant('{localappdata}\GoLiveBypass-RustCord');
end;

function IsSafeDataDir(Path: String): Boolean;
var
  Clean: String;
  DefaultDir: String;
  ProfileDir: String;
  Rel: String;
begin
  Clean := RemoveBackslashUnlessRoot(Trim(Path));
  DefaultDir := RemoveBackslashUnlessRoot(ExpandConstant('{localappdata}\GoLiveBypass-RustCord'));
  ProfileDir := RemoveBackslashUnlessRoot(ExpandConstant('{%USERPROFILE}'));
  Result := False;
  if Clean = '' then exit;
  if not PathIsRooted(Clean) then exit;
  if Copy(Clean, 1, 2) = '\\' then exit;
  if PathHasInvalidCharacters(Clean, True) then exit;
  if Pos('"', Clean) > 0 then exit;
  { Never allow deleting a drive root like C:\ or critical Windows/user roots }
  if Length(Clean) <= 3 then exit;
  if (ProfileDir <> '') and (CompareText(Clean, ProfileDir) = 0) then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{localappdata}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{userappdata}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{win}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{commonpf64}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{commonpf32}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{commonappdata}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{userdesktop}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{userdocs}'))) = 0 then exit;
  if CompareText(Clean, RemoveBackslashUnlessRoot(ExpandConstant('{app}'))) = 0 then exit;
  if (ProfileDir <> '') and (
     (CompareText(Clean, ProfileDir + '\Desktop') = 0) or
     (CompareText(Clean, ProfileDir + '\Documents') = 0) or
     (CompareText(Clean, ProfileDir + '\Downloads') = 0) or
     (CompareText(Clean, ProfileDir + '\Pictures') = 0) or
     (CompareText(Clean, ProfileDir + '\Videos') = 0) or
     (CompareText(Clean, ProfileDir + '\Music') = 0) or
     (CompareText(Clean, ProfileDir + '\OneDrive') = 0) or
     (CompareText(Clean, ProfileDir + '\AppData') = 0)) then
    exit;
  Rel := Copy(Clean, 4, Length(Clean) - 3);
  if (CompareText(Rel, 'Windows') = 0) or
     (CompareText(Rel, 'Program Files') = 0) or
     (CompareText(Rel, 'Program Files (x86)') = 0) or
     (CompareText(Rel, 'ProgramData') = 0) or
     (CompareText(Rel, 'Users') = 0) or
     (CompareText(Rel, 'System Volume Information') = 0) then
    exit;
  if CompareText(Clean, DefaultDir) = 0 then
  begin
    Result := True;
    exit;
  end;
  { Allow dedicated user folders such as D:\GoLiveData or nested paths }
  Result := (Rel <> '') and (Pos('..', Clean) = 0);
end;

procedure DataDirBrowseClick(Sender: TObject);
var
  Folder: String;
begin
  Folder := Trim(DataDirEdit.Text);
  if BrowseForFolder('Escolha a pasta de dados (configurações, logs e rotas)', Folder, True) then
    DataDirEdit.Text := RemoveBackslashUnlessRoot(Folder);
end;

procedure InitializeWizard;
var
  BrowseOffset: Integer;
  TopY: Integer;
begin
  WizardForm.Caption := 'Instalador GoLive RustCord';

  { Add customizable Data Folder picker right below Install Folder }
  BrowseOffset := WizardForm.DirBrowseButton.Top - WizardForm.DirEdit.Top;
  WizardForm.DirEdit.Top := WizardForm.SelectDirLabel.Top + WizardForm.SelectDirLabel.Height + ScaleY(12);
  WizardForm.DirBrowseButton.Top := WizardForm.DirEdit.Top + BrowseOffset;

  TopY := WizardForm.DirEdit.Top + WizardForm.DirEdit.Height + ScaleY(24);
  DataDirLabel := TNewStaticText.Create(WizardForm);
  DataDirLabel.Parent := WizardForm.SelectDirPage;
  DataDirLabel.Caption := 'Pasta de dados (configurações, logs e rotas):';
  DataDirLabel.SetBounds(WizardForm.DirEdit.Left, TopY, WizardForm.SelectDirLabel.Width, ScaleY(18));

  DataDirEdit := TNewEdit.Create(WizardForm);
  DataDirEdit.Parent := WizardForm.SelectDirPage;
  DataDirEdit.SetBounds(WizardForm.DirEdit.Left, TopY + ScaleY(22), WizardForm.DirEdit.Width, WizardForm.DirEdit.Height);
  DataDirEdit.Text := DefaultDataDir;

  DataDirBrowse := TNewButton.Create(WizardForm);
  DataDirBrowse.Parent := WizardForm.SelectDirPage;
  DataDirBrowse.SetBounds(WizardForm.DirBrowseButton.Left, DataDirEdit.Top, WizardForm.DirBrowseButton.Width, WizardForm.DirBrowseButton.Height);
  DataDirBrowse.Caption := WizardForm.DirBrowseButton.Caption;
  DataDirBrowse.OnClick := @DataDirBrowseClick;

  WizardForm.SelectDirBrowseLabel.Top := WizardForm.DiskSpaceLabel.Top - WizardForm.SelectDirBrowseLabel.Height - ScaleY(12);

  { Show mandatory dependency notice (non-removable) when WireSock is missing }
  if NeedsWireSockInstall then
  begin
    WizardForm.TasksList.Height := WizardForm.TasksList.Height - ScaleY(46);
    DepNoticeLabel := TNewStaticText.Create(WizardForm);
    DepNoticeLabel.Parent := WizardForm.SelectTasksPage;
    DepNoticeLabel.AutoSize := False;
    DepNoticeLabel.WordWrap := True;
    DepNoticeLabel.Caption := 'Dependência obrigatória: o WireSock SDK (versão mais recente) será baixado e instalado automaticamente durante a instalação.';
    DepNoticeLabel.SetBounds(
      WizardForm.TasksList.Left,
      WizardForm.TasksList.Top + WizardForm.TasksList.Height + ScaleY(8),
      WizardForm.TasksList.Width,
      ScaleY(36)
    );
  end;
end;

function FindWindowExW(hwndParent, hwndChildAfter: HWND; lpszClass, lpszWindow: String): HWND;
  external 'FindWindowExW@user32.dll stdcall';

function FindGoLiveIpcWindow: HWND;
var
  H: HWND;
begin
  H := FindWindowByClassName('GoLiveRustCord_IPC');
  if H = 0 then
    H := FindWindowExW(-3 { HWND_MESSAGE }, 0, 'GoLiveRustCord_IPC', '');
  Result := H;
end;

function IsGoLiveRunning: Boolean;
begin
  Result :=
    (FindGoLiveIpcWindow <> 0) or
    (FindWindowByClassName('GoLiveRustCord_MainWin') <> 0) or
    CheckForMutexes('Local\GoLiveRustCord_SingleInstance');
end;

function CloseGoLiveCleanly: Boolean;
var
  I, ResultCode: Integer;
  Ipc: HWND;
begin
  Result := True;
  if not IsGoLiveRunning then
    exit;

  Ipc := FindGoLiveIpcWindow;
  if Ipc <> 0 then
    PostMessage(Ipc, $8003 { WM_APP + 3 = WM_QUIT_APP }, 0, 0);

  for I := 1 to 100 do
  begin
    Sleep(100);
    if not IsGoLiveRunning then
    begin
      Sleep(150);
      exit;
    end;
  end;

  { Fallback if an older/stuck instance did not exit within 5s }
  Exec(ExpandConstant('{sys}\taskkill.exe'), '/F /IM GoLiveRustCord.exe', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  for I := 1 to 20 do
  begin
    Sleep(100);
    if not IsGoLiveRunning then
    begin
      Sleep(150);
      exit;
    end;
  end;

  Result := not IsGoLiveRunning;
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    if not IsSafeDataDir(DataDirEdit.Text) then
    begin
      MsgBox('Escolha uma pasta válida para os dados (não pode ser a raiz do disco ou a pasta raiz do usuário).', mbError, MB_OK);
      Result := False;
    end;
  end
  else if CurPageID = wpReady then
  begin
    if IsGoLiveRunning then
    begin
      if WizardSilent then
      begin
        if not CloseGoLiveCleanly then
        begin
          Result := False;
          exit;
        end;
      end
      else if MsgBox(
        'O GoLive RustCord está aberto no momento.' + #13#10#13#10 +
        'Para continuar, o instalador precisa fechar o programa (o túnel próprio será encerrado, se estiver ativo).' + #13#10#13#10 +
        'Deseja fechar o GoLive RustCord e continuar a instalação?',
        mbConfirmation,
        MB_YESNO
      ) = IDYES then
      begin
        if not CloseGoLiveCleanly then
        begin
          MsgBox('Não foi possível fechar o GoLive RustCord automaticamente. Feche-o pela bandeja do sistema e tente novamente.', mbError, MB_OK);
          Result := False;
          exit;
        end;
      end
      else
      begin
        Result := False;
        exit;
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
var
  AppExe: String;
  SvcArgs: String;
  ExecOk: Boolean;
  ErrorCode: Integer;
  NeedWs: Boolean;
begin
  if CurStep = ssPostInstall then
  begin
    AppExe := ExpandConstant('{app}\GoLiveRustCord.exe');
    NeedWs := NeedsWireSockInstall;
    SvcArgs := '--install-service --ensure-latest-wiresock';

    if NeedWs then
    begin
      WizardForm.StatusLabel.Caption := 'Configurando serviço sob demanda e instalando a última versão do WireSock SDK (aceite a permissão do Windows)…';
      WizardForm.FilenameLabel.Caption := 'WireSock SDK (oficial mais recente)';
    end
    else
    begin
      WizardForm.StatusLabel.Caption := 'Configurando serviço sob demanda e verificando o WireSock SDK (aceite a permissão do Windows)…';
      WizardForm.FilenameLabel.Caption := 'GoLiveRustCordTunnel';
    end;

    WizardForm.ProgressGauge.Style := npbstMarquee;
    WizardForm.StatusLabel.Update;
    WizardForm.FilenameLabel.Update;
    WizardForm.ProgressGauge.Update;

    ExecOk := ShellExec('runas', AppExe, SvcArgs, '', SW_HIDE, ewWaitUntilTerminated, ErrorCode);

    WizardForm.ProgressGauge.Style := npbstNormal;
    WizardForm.FilenameLabel.Caption := '';

    if not WizardSilent then
    begin
      if (not ExecOk) and (ErrorCode = 1223) then
      begin
        if NeedWs then
          MsgBox(
            'A configuração inicial foi cancelada na permissão do Windows.' + #13#10#13#10 +
            'O GoLive RustCord foi instalado normalmente. Você poderá instalar o WireSock em 1 clique dentro do programa (e o Windows pedirá permissão ao ligar o túnel).',
            mbInformation,
            MB_OK
          )
        else
          MsgBox(
            'O serviço sob demanda não foi instalado.' + #13#10#13#10 +
            'O GoLive RustCord funcionará normalmente, mas o Windows pedirá permissão de administrador ao ligar o túnel.',
            mbInformation,
            MB_OK
          );
      end
      else if NeedWs and (not ((not NeedsWireSockInstall) or (ExecOk and (ErrorCode = 0)))) then
      begin
        MsgBox(
          'A última versão do WireSock SDK não pôde ser instalada automaticamente (código ' + IntToStr(ErrorCode) + ').' + #13#10#13#10 +
          'O GoLive RustCord foi instalado normalmente. Você pode tentar instalar o WireSock em 1 clique dentro do programa.',
          mbInformation,
          MB_OK
        );
      end
      else if (not NeedWs) and ExecOk and (ErrorCode = 3) then
      begin
        MsgBox(
          'O serviço sob demanda não pôde ser configurado (código 3).' + #13#10#13#10 +
          'O GoLive RustCord foi instalado normalmente, mas o Windows pode pedir permissão de administrador ao ligar o túnel.',
          mbInformation,
          MB_OK
        );
      end;
    end;
  end;
end;

function UpdateReadyMemo(Space, NewLine, MemoUserInfoInfo, MemoDirInfo, MemoTypeInfo, MemoComponentsInfo, MemoGroupInfo, MemoTasksInfo: String): String;
begin
  Result := MemoDirInfo + NewLine + NewLine +
    'Pasta de dados:' + NewLine +
    '      ' + GetDataDir('') + NewLine + NewLine +
    'Configuração do sistema:' + NewLine +
    '      Serviço sob demanda (evita pedir permissão de administrador ao ligar o túnel)' + NewLine + NewLine;
  if NeedsWireSockInstall then
    Result := Result +
      'Dependências obrigatórias:' + NewLine +
      '      WireSock SDK (versão mais recente será baixada e instalada automaticamente)' + NewLine + NewLine;
  if MemoTasksInfo <> '' then
    Result := Result + MemoTasksInfo + NewLine + NewLine;
end;

function InitializeUninstall: Boolean;
begin
  SavedUninstallDataDir := '';
  RegQueryStringValue(HKCU, 'Software\GoLiveRustCord', 'DataDir', SavedUninstallDataDir);
  SavedUninstallDataDir := RemoveBackslashUnlessRoot(Trim(SavedUninstallDataDir));
  Result := True;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  DefaultData: String;
  TempSetup: String;
  AppDir: String;
  AppExe: String;
  ErrorCode: Integer;
  FindRec: TFindRec;
begin
  if CurUninstallStep = usUninstall then
  begin
    AppExe := ExpandConstant('{app}\GoLiveRustCord.exe');
    if FileExists(AppExe) and (
      RegKeyExists(HKLM, 'SYSTEM\CurrentControlSet\Services\GoLiveRustCordTunnel') or
      DirExists(ExpandConstant('{commonpf64}\GoLiveRustCord'))
    ) then
    begin
      ShellExec('runas', AppExe, '--uninstall-service', '', SW_HIDE, ewWaitUntilTerminated, ErrorCode);
    end;
  end;

  if CurUninstallStep = usPostUninstall then
  begin
    { Wipe custom data directory if safely valid }
    if (SavedUninstallDataDir <> '') and IsSafeDataDir(SavedUninstallDataDir) and DirExists(SavedUninstallDataDir) then
      DelTree(SavedUninstallDataDir, True, True, True);

    { Always wipe default data directory too so zero traces remain }
    DefaultData := RemoveBackslashUnlessRoot(ExpandConstant('{localappdata}\GoLiveBypass-RustCord'));
    if (DefaultData <> '') and IsSafeDataDir(DefaultData) and DirExists(DefaultData) then
      DelTree(DefaultData, True, True, True);

    { Clean any temporary WireSock installer or activation download folders }
    TempSetup := ExpandConstant('{localappdata}\Temp\golive-rustcord-ws-setup');
    if DirExists(TempSetup) then
      DelTree(TempSetup, True, True, True);
    if FindFirst(ExpandConstant('{localappdata}\Temp\golive-rustcord-*'), FindRec) then
    begin
      try
        repeat
          if (FindRec.Name <> '.') and (FindRec.Name <> '..') and
             ((FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) then
            DelTree(ExpandConstant('{localappdata}\Temp\') + FindRec.Name, True, True, True);
        until not FindNext(FindRec);
      finally
        FindClose(FindRec);
      end;
    end;

    { Clean install directory if empty }
    AppDir := RemoveBackslashUnlessRoot(ExpandConstant('{app}'));
    if DirExists(AppDir) then
      RemoveDir(AppDir);

    { Ensure startup and app registry keys are completely gone }
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Run', 'GoLiveRustCord');
    RegDeleteValue(HKCU, 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run', 'GoLiveRustCord');
    RegDeleteKeyIncludingSubkeys(HKCU, 'Software\GoLiveRustCord');
  end;
end;
