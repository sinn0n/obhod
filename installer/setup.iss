; Obhod Windows 10/11 Installer Script (Inno Setup 6)
; Builds Obhod_setup.exe from `dist/portable/`

#define MyAppName "Obhod"
#define MyAppVersion "1.3.0"
#define MyAppPublisher "sinn0n"
#define MyAppURL "https://github.com/sinn0n/obhod"
#define MyAppExeName "obhod-ui.exe"

[Setup]
AppId={{8D62A24B-3F6C-4C3B-9E88-7A4A2E75D2B1}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
AllowNoIcons=yes
LicenseFile=..\LICENSE
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
OutputDir=..\dist
OutputBaseFilename=Obhod_setup
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
CloseApplications=yes
UninstallDisplayName={#MyAppName}

[Languages]
Name: "russian"; MessagesFile: "compiler:Languages\Russian.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "autostart"; Description: "Запускать значок Obhod в трее при входе в Windows"; GroupDescription: "Автозапуск"
Name: "defenderexcl"; Description: "Добавить папку Obhod в исключения Windows Defender (чтобы не удалялся драйвер WinDivert)"; GroupDescription: "Антивирус"

[Files]
Source: "..\dist\portable\obhod-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\portable\obhod-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\portable\bundle\*"; DestDir: "{app}\bundle"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Удалить {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKLM; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ObhodUI"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command ""Add-MpPreference -ExclusionPath '{app}'"""; StatusMsg: "Добавление папки в исключения Windows Defender..."; Flags: runhidden waituntilterminated; Tasks: defenderexcl
Filename: "{app}\obhod-service.exe"; Parameters: "--bundle-dir ""{app}\bundle"" --data-dir ""{commonappdata}\Obhod"" install-service"; StatusMsg: "Установка и запуск службы ObhodService..."; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{cmd}"; Parameters: "/c taskkill /IM obhod-ui.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillObhodUI"
Filename: "{app}\obhod-service.exe"; Parameters: "rollback"; StatusMsg: "Откат WinDivert, hosts и NRPT..."; Flags: runhidden waituntilterminated; RunOnceId: "RollbackObhod"
Filename: "{app}\obhod-service.exe"; Parameters: "uninstall-service"; StatusMsg: "Удаление службы ObhodService..."; Flags: runhidden waituntilterminated; RunOnceId: "UninstallObhodSvc"

[Code]
function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  ResultCode: Integer;
begin
  // Stop running Obhod UI and Windows service cleanly before upgrading files in-place (never DeleteService here!)
  Exec(ExpandConstant('{cmd}'), '/c taskkill /IM obhod-ui.exe /F & sc stop ObhodService & timeout /t 3 /nobreak >nul & taskkill /IM obhod-service.exe /F', '', SW_HIDE, ewWaitUntilTerminated, ResultCode);
  Result := '';
end;
