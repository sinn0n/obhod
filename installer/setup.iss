; Obhod Windows 10/11 Installer Script (Inno Setup 6)
; Builds Obhod_setup-<version>.exe from `dist/portable/`

#define MyAppName "Obhod"
#define MyAppVersion "1.0.0"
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
OutputDir=..\dist
OutputBaseFilename=Obhod_setup-{#MyAppVersion}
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

[Files]
Source: "..\dist\portable\obhod-ui.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\portable\obhod-service.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\dist\portable\bundle\*"; DestDir: "{app}\bundle"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\Удалить {#MyAppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "ObhodUI"; ValueData: """{app}\{#MyAppExeName}"" --minimized"; Flags: uninsdeletevalue; Tasks: autostart

[Run]
Filename: "{app}\obhod-service.exe"; Parameters: "--bundle-dir ""{app}\bundle"" --data-dir ""{commonappdata}\Obhod"" install-service"; StatusMsg: "Установка фоновой службы ObhodService..."; Flags: runhidden waituntilterminated
Filename: "{app}\{#MyAppExeName}"; Description: "Запустить {#MyAppName}"; Flags: nowait postinstall skipifsilent runasoriginaluser

[UninstallRun]
Filename: "{cmd}"; Parameters: "/c taskkill /IM obhod-ui.exe /F"; Flags: runhidden waituntilterminated; RunOnceId: "KillObhodUI"
Filename: "{app}\obhod-service.exe"; Parameters: "rollback"; StatusMsg: "Откат WinDivert, hosts и NRPT..."; Flags: runhidden waituntilterminated; RunOnceId: "RollbackObhod"
Filename: "{app}\obhod-service.exe"; Parameters: "uninstall-service"; StatusMsg: "Удаление службы ObhodService..."; Flags: runhidden waituntilterminated; RunOnceId: "UninstallObhodSvc"
