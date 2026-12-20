; Inno Setup Script for WinTask Inspector
[Setup]
AppName=WinTask Inspector
AppVersion=1.0.0
AppPublisher=WinTask Inspector
DefaultDirName={localappdata}\WinTaskInspector
DefaultGroupName=WinTask Inspector
PrivilegesRequired=lowest
OutputDir=..\dist
OutputBaseFilename=WinTaskInspector-InnoSetup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "..\dist\WinTaskInspector.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\WinTask Inspector"; Filename: "{app}\WinTaskInspector.exe"
Name: "{userdesktop}\WinTask Inspector"; Filename: "{app}\WinTaskInspector.exe"

[Run]
Filename: "{app}\WinTaskInspector.exe"; Description: "Launch WinTask Inspector"; Flags: nowait postinstall skipifsilent
