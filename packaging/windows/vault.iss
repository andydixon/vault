; Inno Setup 6 script for Vault on Windows: vault-desktop.exe and vault.exe,
; installed for the current user only. The installer and both programs run
; without elevation (PrivilegesRequired=lowest; the programs' manifests say
; asInvoker). It installs no driver, service or scheduled task, opens no
; port and changes no system setting.
;
; WinFsp, the filesystem driver a Windows mount needs, is detected (the
; registry value HKLM\SOFTWARE\WOW6432Node\WinFsp InstallDir and the DLL for
; this architecture) and its state explained; it is never installed from
; here. Mounting is built for Windows but untested (docs/PLATFORM_SUPPORT.md);
; everything else in the command line and Vault Desktop works without WinFsp.
;
; build.sh --installers runs this with iscc and these definitions:
;   iscc /DAppVersion=0.6.1 /DArch=amd64 /DSrcCli=dist\cli\windows-amd64
;        /DSrcDesktop=dist\desktop\windows-amd64 /Odist\installers vault.iss
;
; UNVERIFIED: written on Linux; it has not been compiled with iscc or run on
; Windows. See docs/PACKAGING.md.

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef Arch
  #define Arch "amd64"
#endif
#ifndef SrcCli
  #define SrcCli "..\..\dist\cli\windows-" + Arch
#endif
#ifndef SrcDesktop
  #define SrcDesktop "..\..\dist\desktop\windows-" + Arch
#endif
#if Arch == "arm64"
  #define WinFspDll "winfsp-a64.dll"
  #define Allowed "arm64"
#else
  #define WinFspDll "winfsp-x64.dll"
  #define Allowed "x64compatible"
#endif

[Setup]
AppId={{0C1ACC83-145C-44C5-AC3B-F65333A1EC43}
AppName=Vault
AppVersion={#AppVersion}
AppVerName=Vault {#AppVersion}
AppPublisher=Andy Dixon
AppPublisherURL=https://dixon.cx/vault
AppSupportURL=https://github.com/andydixon/vault
VersionInfoVersion={#AppVersion}
; Per user, never elevated, and no dialogue offering to elevate.
PrivilegesRequired=lowest
DefaultDirName={autopf}\Vault
DisableProgramGroupPage=yes
ArchitecturesAllowed={#Allowed}
ArchitecturesInstallIn64BitMode={#Allowed}
MinVersion=10.0
LicenseFile={#SrcCli}\LICENSE
SetupIconFile=..\..\assets\icons\vault.ico
UninstallDisplayIcon={app}\vault-desktop.exe
OutputBaseFilename=Vault-{#AppVersion}-windows-{#Arch}-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "{#SrcDesktop}\vault-desktop.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SrcCli}\vault.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#SrcCli}\LICENSE"; DestDir: "{app}"; DestName: "LICENSE.txt"
Source: "{#SrcDesktop}\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; DestName: "THIRD_PARTY_NOTICES-desktop.txt"
Source: "{#SrcCli}\THIRD_PARTY_NOTICES.txt"; DestDir: "{app}"; DestName: "THIRD_PARTY_NOTICES-cli.txt"

[Icons]
Name: "{autoprograms}\Vault"; Filename: "{app}\vault-desktop.exe"

[Run]
; Started as the installing user, who is not elevated.
Filename: "{app}\vault-desktop.exe"; Description: "Start Vault"; Flags: nowait postinstall skipifsilent

[Code]
const
  WinFspUrl = 'https://winfsp.dev/rel/';
  WinFspMajor = 2; { WinFsp 2023 (2.0) or later; to be confirmed when the Windows backend exists }

var
  WinFspPage: TOutputMsgMemoWizardPage;

{ The WinFsp installation folder, from the 32-bit registry view where its
  installer records it, or '' if WinFsp is not installed. }
function WinFspDir(): String;
begin
  Result := '';
  if not RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\WinFsp', 'InstallDir', Result) then
    if not RegQueryStringValue(HKLM32, 'SOFTWARE\WinFsp', 'InstallDir', Result) then
      Result := '';
end;

function WinFspStatus(): String;
var
  Dir, Dll, Version: String;
  Major, Minor, Rev, Build: Word;
begin
  Dir := WinFspDir();
  if Dir = '' then begin
    Result := 'WinFsp is not installed.';
    exit;
  end;
  Dll := AddBackslash(Dir) + 'bin\{#WinFspDll}';
  if not FileExists(Dll) then begin
    Result := 'WinFsp is installed in ' + Dir + ', but without {#WinFspDll} for this computer''s architecture. Reinstall a current WinFsp.';
    exit;
  end;
  if not GetVersionNumbersString(Dll, Version) or not GetVersionComponents(Dll, Major, Minor, Rev, Build) then begin
    Result := 'WinFsp is installed in ' + Dir + ', but its version could not be read.';
    exit;
  end;
  if Major < WinFspMajor then
    Result := 'WinFsp ' + Version + ' is installed, which is older than Vault expects (2.0 or later). Update it.'
  else
    Result := 'WinFsp ' + Version + ' is installed in ' + Dir + ' and looks compatible.';
end;

procedure InitializeWizard();
begin
  WinFspPage := CreateOutputMsgMemoPage(wpSelectDir,
    'Mounting and WinFsp', 'What Vault needs to mount a vault as a drive',
    'Read this, then click Next.',
    WinFspStatus() + #13#10#13#10 +
    'Mounting a vault as a drive needs WinFsp, a filesystem driver that you install yourself, with ' +
    'administrator approval, from its official site:' + #13#10 + WinFspUrl + #13#10#13#10 +
    'Everything else in Vault Desktop and the vault command line works without WinFsp. Mounting on ' +
    'Windows has not been tested.' + #13#10#13#10 +
    'This installer never installs drivers or services and does not need administrator rights. ' +
    'It installs for your account only. The command line program is vault.exe in the installation ' +
    'folder; add that folder to your PATH to use it from any terminal.');
end;
