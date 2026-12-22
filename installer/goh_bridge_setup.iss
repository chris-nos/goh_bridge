; Open-Source Inno Setup Installer for GoH Engine Bridge (version.dll)
; Automatically locates "Call to Arms - Gates of Hell" across all Steam libraries (C:..Z:),
; installs version.dll + bridge_offsets.json into <GoH>\binaries\x64\, and registers a clean Windows uninstaller.

#ifndef MyAppVersion
  #define MyAppVersion "2.2.0"
#endif

#ifndef DllSourceDir
  #define DllSourceDir ".."
#endif

#define MyAppName "GoH Engine Bridge"
#define MyAppPublisher "chris-nos"
#define MyAppURL "https://github.com/chris-nos/goh_bridge"

[Setup]
AppId={{8E92D6A4-4F17-4A28-B9C1-7D2A5E8F3B01}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}/issues
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={code:GetDefaultGoHDir}
DirExistsWarning=no
AppendDefaultDirName=no
DisableProgramGroupPage=yes
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=GoH_Bridge_Setup_v{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
UninstallFilesDir={localappdata}\GoH_Bridge_Uninstall
UninstallDisplayName={#MyAppName} ({#MyAppVersion})

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "{#DllSourceDir}\version.dll"; DestDir: "{app}\binaries\x64"; Flags: ignoreversion
Source: "..\bridge_offsets.json"; DestDir: "{app}\binaries\x64"; Flags: ignoreversion

[Code]
function IsValidGoHDir(const Dir: String): Boolean;
var
  CleanDir: String;
begin
  CleanDir := RemoveBackslashUnlessRoot(Trim(Dir));
  Result :=
    (CleanDir <> '') and
    (FileExists(CleanDir + '\binaries\x64\call_to_arms.exe') or
     FileExists(CleanDir + '\resource\gamelogic.pak'));
end;

function FindGoHInLibraryFoldersVdf(const SteamRoot: String): String;
var
  VdfPath, Line, LowerLine, RawPath, Candidate: String;
  Lines: TArrayOfString;
  I, KeyPos, Q1, Q2: Integer;
begin
  Result := '';
  VdfPath := RemoveBackslashUnlessRoot(SteamRoot) + '\steamapps\libraryfolders.vdf';
  if not FileExists(VdfPath) then
    Exit;
  if not LoadStringsFromFile(VdfPath, Lines) then
    Exit;

  for I := 0 to GetArrayLength(Lines) - 1 do
  begin
    Line := Trim(Lines[I]);
    LowerLine := LowerCase(Line);
    KeyPos := Pos('"path"', LowerLine);
    if KeyPos > 0 then
    begin
      Delete(Line, 1, KeyPos + 5);
      Line := Trim(Line);
      Q1 := Pos('"', Line);
      if Q1 > 0 then
      begin
        Delete(Line, 1, Q1);
        Q2 := Pos('"', Line);
        if Q2 > 0 then
        begin
          RawPath := Copy(Line, 1, Q2 - 1);
          StringChangeEx(RawPath, '\\', '\', True);
          Candidate := RemoveBackslashUnlessRoot(RawPath) + '\steamapps\common\Call to Arms - Gates of Hell';
          if IsValidGoHDir(Candidate) then
          begin
            Result := Candidate;
            Exit;
          end;
        end;
      end;
    end;
  end;
end;

function GetDefaultGoHDir(Param: String): String;
var
  RegPath, SteamRoot, Candidate: String;
begin
  { 1. Direct Steam App 400750 Uninstall Registry key }
  if RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 400750', 'InstallLocation', RegPath) then
    if IsValidGoHDir(RegPath) then
    begin
      Result := RemoveBackslashUnlessRoot(RegPath);
      Exit;
    end;

  if RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\Steam App 400750', 'InstallLocation', RegPath) then
    if IsValidGoHDir(RegPath) then
    begin
      Result := RemoveBackslashUnlessRoot(RegPath);
      Exit;
    end;

  { 2. Steam InstallPath / SteamPath + multi-drive libraryfolders.vdf }
  if RegQueryStringValue(HKCU, 'Software\Valve\Steam', 'SteamPath', SteamRoot) or
     RegQueryStringValue(HKLM, 'SOFTWARE\WOW6432Node\Valve\Steam', 'InstallPath', SteamRoot) or
     RegQueryStringValue(HKLM, 'SOFTWARE\Valve\Steam', 'InstallPath', SteamRoot) then
  begin
    StringChangeEx(SteamRoot, '/', '\', True);
    Candidate := RemoveBackslashUnlessRoot(SteamRoot) + '\steamapps\common\Call to Arms - Gates of Hell';
    if IsValidGoHDir(Candidate) then
    begin
      Result := Candidate;
      Exit;
    end;

    Candidate := FindGoHInLibraryFoldersVdf(SteamRoot);
    if Candidate <> '' then
    begin
      Result := Candidate;
      Exit;
    end;
  end;

  { 3. Standard fallback path }
  Result := ExpandConstant('{commonpf32}\Steam\steamapps\common\Call to Arms - Gates of Hell');
end;

function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    if not IsValidGoHDir(WizardDirValue) then
    begin
      if MsgBox(
        'Could not find "binaries\x64\call_to_arms.exe" in the selected folder:' + #13#10 +
        WizardDirValue + #13#10#13#10 +
        'Please select your main "Call to Arms - Gates of Hell" Steam installation directory.' + #13#10#13#10 +
        'Do you want to install to this folder anyway?',
        mbConfirmation, MB_YESNO) = IDNO then
      begin
        Result := False;
      end;
    end;
  end;
end;
