; IsoVM (Hypermachine) - Inno Setup 6/7 Installer Script
; Supports per-user (zero-admin, default) and per-machine (admin) installs.

#ifndef MyAppVersion
  #define MyAppVersion "0.3.2"
#endif
#ifndef StageDir
  #define StageDir "..\dist\installer-stage"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseName
  #define OutputBaseName "IsoVM-Setup-x86_64"
#endif

#if Pos(":", StageDir) == 2 || Copy(StageDir, 1, 1) == "\" || Copy(StageDir, 1, 1) == "/"
  #define _StageProbe AddBackslash(StageDir) + "isovm.bat"
#else
  #define _StageProbe AddBackslash(SourcePath) + AddBackslash(StageDir) + "isovm.bat"
#endif
#if !FileExists(_StageProbe)
  #pragma error "Staged installer files not found (" + _StageProbe + "). Run .\scripts\build-installer.ps1 (or -StageOnly) before compiling installer\isovm.iss."
#endif

[Setup]
AppId={{D9C6A4E1-7B2F-4F8B-9E3A-6C4E8A1D2F70}
AppName=IsoVM (Hypermachine)
AppVersion={#MyAppVersion}
AppVerName=IsoVM (Hypermachine) {#MyAppVersion}
AppPublisher=IsoVM Project
AppPublisherURL=https://github.com/reprepo/Hypermachine
AppSupportURL=https://github.com/reprepo/Hypermachine/issues
AppUpdatesURL=https://github.com/reprepo/Hypermachine/releases
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
DefaultDirName={code:GetDefaultInstallDir}
DefaultGroupName=IsoVM
DisableProgramGroupPage=auto
AllowNoIcons=yes
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
ChangesEnvironment=yes
UninstallDisplayName=IsoVM (Hypermachine) {#MyAppVersion}
#if VER >= 0x06030000
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#else
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
#endif

[Languages]
Name: "finnish"; MessagesFile: "compiler:Languages\Finnish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[CustomMessages]
; Finnish
finnish.TypeFull=Täysi asennus (Selain + Python + Natiivi isovm.exe)
finnish.TypeNoExe=Vain selain ja Python (ilman .exe-tiedostoa)
finnish.TypeCustom=Mukautettu asennus
finnish.CompCore=IsoVM-peruspaketti (isovm.bat, offline-selain isovm.html, Python-käynnistin, Linux-kuvat)
finnish.CompNative=Natiivi moottori (bin\isovm.exe — Cranelift JIT, 2D GUI, Windows-hiekkalaatikko)
finnish.CreateDesktopIcon=Luo työpöydän pikakuvake
finnish.AdditionalIcons=Pikakuvakkeet:
finnish.TaskGroupEnv=Ympäristö ja oletuslevy:
finnish.TaskAddToPath=Lisää IsoVM PATH-ympäristömuuttujaan (komento 'isovm' komentorivillä)
finnish.TaskInitDisk=Alusta oletusprofiili ja 16 GiB sparse .isodisk -virtuaalilevy
finnish.UninstallIsoVM=Poista IsoVM
finnish.LaunchIsoVM=Käynnistä IsoVM

; English
english.TypeFull=Full installation (Web + Python + Native isovm.exe)
english.TypeNoExe=Web and Python only (no .exe binary)
english.TypeCustom=Custom installation
english.CompCore=IsoVM Core (isovm.bat, offline browser isovm.html, Python runner, Linux images)
english.CompNative=Native engine (bin\isovm.exe — Cranelift JIT, 2D GUI, Windows sandbox)
english.CreateDesktopIcon=Create a desktop shortcut
english.AdditionalIcons=Additional shortcuts:
english.TaskGroupEnv=Environment and default disk:
english.TaskAddToPath=Add IsoVM to PATH environment variable ('isovm' command in terminal)
english.TaskInitDisk=Initialize default VM profile and 16 GiB sparse .isodisk virtual disk
english.UninstallIsoVM=Uninstall IsoVM
english.LaunchIsoVM=Launch IsoVM

[Types]
Name: "full"; Description: "{cm:TypeFull}"
Name: "noexe"; Description: "{cm:TypeNoExe}"
Name: "custom"; Description: "{cm:TypeCustom}"; Flags: iscustom

[Components]
Name: "core"; Description: "{cm:CompCore}"; Types: full noexe custom; Flags: fixed
Name: "native"; Description: "{cm:CompNative}"; Types: full

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "{cm:TaskAddToPath}"; GroupDescription: "{cm:TaskGroupEnv}"
Name: "initdisk"; Description: "{cm:TaskInitDisk}"; GroupDescription: "{cm:TaskGroupEnv}"

[Files]
; Core component (zero-.exe files)
Source: "{#StageDir}\isovm.bat"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\Run-IsoVM.bat"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\isovm.html"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\isovm.py"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\README.md"; DestDir: "{app}"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\images\*"; DestDir: "{app}\images"; Components: core; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#StageDir}\scripts\setup-x86.ps1"; DestDir: "{app}\scripts"; Components: core; Flags: ignoreversion
Source: "{#StageDir}\vms\default\vm.toml"; DestDir: "{app}\vms\default"; Components: core; Flags: ignoreversion onlyifdoesntexist uninsneveruninstall
Source: "{#StageDir}\vms\default\disk.isodisk.template"; DestDir: "{app}\vms\default"; Components: core; Flags: ignoreversion

; Optional native engine component
Source: "{#StageDir}\bin\isovm.exe"; DestDir: "{app}\bin"; Components: native; Flags: ignoreversion

[Dirs]
Name: "{app}\vms\default\snapshots"; Flags: uninsneveruninstall

[Icons]
Name: "{autoprograms}\IsoVM\IsoVM"; Filename: "{app}\isovm.bat"; WorkingDir: "{app}"
Name: "{autoprograms}\IsoVM\IsoVM (Web)"; Filename: "{app}\isovm.bat"; Parameters: "--web"; WorkingDir: "{app}"
Name: "{autoprograms}\IsoVM\{cm:UninstallIsoVM}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\IsoVM"; Filename: "{app}\isovm.bat"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\isovm.bat"; Description: "{cm:LaunchIsoVM}"; Flags: nowait postinstall skipifsilent shellexec

[Code]
function GetDefaultInstallDir(Param: string): string;
begin
  if IsAdminInstallMode then
    Result := ExpandConstant('{commonpf}\IsoVM')
  else
    Result := ExpandConstant('{localappdata}\IsoVM');
end;

function GetUserDataDir(): string;
begin
  if IsAdminInstallMode then
    Result := ExpandConstant('{localappdata}\IsoVM')
  else
    Result := ExpandConstant('{app}');
end;

procedure GetEnvRegRootAndKey(var RootKey: Integer; var SubKey: string);
begin
  if IsAdminInstallMode then
  begin
    RootKey := HKEY_LOCAL_MACHINE;
    SubKey := 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';
  end
  else
  begin
    RootKey := HKEY_CURRENT_USER;
    SubKey := 'Environment';
  end;
end;

function StripTrailingBackslashes(const S: string): string;
begin
  Result := Trim(S);
  while (Length(Result) > 1) and (Result[Length(Result)] = '\') do
    Delete(Result, Length(Result), 1);
end;

procedure AddDirToPath(const Dir: string);
var
  RootKey: Integer;
  SubKey: string;
  OldPath, NewPath, Remaining, Entry, TargetNorm: string;
  SepPos: Integer;
begin
  GetEnvRegRootAndKey(RootKey, SubKey);
  TargetNorm := StripTrailingBackslashes(Dir);
  if TargetNorm = '' then
    Exit;

  OldPath := '';
  RegQueryStringValue(RootKey, SubKey, 'Path', OldPath);

  Remaining := OldPath;
  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if CompareText(StripTrailingBackslashes(Entry), TargetNorm) = 0 then
    begin
      Log('IsoVM directory is already in PATH: ' + TargetNorm);
      Exit;
    end;
  end;

  if OldPath = '' then
    NewPath := TargetNorm
  else if OldPath[Length(OldPath)] = ';' then
    NewPath := OldPath + TargetNorm
  else
    NewPath := OldPath + ';' + TargetNorm;

  if RegWriteExpandStringValue(RootKey, SubKey, 'Path', NewPath) then
    Log('Added IsoVM directory to PATH: ' + TargetNorm)
  else
    Log('Failed to update PATH in registry.');
end;

procedure RemoveDirFromPath(const Dir: string);
var
  RootKey: Integer;
  SubKey: string;
  OldPath, NewPath, Remaining, Entry, TargetNorm: string;
  SepPos: Integer;
  Removed: Boolean;
begin
  GetEnvRegRootAndKey(RootKey, SubKey);
  TargetNorm := StripTrailingBackslashes(Dir);
  if TargetNorm = '' then
    Exit;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', OldPath) then
    Exit;

  NewPath := '';
  Removed := False;
  Remaining := OldPath;

  while Remaining <> '' do
  begin
    SepPos := Pos(';', Remaining);
    if SepPos > 0 then
    begin
      Entry := Copy(Remaining, 1, SepPos - 1);
      Delete(Remaining, 1, SepPos);
    end
    else
    begin
      Entry := Remaining;
      Remaining := '';
    end;

    if Trim(Entry) = '' then
      Continue;

    if CompareText(StripTrailingBackslashes(Entry), TargetNorm) = 0 then
    begin
      Removed := True;
      Continue;
    end;

    if NewPath = '' then
      NewPath := Entry
    else
      NewPath := NewPath + ';' + Entry;
  end;

  if Removed then
  begin
    if RegWriteExpandStringValue(RootKey, SubKey, 'Path', NewPath) then
      Log('Removed IsoVM directory from PATH: ' + TargetNorm)
    else
      Log('Failed to remove IsoVM directory from PATH.');
  end;
end;

procedure InitializeDefaultVmProfile();
var
  DataDir, VmDir, SnapDir, SrcToml, DstToml, DiskPath, DiskTemplate, NativeExe: string;
  ResultCode: Integer;
  Created: Boolean;
begin
  DataDir := GetUserDataDir();
  VmDir := AddBackslash(DataDir) + 'vms\default';
  SnapDir := AddBackslash(VmDir) + 'snapshots';

  if not ForceDirectories(SnapDir) then
    Log('Warning: could not create snapshots directory: ' + SnapDir);

  SrcToml := ExpandConstant('{app}\vms\default\vm.toml');
  DstToml := AddBackslash(VmDir) + 'vm.toml';
  if (not FileExists(DstToml)) and FileExists(SrcToml) then
  begin
    if not FileCopy(SrcToml, DstToml, False) then
      Log('Warning: could not copy default vm.toml to ' + DstToml);
  end;

  DiskPath := AddBackslash(VmDir) + 'disk.isodisk';
  if not FileExists(DiskPath) then
  begin
    Created := False;
    NativeExe := ExpandConstant('{app}\bin\isovm.exe');
    if WizardIsComponentSelected('native') and FileExists(NativeExe) then
    begin
      if Exec(NativeExe, 'disk create "' + DiskPath + '" --size-gb 16', ExpandConstant('{app}'), SW_HIDE, ewWaitUntilTerminated, ResultCode) then
      begin
        if (ResultCode = 0) and FileExists(DiskPath) then
        begin
          Created := True;
          Log('Created 16 GiB sparse .isodisk via native isovm.exe: ' + DiskPath);
        end;
      end;
    end;

    if not Created then
    begin
      DiskTemplate := ExpandConstant('{app}\vms\default\disk.isodisk.template');
      if FileExists(DiskTemplate) and FileCopy(DiskTemplate, DiskPath, False) then
        Log('Created 16 GiB sparse .isodisk from bundled template: ' + DiskPath)
      else
        Log('Warning: failed to create default .isodisk at ' + DiskPath);
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
  begin
    if WizardIsTaskSelected('addtopath') then
      AddDirToPath(ExpandConstant('{app}'));

    if WizardIsTaskSelected('initdisk') then
      InitializeDefaultVmProfile();
  end;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;
