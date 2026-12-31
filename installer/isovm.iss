; IsoVM (Hypermachine) - Inno Setup 6 Installer Script
; Supports per-user (zero-admin, default) and per-machine (admin) installs.

#ifndef MyAppVersion
  #define MyAppVersion "0.3.0"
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

procedure SetU32LE(var Buf: AnsiString; Offset: Integer; Value: Cardinal);
begin
  Buf[Offset + 1] := AnsiChar(Value and $FF);
  Buf[Offset + 2] := AnsiChar((Value shr 8) and $FF);
  Buf[Offset + 3] := AnsiChar((Value shr 16) and $FF);
  Buf[Offset + 4] := AnsiChar((Value shr 24) and $FF);
end;

procedure SetU64LE(var Buf: AnsiString; Offset: Integer; Low32, High32: Cardinal);
begin
  SetU32LE(Buf, Offset, Low32);
  SetU32LE(Buf, Offset + 4, High32);
end;

function ComputeCRC32(const Buf: AnsiString; Count: Integer): Cardinal;
var
  I, Bit: Integer;
  Crc: Cardinal;
begin
  Crc := $FFFFFFFF;
  for I := 1 to Count do
  begin
    Crc := Crc xor Cardinal(Ord(Buf[I]));
    for Bit := 0 to 7 do
    begin
      if (Crc and 1) <> 0 then
        Crc := ((Crc shr 1) and $7FFFFFFF) xor $EDB88320
      else
        Crc := (Crc shr 1) and $7FFFFFFF;
    end;
  end;
  Result := Crc xor $FFFFFFFF;
end;

function CreateSparseIsoDisk16GiB(const DiskPath: string): Boolean;
var
  Buf: AnsiString;
  I: Integer;
  Crc: Cardinal;
begin
  { 4096-byte header + 4096-byte zeroed L1 table = 8192 bytes total }
  SetLength(Buf, 8192);
  for I := 1 to 8192 do
    Buf[I] := AnsiChar(0);

  { Offset 0..7: magic "ISODISK\0" }
  Buf[1] := 'I';
  Buf[2] := 'S';
  Buf[3] := 'O';
  Buf[4] := 'D';
  Buf[5] := 'I';
  Buf[6] := 'S';
  Buf[7] := 'K';
  Buf[8] := AnsiChar(0);

  { Offset 8..11: version = 1 }
  SetU32LE(Buf, 8, 1);

  { Offset 12..15: block_size = 65536 (64 KiB) }
  SetU32LE(Buf, 12, 65536);

  { Offset 16..23: virtual_size = 16 GiB = 0x00000004_00000000 }
  SetU64LE(Buf, 16, 0, 4);

  { Offset 24..31: l1_offset = 4096 }
  SetU64LE(Buf, 24, 4096, 0);

  { Offset 32..35: l1_entries = 32 (16 GiB / 512 MiB per L2 table) }
  SetU32LE(Buf, 32, 32);

  { Offset 36..39: flags = 0 }
  SetU32LE(Buf, 36, 0);

  { Offset 40..43: backing_path_len = 0 }
  SetU32LE(Buf, 40, 0);

  { Offset 4092..4095: IEEE 802.3 CRC32 over bytes 0..4091 (expected: $F89FCB35) }
  Crc := ComputeCRC32(Buf, 4092);
  SetU32LE(Buf, 4092, Crc);

  Result := SaveStringToFile(DiskPath, Buf, False);
end;

procedure InitializeDefaultVmProfile();
var
  DataDir, VmDir, SnapDir, SrcToml, DstToml, DiskPath, NativeExe: string;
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
      if CreateSparseIsoDisk16GiB(DiskPath) then
        Log('Created 16 GiB sparse .isodisk via installer fallback: ' + DiskPath)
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
