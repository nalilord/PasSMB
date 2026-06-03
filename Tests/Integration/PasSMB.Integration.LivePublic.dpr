program PasSMB.Integration.LivePublic;

{$APPTYPE CONSOLE}

uses
  SysUtils,
  PasSMB.Client,
  PasSMB.Types;

procedure Fail(const AMessage: string);
begin
  raise Exception.Create(AMessage);
end;

procedure AssertTrue(ACondition: Boolean; const AMessage: string);
begin
  if NOT ACondition then
    Fail(AMessage);
end;

procedure AssertEqualsInt(AExpected, AActual: Int64; const AMessage: string);
begin
  if AExpected <> AActual then
    Fail(Format('%s Expected %d, got %d.', [AMessage, AExpected, AActual]));
end;

procedure AssertBytesPrefix(const AExpected, AActual: TBytes; const AMessage: string);
var
  I: Integer;
begin
  AssertTrue(Length(AActual) >= Length(AExpected), AMessage + ' Response is shorter than expected.');

  for I:=0 to Length(AExpected) - 1 do
    if AExpected[I] <> AActual[I] then
      Fail(Format('%s Byte %d expected %.2x, got %.2x.', [AMessage, I, AExpected[I], AActual[I]]));
end;

function Bytes(const AValues: array of Byte): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AValues));

  for I:=0 to Length(AValues) - 1 do
    Result[I]:=AValues[I];
end;

function HasDirectory(const AEntries: TSmbDirectoryEntries; const AName: string): Boolean;
var
  Entry: TSmbDirectoryEntry;
begin
  Result:=False;

  for Entry in AEntries do
    if (Entry.EntryType = sdetDirectory) AND SameText(Entry.Name, AName) then
      Result:=True;
end;

procedure PrintUsage;
begin
  Writeln('Usage: PasSMB.Integration.LivePublic.exe <host> <share> <path> <expected-size>');
  Writeln('Example: PasSMB.Integration.LivePublic.exe fileserver.example.local media \Movies\sample.bin 20');
end;

var
  Client: TSmbClient;
  Host: string;
  ShareName: string;
  Path: string;
  ExpectedSize: Int64;
  FileId: TSmbFileId;
  Info: TSmbFileInfo;
  Entries: TSmbDirectoryEntries;
  Data: TBytes;
begin
  try
    Host:='';
    ShareName:='';
    Path:='';
    ExpectedSize:=20;

    if ParamCount = 1 then
    begin
      if ParamStr(1) = '--help' then
      begin
        PrintUsage;
        Halt(0);
      end;
    end;

    if ParamCount >= 1 then
      Host:=ParamStr(1);

    if ParamCount >= 2 then
      ShareName:=ParamStr(2);

    if ParamCount >= 3 then
      Path:=ParamStr(3);

    if ParamCount >= 4 then
      ExpectedSize:=StrToInt64(ParamStr(4));

    if (Host = '') OR (ShareName = '') OR (Path = '') then
    begin
      PrintUsage;
      Halt(2);
    end;

    Client:=TSmbClient.Create;
    try
      if GetEnvironmentVariable('PASMB_MIN_PROTOCOL') <> '' then
        Client.MinProtocol:=SmbRevisionToDialect(UInt16(StrToInt('$' + GetEnvironmentVariable('PASMB_MIN_PROTOCOL'))));
      if GetEnvironmentVariable('PASMB_MAX_PROTOCOL') <> '' then
        Client.MaxProtocol:=SmbRevisionToDialect(UInt16(StrToInt('$' + GetEnvironmentVariable('PASMB_MAX_PROTOCOL'))));
      Client.Connect(Host);
      Client.Negotiate;
      AssertTrue(Client.SelectedDialect IN [sdSmb210, sdSmb300, sdSmb302, sdSmb311], 'Unexpected dialect.');
      Writeln('Selected dialect: ', SmbDialectName(Client.SelectedDialect));

      Client.LoginGuest;
      AssertTrue(Client.State = scsAuthenticated, 'Guest login did not authenticate.');

      Client.OpenShare(ShareName);
      AssertTrue(Client.State = scsTreeConnected, 'Tree connect failed.');

      Entries:=Client.ListDirectory('\');
      AssertTrue(Length(Entries) > 0, 'Root directory returned no entries.');
      AssertTrue(HasDirectory(Entries, 'Incoming'), 'Root directory does not contain Incoming.');
      AssertTrue(Client.DirectoryExists('\Incoming'), 'DirectoryExists did not find Incoming.');
      AssertTrue(NOT Client.DirectoryExists('\PasSMB-Missing-Directory-Definitely-Not-Here'), 'DirectoryExists found a missing directory.');
      AssertTrue(Client.FileExists(Path), 'FileExists did not find the sample file.');
      AssertTrue(NOT Client.FileExists('\Incoming\PasSMB-Missing-File-Definitely-Not-Here.bin'), 'FileExists found a missing file.');

      FileId:=Client.OpenFileForRead(Path);
      try
        Info:=Client.QueryFileInfo(FileId);
        AssertEqualsInt(ExpectedSize, Info.Size, 'Unexpected file size.');

        Data:=Client.ReadFileRangeBytes(FileId, 0, UInt32(ExpectedSize));
        AssertEqualsInt(ExpectedSize, Length(Data), 'Unexpected read size.');
        AssertBytesPrefix(Bytes([$48, $65, $6C, $6C, $6F]), Data, 'Unexpected file prefix.');
      finally
        Client.CloseFile(FileId);
      end;
    finally
      Client.Free;
    end;

    Writeln('PasSMB live public integration passed.');
  except
    on E: Exception do
    begin
      Writeln('PasSMB live public integration failed: ', E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
