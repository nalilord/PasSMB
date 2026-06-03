program PasSMB.LiveSmoke;

{$APPTYPE CONSOLE}

uses
  Classes,
  SysUtils,
  PasSMB.Client,
  PasSMB.Types;

type
  TConsoleLogger = class
  public
    procedure HandleLog(ASender: TObject; ALevel: TSmbLogLevel; const AMessage: string);
  end;

function LogLevelName(ALevel: TSmbLogLevel): string;
begin
  Result:='trace';

  case ALevel of
    sllError: Result:='error';
    sllWarning: Result:='warn';
    sllInfo: Result:='info';
    sllDebug: Result:='debug';
    sllTrace: Result:='trace';
  end;
end;

procedure TConsoleLogger.HandleLog(ASender: TObject; ALevel: TSmbLogLevel; const AMessage: string);
begin
  Writeln('[', LogLevelName(ALevel), '] ', AMessage);
end;

function BytesToHex(const ABytes: TBytes): string;
var
  I: Integer;
begin
  Result:='';

  for I:=0 to Length(ABytes) - 1 do
  begin
    if Result <> '' then
      Result:=Result + ' ';

    Result:=Result + IntToHex(ABytes[I], 2);
  end;
end;

procedure PrintUsage;
begin
  Writeln('Usage: PasSMB.LiveSmoke.exe <host> <share> <domain> <username> <password> <path>');
  Writeln('Guest: PasSMB.LiveSmoke.exe <host> <share> --guest <path>');
  Writeln('Example: PasSMB.LiveSmoke.exe fileserver.example.local media WORKGROUP username password \Movies\sample.bin');
end;

var
  Client: TSmbClient;
  Logger: TConsoleLogger;
  Host: string;
  ShareName: string;
  Domain: string;
  Username: string;
  Password: string;
  Path: string;
  GuestMode: Boolean;
  FileId: TSmbFileId;
  Info: TSmbFileInfo;
  Entry: TSmbDirectoryEntry;
  Data: TBytes;
  Stream: TStream;
  StreamBuffer: array[0..15] of Byte;
  StreamRead: Integer;
  ReadCount: UInt32;
begin
  try
    if (ParamCount <> 6) AND (ParamCount <> 4) then
    begin
      PrintUsage;
      Halt(2);
    end;

    Host:=ParamStr(1);
    ShareName:=ParamStr(2);
    GuestMode:=(ParamCount = 4) AND (ParamStr(3) = '--guest');

    if GuestMode then
    begin
      Domain:='';
      Username:='guest';
      Password:='';
      Path:=ParamStr(4);
    end else
    begin
      Domain:=ParamStr(3);
      Username:=ParamStr(4);
      Password:=ParamStr(5);
      Path:=ParamStr(6);
    end;

    Logger:=TConsoleLogger.Create;
    try
      Client:=TSmbClient.Create;
      Client.OnLog:=Logger.HandleLog;
      if GetEnvironmentVariable('PASMB_MIN_PROTOCOL') <> '' then
        Client.MinProtocol:=SmbRevisionToDialect(UInt16(StrToInt('$' + GetEnvironmentVariable('PASMB_MIN_PROTOCOL'))));
      if GetEnvironmentVariable('PASMB_MAX_PROTOCOL') <> '' then
        Client.MaxProtocol:=SmbRevisionToDialect(UInt16(StrToInt('$' + GetEnvironmentVariable('PASMB_MAX_PROTOCOL'))));
    except
      Logger.Free;
      raise;
    end;
    try
      Writeln('Connecting to ', Host, ':445');
      Client.Connect(Host);

      Writeln('Negotiating SMB dialect');
      Client.Negotiate;
      Writeln('Selected dialect: ', SmbDialectName(Client.SelectedDialect));
      Writeln('Max read size: ', Client.MaxReadSize);

      if GuestMode then
      begin
        Writeln('Authenticating as guest/anonymous');
        Client.LoginGuest;
      end else
      begin
        Writeln('Authenticating as ', Domain, '\', Username);
        Client.Login(Domain, Username, Password);
      end;
      Writeln('Authenticated. SessionId: $', IntToHex(Client.SessionId, 16));

      Writeln('Opening share ', ShareName);
      Client.OpenShare(ShareName);
      Writeln('TreeId: $', IntToHex(Client.Tree.TreeId, 8));

      Writeln('Root directory:');
      for Entry in Client.ListDirectory('\') do
      begin
        if Entry.EntryType = sdetDirectory then
          Writeln('  <DIR> ', Entry.Name)
        else
          Writeln('        ', Entry.Name, '  ', Entry.Size, ' bytes');
      end;

      Writeln('Opening file ', Path);
      FileId:=Client.OpenFileForRead(Path);
      try
        Info:=Client.QueryFileInfo(FileId);
        Writeln('Size: ', Info.Size, ' bytes');
        Writeln('Allocation size: ', Info.AllocationSize, ' bytes');

        ReadCount:=64;
        if Info.Size < ReadCount then
          ReadCount:=UInt32(Info.Size);

        Data:=Client.ReadFileRangeBytes(FileId, 0, ReadCount);
        Writeln('First ', Length(Data), ' bytes: ', BytesToHex(Data));
      finally
        Client.CloseFile(FileId);
      end;

      Writeln('Opening buffered stream ', Path);
      Stream:=Client.OpenBufferedRead(Path, 1024 * 1024);
      try
        StreamRead:=Stream.Read(StreamBuffer, SizeOf(StreamBuffer));
        SetLength(Data, StreamRead);
        if StreamRead > 0 then
          Move(StreamBuffer[0], Data[0], StreamRead);

        Writeln('Buffered stream first ', StreamRead, ' bytes: ', BytesToHex(Data));
      finally
        Stream.Free;
      end;

      Writeln('Live smoke completed.');
    finally
      Client.Free;
      Logger.Free;
    end;
  except
    on E: Exception do
    begin
      Writeln('Live smoke failed: ', E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
