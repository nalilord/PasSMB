program PasSMB.Integration.LargeRead;

{$APPTYPE CONSOLE}

uses
  Classes,
  SysUtils,
  PasSMB.Client,
  PasSMB.Streams.BufferedFileStream,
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

procedure PrintUsage;
begin
  Writeln('Usage: PasSMB.Integration.LargeRead.exe <host> <share> <path> [min-size]');
  Writeln('Example: PasSMB.Integration.LargeRead.exe fileserver.example.local media \Movies\large.bin 16777216');
end;

function ReadAt(AClient: TSmbClient; const AFileId: TSmbFileId; AOffset: UInt64; ACount: UInt32): TBytes;
begin
  Result:=AClient.ReadFileRangeBytes(AFileId, AOffset, ACount);
  AssertEqualsInt(ACount, Length(Result), Format('Read at offset %d returned unexpected byte count.', [AOffset]));
end;

var
  Client: TSmbClient;
  Logger: TConsoleLogger;
  Host: string;
  ShareName: string;
  Path: string;
  Domain: string;
  Username: string;
  Password: string;
  MinSize: Int64;
  FileId: TSmbFileId;
  Info: TSmbFileInfo;
  Offset: UInt64;
  Data: TBytes;
  Stream: TStream;
  Buffer: array[0..31] of Byte;
  Count: Integer;
begin
  try
    if ParamCount < 3 then
    begin
      PrintUsage;
      Halt(2);
    end;

    Host:=ParamStr(1);
    ShareName:=ParamStr(2);
    Path:=ParamStr(3);
    MinSize:=8 * 1024 * 1024;

    if ParamCount >= 4 then
      MinSize:=StrToInt64(ParamStr(4));

    Logger:=nil;
    try
      Client:=TSmbClient.Create;
      if GetEnvironmentVariable('PASMB_MIN_PROTOCOL') <> '' then
        Client.MinProtocol:=SmbRevisionToDialect(UInt16(StrToInt('$' + GetEnvironmentVariable('PASMB_MIN_PROTOCOL'))));
      if GetEnvironmentVariable('PASMB_MAX_PROTOCOL') <> '' then
        Client.MaxProtocol:=SmbRevisionToDialect(UInt16(StrToInt('$' + GetEnvironmentVariable('PASMB_MAX_PROTOCOL'))));
      if GetEnvironmentVariable('PASMB_TRACE') <> '' then
      begin
        Logger:=TConsoleLogger.Create;
        Client.OnLog:=Logger.HandleLog;
      end;
    except
      Logger.Free;
      raise;
	    end;
	    try
      Domain:=GetEnvironmentVariable('PASMB_TEST_DOMAIN');
      Username:=GetEnvironmentVariable('PASMB_TEST_USERNAME');
      Password:=GetEnvironmentVariable('PASMB_TEST_PASSWORD');

	      Client.Connect(Host);
	      Client.Negotiate;
      if Username <> '' then
        Client.Login(Domain, Username, Password)
      else
        Client.LoginGuest;
	      Client.OpenShare(ShareName);

      FileId:=Client.OpenFileForRead(Path);
      try
        Info:=Client.QueryFileInfo(FileId);
        Writeln('Size: ', Info.Size);
        AssertTrue(Info.Size >= MinSize, 'File is smaller than requested minimum size.');

        Data:=ReadAt(Client, FileId, 0, 64);
        AssertTrue(Length(Data) = 64, 'First read failed.');

        Offset:=UInt64(Info.Size DIV 2);
        Data:=ReadAt(Client, FileId, Offset, 64);
        AssertTrue(Length(Data) = 64, 'Middle read failed.');

        Offset:=UInt64(Info.Size - 64);
        Data:=ReadAt(Client, FileId, Offset, 64);
        AssertTrue(Length(Data) = 64, 'Near EOF read failed.');

        Data:=Client.ReadFileRangeBytes(FileId, 0, Client.MaxReadSize + 4096);
        AssertEqualsInt(Client.MaxReadSize + 4096, Length(Data), 'Chunked large read failed.');
      finally
        Client.CloseFile(FileId);
      end;

      Stream:=Client.OpenBufferedRead(Path, SMB_MIN_READ_BUFFER_SIZE);
      try
        Count:=Stream.Read(Buffer, SizeOf(Buffer));
        AssertEqualsInt(SizeOf(Buffer), Count, 'Buffered stream first read failed.');
        Stream.Seek(Info.Size DIV 2, soBeginning);
        Count:=Stream.Read(Buffer, SizeOf(Buffer));
        AssertEqualsInt(SizeOf(Buffer), Count, 'Buffered stream middle read failed.');
      finally
        Stream.Free;
      end;
    finally
      Client.Free;
      Logger.Free;
    end;

    Writeln('PasSMB large read integration passed.');
  except
    on E: Exception do
    begin
      Writeln('PasSMB large read integration failed: ', E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
