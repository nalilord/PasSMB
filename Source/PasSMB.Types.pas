unit PasSMB.Types;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils;

const
  SMB2_PROTOCOL_ID = UInt32($424D53FE);
  SMB2_TRANSFORM_PROTOCOL_ID = UInt32($424D53FD);

  SMB2_DIALECT_202 = UInt16($0202);
  SMB2_DIALECT_210 = UInt16($0210);
  SMB2_DIALECT_300 = UInt16($0300);
  SMB2_DIALECT_302 = UInt16($0302);
  SMB2_DIALECT_311 = UInt16($0311);

  SMB2_COMMAND_NEGOTIATE = UInt16($0000);
  SMB2_COMMAND_SESSION_SETUP = UInt16($0001);
  SMB2_COMMAND_LOGOFF = UInt16($0002);
  SMB2_COMMAND_TREE_CONNECT = UInt16($0003);
  SMB2_COMMAND_TREE_DISCONNECT = UInt16($0004);
  SMB2_COMMAND_CREATE = UInt16($0005);
  SMB2_COMMAND_CLOSE = UInt16($0006);
  SMB2_COMMAND_FLUSH = UInt16($0007);
  SMB2_COMMAND_READ = UInt16($0008);
  SMB2_COMMAND_WRITE = UInt16($0009);
  SMB2_COMMAND_LOCK = UInt16($000A);
  SMB2_COMMAND_IOCTL = UInt16($000B);
  SMB2_COMMAND_CANCEL = UInt16($000C);
  SMB2_COMMAND_ECHO = UInt16($000D);
  SMB2_COMMAND_QUERY_DIRECTORY = UInt16($000E);
  SMB2_COMMAND_CHANGE_NOTIFY = UInt16($000F);
  SMB2_COMMAND_QUERY_INFO = UInt16($0010);
  SMB2_COMMAND_SET_INFO = UInt16($0011);
  SMB2_COMMAND_OPLOCK_BREAK = UInt16($0012);

  SMB2_HEADER_SIZE = 64;
  SMB2_HEADER_FLAGS_OFFSET = 16;
  SMB2_HEADER_SIGNATURE_OFFSET = 48;
  SMB2_SIGNATURE_SIZE = 16;

  SMB2_FLAGS_SIGNED = UInt32($00000008);

  SMB2_GLOBAL_CAP_DFS = UInt32($00000001);
  SMB2_GLOBAL_CAP_LEASING = UInt32($00000002);
  SMB2_GLOBAL_CAP_LARGE_MTU = UInt32($00000004);
  SMB2_GLOBAL_CAP_MULTI_CHANNEL = UInt32($00000008);
  SMB2_GLOBAL_CAP_PERSISTENT_HANDLES = UInt32($00000010);
  SMB2_GLOBAL_CAP_DIRECTORY_LEASING = UInt32($00000020);
  SMB2_GLOBAL_CAP_ENCRYPTION = UInt32($00000040);
  SMB2_GLOBAL_CAP_NOTIFICATIONS = UInt32($00000080);

  SMB2_DEFAULT_CREDITS_REQUESTED = UInt16(32);
  SMB2_MAX_TRACKED_CREDITS = UInt32(512);

  SMB_DEFAULT_READ_BUFFER_SIZE = 4 * 1024 * 1024;
  SMB_MIN_READ_BUFFER_SIZE = 1024 * 1024;
  SMB_DEFAULT_READ_CHUNK_SIZE = 1024 * 1024;

type
  TSmbDialect = (
    sdUnknown,
    sdSmb202,
    sdSmb210,
    sdSmb300,
    sdSmb302,
    sdSmb311
  );

  TSmbDialectArray = array of TSmbDialect;

  TSmbConnectionState = (
    scsDisconnected,
    scsTcpConnected,
    scsNegotiated,
    scsAuthenticated,
    scsTreeConnected
  );

  TSmbGuid = array[0..15] of Byte;

  TSmbCredentials = record
    Domain: string;
    Username: string;
    Password: string;
  end;

  TSmbFileId = record
    Persistent: UInt64;
    Volatile: UInt64;
  end;

  TSmbSession = record
    SessionId: UInt64;
    SessionKey: TBytes;
    SigningRequired: Boolean;
  end;

  TSmbTree = record
    TreeId: UInt32;
    ShareName: string;
  end;

  TSmbDirectoryEntryType = (
    sdetFile,
    sdetDirectory,
    sdetOther
  );

  TSmbDirectoryEntry = record
    Name: string;
    EntryType: TSmbDirectoryEntryType;
    Size: Int64;
    CreationTime: TDateTime;
    LastAccessTime: TDateTime;
    LastWriteTime: TDateTime;
    ChangeTime: TDateTime;
    Attributes: UInt32;
  end;

  TSmbDirectoryEntries = array of TSmbDirectoryEntry;

  TSmbFileInfo = record
    Size: Int64;
    AllocationSize: Int64;
    CreationTime: TDateTime;
    LastAccessTime: TDateTime;
    LastWriteTime: TDateTime;
    ChangeTime: TDateTime;
    Attributes: UInt32;
  end;

  TSmbLogLevel = (
    sllError,
    sllWarning,
    sllInfo,
    sllDebug,
    sllTrace
  );

  TSmbLogEvent = procedure(
    ASender: TObject;
    ALevel: TSmbLogLevel;
    const AMessage: string
  ) of object;

  TSmbReadProgressEvent = procedure(
    ASender: TObject;
    const AFileId: TSmbFileId;
    AOffset: UInt64;
    ARequested: UInt32;
    AReceived: UInt32;
    ATotalReceived: UInt64;
    ATotalRequested: UInt64
  ) of object;

function SmbDialectToRevision(ADialect: TSmbDialect): UInt16;
function SmbRevisionToDialect(ARevision: UInt16): TSmbDialect;
function SmbDialectName(ADialect: TSmbDialect): string;
function SmbDialectRangeText(AMinDialect, AMaxDialect: TSmbDialect): string;
function SmbDialectListText(const ADialects: array of TSmbDialect): string;

implementation

function SmbDialectToRevision(ADialect: TSmbDialect): UInt16;
begin
  Result:=0;

  case ADialect of
    sdSmb202: Result:=SMB2_DIALECT_202;
    sdSmb210: Result:=SMB2_DIALECT_210;
    sdSmb300: Result:=SMB2_DIALECT_300;
    sdSmb302: Result:=SMB2_DIALECT_302;
    sdSmb311: Result:=SMB2_DIALECT_311;
  end;
end;

function SmbRevisionToDialect(ARevision: UInt16): TSmbDialect;
begin
  Result:=sdUnknown;

  case ARevision of
    SMB2_DIALECT_202: Result:=sdSmb202;
    SMB2_DIALECT_210: Result:=sdSmb210;
    SMB2_DIALECT_300: Result:=sdSmb300;
    SMB2_DIALECT_302: Result:=sdSmb302;
    SMB2_DIALECT_311: Result:=sdSmb311;
  end;
end;

function SmbDialectName(ADialect: TSmbDialect): string;
begin
  Result:='Unknown';

  case ADialect of
    sdSmb202: Result:='SMB 2.0.2';
    sdSmb210: Result:='SMB 2.1';
    sdSmb300: Result:='SMB 3.0';
    sdSmb302: Result:='SMB 3.0.2';
    sdSmb311: Result:='SMB 3.1.1';
  end;
end;

function SmbDialectRangeText(AMinDialect, AMaxDialect: TSmbDialect): string;
begin
  Result:=SmbDialectName(AMinDialect) + '..' + SmbDialectName(AMaxDialect);
end;

function SmbDialectListText(const ADialects: array of TSmbDialect): string;
var
  I: Integer;
begin
  Result:='';

  for I:=0 to Length(ADialects) - 1 do
  begin
    if Result <> '' then
      Result:=Result + ', ';

    Result:=Result + SmbDialectName(ADialects[I]);
  end;
end;

end.
