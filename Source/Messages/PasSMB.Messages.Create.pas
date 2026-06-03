unit PasSMB.Messages.Create;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions,
  PasSMB.Packet,
  PasSMB.Status,
  PasSMB.Types;

const
  SMB2_IMPERSONATION_IMPERSONATION = UInt32($00000002);

  FILE_READ_DATA = UInt32($00000001);
  FILE_LIST_DIRECTORY = UInt32($00000001);
  FILE_READ_ATTRIBUTES = UInt32($00000080);
  SYNCHRONIZE = UInt32($00100000);

  FILE_ATTRIBUTE_NORMAL = UInt32($00000080);
  FILE_ATTRIBUTE_DIRECTORY = UInt32($00000010);

  FILE_SHARE_READ = UInt32($00000001);
  FILE_SHARE_WRITE = UInt32($00000002);
  FILE_SHARE_DELETE = UInt32($00000004);

  FILE_OPEN = UInt32($00000001);

  FILE_DIRECTORY_FILE = UInt32($00000001);
  FILE_NON_DIRECTORY_FILE = UInt32($00000040);
  FILE_SYNCHRONOUS_IO_NONALERT = UInt32($00000020);

type
  TSmbCreateResponse = record
    OplockLevel: UInt8;
    CreateAction: UInt32;
    CreationTime: UInt64;
    LastAccessTime: UInt64;
    LastWriteTime: UInt64;
    ChangeTime: UInt64;
    AllocationSize: UInt64;
    EndOfFile: UInt64;
    FileAttributes: UInt32;
    FileId: TSmbFileId;
  end;

function Smb2BuildCreateRequest(
  AMessageId, ASessionId: UInt64;
  ATreeId: UInt32;
  const APath: string;
  ADesiredAccess, ACreateOptions: UInt32
): TBytes;
function Smb2ParseCreateResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbCreateResponse;

implementation

function Smb2BuildCreateRequest(
  AMessageId, ASessionId: UInt64;
  ATreeId: UInt32;
  const APath: string;
  ADesiredAccess, ACreateOptions: UInt32
): TBytes;
var
  Writer: TSmbBufferWriter;
  NameWriter: TSmbBufferWriter;
  Header: TSmb2Header;
  NameBytes: TBytes;
  FileAttributes: UInt32;
begin
  Result:=nil;

  NameWriter:=TSmbBufferWriter.Create;
  try
    NameWriter.WriteUtf16LeString(APath);
    NameBytes:=NameWriter.ToBytes;
  finally
    NameWriter.Free;
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    FileAttributes:=FILE_ATTRIBUTE_NORMAL;
    if (ACreateOptions AND FILE_DIRECTORY_FILE) <> 0 then
      FileAttributes:=FILE_ATTRIBUTE_DIRECTORY;

    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_CREATE, AMessageId, ASessionId, ATreeId);
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(57);
    Writer.WriteUInt8(0);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(SMB2_IMPERSONATION_IMPERSONATION);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(0);
    Writer.WriteUInt32(ADesiredAccess);
    Writer.WriteUInt32(FileAttributes);
    Writer.WriteUInt32(FILE_SHARE_READ OR FILE_SHARE_WRITE OR FILE_SHARE_DELETE);
    Writer.WriteUInt32(FILE_OPEN);
    Writer.WriteUInt32(ACreateOptions);
    if Length(NameBytes) = 0 then
    begin
      Writer.WriteUInt16(SMB2_HEADER_SIZE + 56);
      Writer.WriteUInt16(0);
    end else
    begin
      Writer.WriteUInt16(SMB2_HEADER_SIZE + 56);
      Writer.WriteUInt16(UInt16(Length(NameBytes)));
    end;
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteBytes(NameBytes);
    if Length(NameBytes) = 0 then
      Writer.WriteUInt8(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2ParseCreateResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbCreateResponse;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
begin
  FillChar(Result, SizeOf(Result), 0);

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_CREATE then
      raise ESmbProtocolError.Create('Response command is not SMB2 CREATE');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 CREATE response message id mismatch');

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 89 then
      raise ESmbProtocolError.Create('Invalid SMB2 CREATE response structure size');

    Result.OplockLevel:=Reader.ReadUInt8;
    Reader.Skip(1);
    Result.CreateAction:=Reader.ReadUInt32;
    Result.CreationTime:=Reader.ReadUInt64;
    Result.LastAccessTime:=Reader.ReadUInt64;
    Result.LastWriteTime:=Reader.ReadUInt64;
    Result.ChangeTime:=Reader.ReadUInt64;
    Result.AllocationSize:=Reader.ReadUInt64;
    Result.EndOfFile:=Reader.ReadUInt64;
    Result.FileAttributes:=Reader.ReadUInt32;
    Reader.Skip(4);
    Result.FileId.Persistent:=Reader.ReadUInt64;
    Result.FileId.Volatile:=Reader.ReadUInt64;
  finally
    Reader.Free;
  end;
end;

end.
