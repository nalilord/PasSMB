unit PasSMB.Messages.QueryInfo;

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
  SMB2_0_INFO_FILE = UInt8($01);
  FileStandardInformation = UInt8($05);

function Smb2BuildQueryFileStandardInfoRequest(AMessageId, ASessionId: UInt64; ATreeId: UInt32; const AFileId: TSmbFileId): TBytes;
function Smb2ParseQueryFileStandardInfoResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbFileInfo;

implementation

function Smb2BuildQueryFileStandardInfoRequest(AMessageId, ASessionId: UInt64; ATreeId: UInt32; const AFileId: TSmbFileId): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_QUERY_INFO, AMessageId, ASessionId, ATreeId);
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(41);
    Writer.WriteUInt8(SMB2_0_INFO_FILE);
    Writer.WriteUInt8(FileStandardInformation);
    Writer.WriteUInt32(96);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt64(AFileId.Persistent);
    Writer.WriteUInt64(AFileId.Volatile);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2ParseQueryFileStandardInfoResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbFileInfo;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
  OutputBufferOffset: UInt16;
  OutputBufferLength: UInt32;
begin
  FillChar(Result, SizeOf(Result), 0);

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_QUERY_INFO then
      raise ESmbProtocolError.Create('Response command is not SMB2 QUERY_INFO');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 QUERY_INFO response message id mismatch');

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 9 then
      raise ESmbProtocolError.Create('Invalid SMB2 QUERY_INFO response structure size');

    OutputBufferOffset:=Reader.ReadUInt16;
    OutputBufferLength:=Reader.ReadUInt32;

    if OutputBufferLength < 22 then
      raise ESmbProtocolError.Create('SMB2 FileStandardInformation response is too small');

    Reader.Seek(OutputBufferOffset);
    Result.AllocationSize:=Int64(Reader.ReadUInt64);
    Result.Size:=Int64(Reader.ReadUInt64);
  finally
    Reader.Free;
  end;
end;

end.
