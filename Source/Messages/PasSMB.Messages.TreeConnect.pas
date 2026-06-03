unit PasSMB.Messages.TreeConnect;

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
  SMB2_SHAREFLAG_ENCRYPT_DATA = UInt32($00008000);

type
  TSmbTreeConnectResponse = record
    TreeId: UInt32;
    ShareType: UInt8;
    ShareFlags: UInt32;
    Capabilities: UInt32;
    MaximalAccess: UInt32;
  end;

function Smb2BuildTreeConnectRequest(AMessageId, ASessionId: UInt64; const ASharePath: string): TBytes;
function Smb2ParseTreeConnectResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbTreeConnectResponse;

implementation

function Smb2BuildTreeConnectRequest(AMessageId, ASessionId: UInt64; const ASharePath: string): TBytes;
var
  Writer: TSmbBufferWriter;
  PathWriter: TSmbBufferWriter;
  Header: TSmb2Header;
  PathBytes: TBytes;
begin
  Result:=nil;

  PathWriter:=TSmbBufferWriter.Create;
  try
    PathWriter.WriteUtf16LeString(ASharePath);
    PathBytes:=PathWriter.ToBytes;
  finally
    PathWriter.Free;
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_TREE_CONNECT, AMessageId, ASessionId, 0);
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(9);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 8);
    Writer.WriteUInt16(UInt16(Length(PathBytes)));
    Writer.WriteBytes(PathBytes);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2ParseTreeConnectResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbTreeConnectResponse;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
begin
  FillChar(Result, SizeOf(Result), 0);

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_TREE_CONNECT then
      raise ESmbProtocolError.Create('Response command is not SMB2 TREE_CONNECT');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 TREE_CONNECT response message id mismatch');

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 16 then
      raise ESmbProtocolError.Create('Invalid SMB2 TREE_CONNECT response structure size');

    Result.TreeId:=Header.TreeId;
    Result.ShareType:=Reader.ReadUInt8;
    Reader.Skip(1);
    Result.ShareFlags:=Reader.ReadUInt32;
    Result.Capabilities:=Reader.ReadUInt32;
    Result.MaximalAccess:=Reader.ReadUInt32;
  finally
    Reader.Free;
  end;
end;

end.
