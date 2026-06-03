unit PasSMB.Messages.TreeDisconnect;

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

function Smb2BuildTreeDisconnectRequest(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
procedure Smb2ParseTreeDisconnectResponse(const AData: TBytes; AExpectedMessageId: UInt64);

implementation

function Smb2BuildTreeDisconnectRequest(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_TREE_DISCONNECT, AMessageId, ASessionId, ATreeId);
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(4);
    Writer.WriteUInt16(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

procedure Smb2ParseTreeDisconnectResponse(const AData: TBytes; AExpectedMessageId: UInt64);
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
begin
  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_TREE_DISCONNECT then
      raise ESmbProtocolError.Create('Response command is not SMB2 TREE_DISCONNECT');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 TREE_DISCONNECT response message id mismatch');

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 4 then
      raise ESmbProtocolError.Create('Invalid SMB2 TREE_DISCONNECT response structure size');
  finally
    Reader.Free;
  end;
end;

end.
