unit PasSMB.Messages.Logoff;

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

function Smb2BuildLogoffRequest(AMessageId, ASessionId: UInt64): TBytes;
procedure Smb2ParseLogoffResponse(const AData: TBytes; AExpectedMessageId: UInt64);

implementation

function Smb2BuildLogoffRequest(AMessageId, ASessionId: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_LOGOFF, AMessageId, ASessionId, 0);
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(4);
    Writer.WriteUInt16(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

procedure Smb2ParseLogoffResponse(const AData: TBytes; AExpectedMessageId: UInt64);
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
begin
  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_LOGOFF then
      raise ESmbProtocolError.Create('Response command is not SMB2 LOGOFF');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 LOGOFF response message id mismatch');

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 4 then
      raise ESmbProtocolError.Create('Invalid SMB2 LOGOFF response structure size');
  finally
    Reader.Free;
  end;
end;

end.
