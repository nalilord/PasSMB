unit PasSMB.Messages.Read;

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

function Smb2BuildReadRequest(AMessageId, ASessionId: UInt64; ATreeId: UInt32; const AFileId: TSmbFileId; AOffset: UInt64; ALength: UInt32): TBytes;
function Smb2ParseReadResponse(const AData: TBytes; AExpectedMessageId: UInt64): TBytes;

implementation

const
  SMB2_READ_RESPONSE_OVERHEAD = UInt32(16);

function Smb2BuildReadRequest(AMessageId, ASessionId: UInt64; ATreeId: UInt32; const AFileId: TSmbFileId; AOffset: UInt64; ALength: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_READ, AMessageId, ASessionId, ATreeId);
    Header.CreditCharge:=Smb2CalculateCreditCharge(ALength + SMB2_READ_RESPONSE_OVERHEAD);
    Header.CreditsRequested:=SMB2_DEFAULT_CREDITS_REQUESTED;
    if Header.CreditsRequested < Header.CreditCharge then
      Header.CreditsRequested:=Header.CreditCharge;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(49);
    Writer.WriteUInt8(0);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(ALength);
    Writer.WriteUInt64(AOffset);
    Writer.WriteUInt64(AFileId.Persistent);
    Writer.WriteUInt64(AFileId.Volatile);
    Writer.WriteUInt32(ALength);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(0);
    Writer.WriteUInt8(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2ParseReadResponse(const AData: TBytes; AExpectedMessageId: UInt64): TBytes;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
  DataOffset: UInt8;
  DataLength: UInt32;
begin
  Result:=nil;

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_READ then
      raise ESmbProtocolError.Create('Response command is not SMB2 READ');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 READ response message id mismatch');

    if Header.Status = STATUS_END_OF_FILE then
      Exit;

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 17 then
      raise ESmbProtocolError.Create('Invalid SMB2 READ response structure size');

    DataOffset:=Reader.ReadUInt8;
    Reader.Skip(1);
    DataLength:=Reader.ReadUInt32;
    Reader.Skip(8);
    Reader.Seek(DataOffset);
    Result:=Reader.ReadBytes(DataLength);
  finally
    Reader.Free;
  end;
end;

end.
