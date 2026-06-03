unit PasSMB.Packet;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions,
  PasSMB.Types;

type
  TSmb2Header = record
    ProtocolId: UInt32;
    StructureSize: UInt16;
    CreditCharge: UInt16;
    Status: UInt32;
    Command: UInt16;
    CreditsRequested: UInt16;
    Flags: UInt32;
    NextCommand: UInt32;
    MessageId: UInt64;
    Reserved: UInt32;
    TreeId: UInt32;
    SessionId: UInt64;
    Signature: array[0..15] of Byte;
  end;

function Smb2CreateRequestHeader(ACommand: UInt16; AMessageId, ASessionId: UInt64; ATreeId: UInt32): TSmb2Header;
procedure Smb2WriteHeader(AWriter: TSmbBufferWriter; const AHeader: TSmb2Header);
function Smb2ReadHeader(AReader: TSmbBufferReader): TSmb2Header;
function Smb2EncodeHeader(const AHeader: TSmb2Header): TBytes;
function Smb2CalculateCreditCharge(AByteCount: UInt32): UInt16;
function Smb2PeekCreditCharge(const AData: TBytes): UInt16;
function Smb2PeekCreditResponse(const AData: TBytes): UInt16;

implementation

function Smb2CreateRequestHeader(ACommand: UInt16; AMessageId, ASessionId: UInt64; ATreeId: UInt32): TSmb2Header;
var
  I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);

  Result.ProtocolId:=SMB2_PROTOCOL_ID;
  Result.StructureSize:=SMB2_HEADER_SIZE;
  Result.CreditCharge:=1;
  Result.Status:=0;
  Result.Command:=ACommand;
  Result.CreditsRequested:=SMB2_DEFAULT_CREDITS_REQUESTED;
  Result.Flags:=0;
  Result.NextCommand:=0;
  Result.MessageId:=AMessageId;
  Result.Reserved:=0;
  Result.TreeId:=ATreeId;
  Result.SessionId:=ASessionId;

  for I:=0 to 15 do
    Result.Signature[I]:=0;
end;

procedure Smb2WriteHeader(AWriter: TSmbBufferWriter; const AHeader: TSmb2Header);
var
  I: Integer;
begin
  AWriter.WriteUInt32(AHeader.ProtocolId);
  AWriter.WriteUInt16(AHeader.StructureSize);
  AWriter.WriteUInt16(AHeader.CreditCharge);
  AWriter.WriteUInt32(AHeader.Status);
  AWriter.WriteUInt16(AHeader.Command);
  AWriter.WriteUInt16(AHeader.CreditsRequested);
  AWriter.WriteUInt32(AHeader.Flags);
  AWriter.WriteUInt32(AHeader.NextCommand);
  AWriter.WriteUInt64(AHeader.MessageId);
  AWriter.WriteUInt32(AHeader.Reserved);
  AWriter.WriteUInt32(AHeader.TreeId);
  AWriter.WriteUInt64(AHeader.SessionId);

  for I:=0 to 15 do
    AWriter.WriteUInt8(AHeader.Signature[I]);
end;

function Smb2ReadHeader(AReader: TSmbBufferReader): TSmb2Header;
var
  I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);

  Result.ProtocolId:=AReader.ReadUInt32;
  Result.StructureSize:=AReader.ReadUInt16;
  Result.CreditCharge:=AReader.ReadUInt16;
  Result.Status:=AReader.ReadUInt32;
  Result.Command:=AReader.ReadUInt16;
  Result.CreditsRequested:=AReader.ReadUInt16;
  Result.Flags:=AReader.ReadUInt32;
  Result.NextCommand:=AReader.ReadUInt32;
  Result.MessageId:=AReader.ReadUInt64;
  Result.Reserved:=AReader.ReadUInt32;
  Result.TreeId:=AReader.ReadUInt32;
  Result.SessionId:=AReader.ReadUInt64;

  for I:=0 to 15 do
    Result.Signature[I]:=AReader.ReadUInt8;

  if Result.ProtocolId <> SMB2_PROTOCOL_ID then
    raise ESmbProtocolError.Create('Invalid SMB2 protocol id');

  if Result.StructureSize <> SMB2_HEADER_SIZE then
    raise ESmbProtocolError.Create('Invalid SMB2 header structure size');
end;

function Smb2EncodeHeader(const AHeader: TSmb2Header): TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Smb2WriteHeader(Writer, AHeader);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2CalculateCreditCharge(AByteCount: UInt32): UInt16;
var
  Charge: UInt32;
begin
  Charge:=(AByteCount + 65535) DIV 65536;
  if Charge = 0 then
    Charge:=1;

  if Charge > High(UInt16) then
    raise ESmbProtocolError.Create('SMB2 credit charge is too large');

  Result:=UInt16(Charge);
end;

function Smb2PeekCreditCharge(const AData: TBytes): UInt16;
begin
  if Length(AData) < SMB2_HEADER_SIZE then
    raise ESmbProtocolError.Create('SMB2 packet is too small to read credit charge');

  Result:=UInt16(AData[6]) OR (UInt16(AData[7]) SHL 8);
  if Result = 0 then
    Result:=1;
end;

function Smb2PeekCreditResponse(const AData: TBytes): UInt16;
begin
  if Length(AData) < SMB2_HEADER_SIZE then
    raise ESmbProtocolError.Create('SMB2 packet is too small to read credit response');

  Result:=UInt16(AData[14]) OR (UInt16(AData[15]) SHL 8);
end;

end.
