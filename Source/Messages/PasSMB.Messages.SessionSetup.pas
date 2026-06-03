unit PasSMB.Messages.SessionSetup;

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
  SMB2_SESSION_SETUP_SIGNING_ENABLED = UInt8($01);
  SMB2_SESSION_SETUP_SIGNING_REQUIRED = UInt8($02);
  SMB2_SESSION_FLAG_IS_GUEST = UInt16($0001);
  SMB2_SESSION_FLAG_IS_NULL = UInt16($0002);
  SMB2_SESSION_FLAG_ENCRYPT_DATA = UInt16($0004);

type
  TSmbSessionSetupResponse = record
    Status: UInt32;
    SessionId: UInt64;
    SessionFlags: UInt16;
    SecurityBuffer: TBytes;
  end;

function Smb2BuildSessionSetupRequest(AMessageId, ASessionId: UInt64; const ASecurityBuffer: TBytes): TBytes;
function Smb2ParseSessionSetupResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbSessionSetupResponse;

implementation

function Smb2BuildSessionSetupRequest(AMessageId, ASessionId: UInt64; const ASecurityBuffer: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_SESSION_SETUP, AMessageId, ASessionId, 0);
    Smb2WriteHeader(Writer, Header);

    Writer.WriteUInt16(25);
    Writer.WriteUInt8(0);
    Writer.WriteUInt8(SMB2_SESSION_SETUP_SIGNING_ENABLED);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 24);
    Writer.WriteUInt16(UInt16(Length(ASecurityBuffer)));
    Writer.WriteUInt64(0);
    Writer.WriteBytes(ASecurityBuffer);

    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2ParseSessionSetupResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbSessionSetupResponse;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
  SecurityBufferOffset: UInt16;
  SecurityBufferLength: UInt16;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.SecurityBuffer:=nil;

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_SESSION_SETUP then
      raise ESmbProtocolError.Create('Response command is not SMB2 SESSION_SETUP');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 SESSION_SETUP response message id mismatch');

    if (Header.Status <> STATUS_SUCCESS) AND (Header.Status <> STATUS_MORE_PROCESSING_REQUIRED) then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 9 then
      raise ESmbProtocolError.Create('Invalid SMB2 SESSION_SETUP response structure size');

    Result.Status:=Header.Status;
    Result.SessionId:=Header.SessionId;
    Result.SessionFlags:=Reader.ReadUInt16;
    SecurityBufferOffset:=Reader.ReadUInt16;
    SecurityBufferLength:=Reader.ReadUInt16;

    if SecurityBufferLength > 0 then
    begin
      if SecurityBufferOffset < SMB2_HEADER_SIZE then
        raise ESmbProtocolError.Create('Invalid SMB2 SESSION_SETUP security buffer offset');

      Reader.Seek(SecurityBufferOffset);
      Result.SecurityBuffer:=Reader.ReadBytes(SecurityBufferLength);
    end;
  finally
    Reader.Free;
  end;
end;

end.
