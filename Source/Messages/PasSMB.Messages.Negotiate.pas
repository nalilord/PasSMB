unit PasSMB.Messages.Negotiate;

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
  SMB2_NEGOTIATE_SIGNING_ENABLED = UInt16($0001);
  SMB2_NEGOTIATE_SIGNING_REQUIRED = UInt16($0002);
  SMB2_NEGOTIATE_CONTEXT_PREAUTH_INTEGRITY = UInt16($0001);
  SMB2_NEGOTIATE_CONTEXT_ENCRYPTION_CAPABILITIES = UInt16($0002);
  SMB2_NEGOTIATE_CONTEXT_SIGNING_CAPABILITIES = UInt16($0008);
  SMB2_PREAUTH_INTEGRITY_SHA512 = UInt16($0001);
  SMB2_ENCRYPTION_AES128_CCM = UInt16($0001);
  SMB2_ENCRYPTION_AES128_GCM = UInt16($0002);
  SMB2_SIGNING_AES_CMAC = UInt16($0001);
  SMB2_SIGNING_AES_GMAC = UInt16($0002);

type
  TSmbNegotiateResponse = record
    SecurityMode: UInt16;
    DialectRevision: UInt16;
    Dialect: TSmbDialect;
    ServerGuid: TSmbGuid;
    Capabilities: UInt32;
    MaxTransactSize: UInt32;
    MaxReadSize: UInt32;
    MaxWriteSize: UInt32;
    SystemTime: UInt64;
    ServerStartTime: UInt64;
    SecurityBuffer: TBytes;
    NegotiateContextOffset: UInt32;
    NegotiateContextCount: UInt16;
    PreauthHashAlgorithm: UInt16;
    CipherId: UInt16;
    SigningAlgorithm: UInt16;
  end;

function Smb2BuildNegotiateRequest(AMessageId: UInt64; const ADialects: array of TSmbDialect; const AClientGuid: TSmbGuid): TBytes;
function Smb2ParseNegotiateResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbNegotiateResponse;

implementation

function DialectsContain(const ADialects: array of TSmbDialect; ADialect: TSmbDialect): Boolean;
var
  I: Integer;
begin
  Result:=False;

  for I:=0 to Length(ADialects) - 1 do
    if ADialects[I] = ADialect then
      Result:=True;
end;

function Smb2BuildNegotiateRequest(AMessageId: UInt64; const ADialects: array of TSmbDialect; const AClientGuid: TSmbGuid): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
  I: Integer;
  Revision: UInt16;
  HasSmb311: Boolean;
  NegotiateContextOffsetPatch: Integer;
  NegotiateContextCountPatch: Integer;
  NegotiateContextOffset: UInt32;
begin
  Result:=nil;

  if Length(ADialects) = 0 then
    raise ESmbProtocolError.Create('At least one SMB dialect is required');

  HasSmb311:=DialectsContain(ADialects, sdSmb311);

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_NEGOTIATE, AMessageId, 0, 0);
    Smb2WriteHeader(Writer, Header);

    Writer.WriteUInt16(36);
    Writer.WriteUInt16(UInt16(Length(ADialects)));
    Writer.WriteUInt16(SMB2_NEGOTIATE_SIGNING_ENABLED);
    Writer.WriteUInt16(0);
    Writer.WriteUInt32(SMB2_GLOBAL_CAP_LARGE_MTU OR SMB2_GLOBAL_CAP_ENCRYPTION);

    for I:=0 to 15 do
      Writer.WriteUInt8(AClientGuid[I]);

    NegotiateContextOffsetPatch:=Writer.Position;
    Writer.WriteUInt32(0);
    NegotiateContextCountPatch:=Writer.Position;
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(0);

    for I:=0 to Length(ADialects) - 1 do
    begin
      Revision:=SmbDialectToRevision(ADialects[I]);
      if Revision = 0 then
        raise ESmbProtocolError.Create('Unknown SMB dialect in negotiate request');

      Writer.WriteUInt16(Revision);
    end;

    if HasSmb311 then
    begin
      Writer.Align(8);
      NegotiateContextOffset:=UInt32(Writer.Position);
      Writer.PatchUInt32(NegotiateContextOffsetPatch, NegotiateContextOffset);
      Writer.PatchUInt16(NegotiateContextCountPatch, 3);

      Writer.WriteUInt16(SMB2_NEGOTIATE_CONTEXT_PREAUTH_INTEGRITY);
      Writer.WriteUInt16(6);
      Writer.WriteUInt32(0);
      Writer.WriteUInt16(1);
      Writer.WriteUInt16(0);
      Writer.WriteUInt16(SMB2_PREAUTH_INTEGRITY_SHA512);

      Writer.Align(8);
      Writer.WriteUInt16(SMB2_NEGOTIATE_CONTEXT_ENCRYPTION_CAPABILITIES);
      Writer.WriteUInt16(6);
      Writer.WriteUInt32(0);
      Writer.WriteUInt16(2);
      Writer.WriteUInt16(SMB2_ENCRYPTION_AES128_GCM);
      Writer.WriteUInt16(SMB2_ENCRYPTION_AES128_CCM);

      Writer.Align(8);
      Writer.WriteUInt16(SMB2_NEGOTIATE_CONTEXT_SIGNING_CAPABILITIES);
      Writer.WriteUInt16(4);
      Writer.WriteUInt32(0);
      Writer.WriteUInt16(1);
      Writer.WriteUInt16(SMB2_SIGNING_AES_CMAC);
    end;

    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Smb2ParseNegotiateResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbNegotiateResponse;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
  SecurityBufferOffset: UInt16;
  SecurityBufferLength: UInt16;
  NegotiateContextBufferOffset: UInt32;
  NegotiateContextCount: UInt16;
  ContextOffset: Integer;
  ContextType: UInt16;
  ContextDataLength: UInt16;
  HashAlgorithmCount: UInt16;
  SaltLength: UInt16;
  CipherCount: UInt16;
  SigningAlgorithmCount: UInt16;
  I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.Dialect:=sdUnknown;
  Result.SecurityBuffer:=nil;

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_NEGOTIATE then
      raise ESmbProtocolError.Create('Response command is not SMB2 NEGOTIATE');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 NEGOTIATE response message id mismatch');

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 65 then
      raise ESmbProtocolError.Create('Invalid SMB2 NEGOTIATE response structure size');

    Result.SecurityMode:=Reader.ReadUInt16;
    Result.DialectRevision:=Reader.ReadUInt16;
    Result.Dialect:=SmbRevisionToDialect(Result.DialectRevision);
    NegotiateContextCount:=Reader.ReadUInt16;

    for I:=0 to 15 do
      Result.ServerGuid[I]:=Reader.ReadUInt8;

    Result.Capabilities:=Reader.ReadUInt32;
    Result.MaxTransactSize:=Reader.ReadUInt32;
    Result.MaxReadSize:=Reader.ReadUInt32;
    Result.MaxWriteSize:=Reader.ReadUInt32;
    Result.SystemTime:=Reader.ReadUInt64;
    Result.ServerStartTime:=Reader.ReadUInt64;
    SecurityBufferOffset:=Reader.ReadUInt16;
    SecurityBufferLength:=Reader.ReadUInt16;
    NegotiateContextBufferOffset:=Reader.ReadUInt32;
    Result.NegotiateContextOffset:=NegotiateContextBufferOffset;
    Result.NegotiateContextCount:=NegotiateContextCount;

    if (Result.Dialect = sdSmb311) AND (NegotiateContextBufferOffset > 0) AND (NegotiateContextCount > 0) then
    begin
      ContextOffset:=Integer(NegotiateContextBufferOffset);
      for I:=0 to NegotiateContextCount - 1 do
      begin
        if ContextOffset < SMB2_HEADER_SIZE then
          raise ESmbProtocolError.Create('Invalid SMB2 NEGOTIATE context offset');

        Reader.Seek(ContextOffset);
        ContextType:=Reader.ReadUInt16;
        ContextDataLength:=Reader.ReadUInt16;
        Reader.Skip(4);

        if ContextType = SMB2_NEGOTIATE_CONTEXT_PREAUTH_INTEGRITY then
        begin
          HashAlgorithmCount:=Reader.ReadUInt16;
          SaltLength:=Reader.ReadUInt16;
          if HashAlgorithmCount = 0 then
            raise ESmbProtocolError.Create('SMB 3.1.1 preauth context has no hash algorithm');
          Result.PreauthHashAlgorithm:=Reader.ReadUInt16;
          if SaltLength > 0 then
            Reader.Skip(SaltLength);
        end
        else
        if ContextType = SMB2_NEGOTIATE_CONTEXT_ENCRYPTION_CAPABILITIES then
        begin
          CipherCount:=Reader.ReadUInt16;
          if CipherCount = 0 then
            raise ESmbProtocolError.Create('SMB 3.1.1 encryption context has no cipher');
          Result.CipherId:=Reader.ReadUInt16;
        end
        else
        if ContextType = SMB2_NEGOTIATE_CONTEXT_SIGNING_CAPABILITIES then
        begin
          SigningAlgorithmCount:=Reader.ReadUInt16;
          if SigningAlgorithmCount = 0 then
            raise ESmbProtocolError.Create('SMB 3.1.1 signing context has no algorithm');
          Result.SigningAlgorithm:=Reader.ReadUInt16;
        end;

        Inc(ContextOffset, 8 + ContextDataLength);
        if (ContextOffset MOD 8) <> 0 then
          Inc(ContextOffset, 8 - (ContextOffset MOD 8));
      end;
    end;

    if SecurityBufferLength > 0 then
    begin
      if SecurityBufferOffset < SMB2_HEADER_SIZE then
        raise ESmbProtocolError.Create('Invalid SMB2 NEGOTIATE security buffer offset');

      Reader.Seek(SecurityBufferOffset);
      Result.SecurityBuffer:=Reader.ReadBytes(SecurityBufferLength);
    end;
  finally
    Reader.Free;
  end;
end;

end.
