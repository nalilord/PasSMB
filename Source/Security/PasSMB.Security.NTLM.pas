unit PasSMB.Security.NTLM;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions,
  PasSMB.Security.Crypto;

const
  NTLMSSP_NEGOTIATE_UNICODE = UInt32($00000001);
  NTLMSSP_REQUEST_TARGET = UInt32($00000004);
  NTLMSSP_NEGOTIATE_SIGN = UInt32($00000010);
  NTLMSSP_NEGOTIATE_SEAL = UInt32($00000020);
  NTLMSSP_NEGOTIATE_NTLM = UInt32($00000200);
  NTLMSSP_NEGOTIATE_ALWAYS_SIGN = UInt32($00008000);
  NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY = UInt32($00080000);
  NTLMSSP_NEGOTIATE_TARGET_INFO = UInt32($00800000);
  NTLMSSP_NEGOTIATE_VERSION = UInt32($02000000);
  NTLMSSP_NEGOTIATE_128 = UInt32($20000000);
  NTLMSSP_NEGOTIATE_KEY_EXCH = UInt32($40000000);
  NTLMSSP_NEGOTIATE_56 = UInt32($80000000);

  NTLMSSP_DEFAULT_NEGOTIATE_FLAGS =
    NTLMSSP_NEGOTIATE_UNICODE OR
    NTLMSSP_REQUEST_TARGET OR
    NTLMSSP_NEGOTIATE_SIGN OR
    NTLMSSP_NEGOTIATE_NTLM OR
    NTLMSSP_NEGOTIATE_ALWAYS_SIGN OR
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY OR
    NTLMSSP_NEGOTIATE_TARGET_INFO OR
    NTLMSSP_NEGOTIATE_128 OR
    NTLMSSP_NEGOTIATE_KEY_EXCH OR
    NTLMSSP_NEGOTIATE_56;

  NTLMSSP_AUTHENTICATE_SUPPORTED_FLAGS =
    NTLMSSP_NEGOTIATE_UNICODE OR
    NTLMSSP_REQUEST_TARGET OR
    NTLMSSP_NEGOTIATE_SIGN OR
    NTLMSSP_NEGOTIATE_NTLM OR
    NTLMSSP_NEGOTIATE_ALWAYS_SIGN OR
    NTLMSSP_NEGOTIATE_EXTENDED_SESSIONSECURITY OR
    NTLMSSP_NEGOTIATE_TARGET_INFO OR
    NTLMSSP_NEGOTIATE_128 OR
    NTLMSSP_NEGOTIATE_KEY_EXCH OR
    NTLMSSP_NEGOTIATE_56;

type
  TNtlmSecurityBuffer = record
    Length: UInt16;
    Allocated: UInt16;
    Offset: UInt32;
  end;

  TNtlmChallenge = record
    TargetName: string;
    NegotiateFlags: UInt32;
    ServerChallenge: array[0..7] of Byte;
    TargetInfo: TBytes;
  end;

  TNtlmV2Authenticate = record
    LmChallengeResponse: TBytes;
    NtChallengeResponse: TBytes;
    SessionBaseKey: TBytes;
    ExportedSessionKey: TBytes;
    AuthenticateMessage: TBytes;
  end;

function NtlmBuildNegotiate: TBytes;
function NtlmParseChallenge(const AData: TBytes): TNtlmChallenge;
function NtlmBuildAuthenticate(
  const ADomain, AUsername, AWorkstation: string;
  const ALmChallengeResponse, ANtChallengeResponse, AEncryptedSessionKey: TBytes;
  ANegotiateFlags: UInt32
): TBytes;
function NtlmNtowfv2(const ACrypto: ISmbCryptoProvider; const ADomain, AUsername, APassword: string): TBytes;
function NtlmBuildV2Authenticate(
  const ACrypto: ISmbCryptoProvider;
  const AChallenge: TNtlmChallenge;
  const ADomain, AUsername, APassword, AWorkstation: string;
  const AClientChallenge: TBytes;
  ATimestamp: UInt64
): TNtlmV2Authenticate;

implementation

function NtlmRc4Crypt(const AKey, AData: TBytes): TBytes;
var
  S: array[0..255] of Byte;
  I: Integer;
  J: Integer;
  K: Integer;
  X: Integer;
  Y: Integer;
  Temp: Byte;
begin
  Result:=nil;

  if Length(AKey) = 0 then
    raise ESmbAuthError.Create(0, 'NTLM RC4 requires a key');

  SetLength(Result, Length(AData));

  for I:=0 to 255 do
    S[I]:=Byte(I);

  J:=0;
  for I:=0 to 255 do
  begin
    J:=(J + S[I] + AKey[I MOD Length(AKey)]) AND $FF;
    Temp:=S[I];
    S[I]:=S[J];
    S[J]:=Temp;
  end;

  X:=0;
  Y:=0;
  for K:=0 to Length(AData) - 1 do
  begin
    X:=(X + 1) AND $FF;
    Y:=(Y + S[X]) AND $FF;
    Temp:=S[X];
    S[X]:=S[Y];
    S[Y]:=Temp;
    Result[K]:=AData[K] XOR S[(S[X] + S[Y]) AND $FF];
  end;
end;

procedure NtlmWriteSignature(AWriter: TSmbBufferWriter);
begin
  AWriter.WriteBytes(TBytes.Create($4E, $54, $4C, $4D, $53, $53, $50, $00));
end;

procedure NtlmValidateSignature(AReader: TSmbBufferReader);
var
  Signature: TBytes;
begin
  Signature:=AReader.ReadBytes(8);

  if NOT ((Signature[0] = $4E) AND (Signature[1] = $54) AND (Signature[2] = $4C) AND (Signature[3] = $4D) AND
    (Signature[4] = $53) AND (Signature[5] = $53) AND (Signature[6] = $50) AND (Signature[7] = $00)) then
    raise ESmbAuthError.Create(0, 'Invalid NTLMSSP signature');
end;

function NtlmReadSecurityBuffer(AReader: TSmbBufferReader): TNtlmSecurityBuffer;
begin
  Result.Length:=AReader.ReadUInt16;
  Result.Allocated:=AReader.ReadUInt16;
  Result.Offset:=AReader.ReadUInt32;
end;

function NtlmReadSecurityBufferBytes(const AData: TBytes; const ABuffer: TNtlmSecurityBuffer): TBytes;
var
  Reader: TSmbBufferReader;
begin
  Result:=nil;

  if ABuffer.Length = 0 then
    Exit;

  if ABuffer.Offset > UInt32(Length(AData)) then
    raise ESmbAuthError.Create(0, 'NTLM security buffer offset is outside the message');

  if ABuffer.Length > UInt32(Length(AData)) - ABuffer.Offset then
    raise ESmbAuthError.Create(0, 'NTLM security buffer length is outside the message');

  Reader:=TSmbBufferReader.Create(AData);
  try
    Reader.Seek(Integer(ABuffer.Offset));
    Result:=Reader.ReadBytes(ABuffer.Length);
  finally
    Reader.Free;
  end;
end;

function NtlmBuildNegotiate: TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    NtlmWriteSignature(Writer);
    Writer.WriteUInt32(1);
    Writer.WriteUInt32(NTLMSSP_DEFAULT_NEGOTIATE_FLAGS);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(0);
    Writer.WriteUInt32(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function NtlmUtf16LeBytes(const AValue: string): TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUtf16LeString(AValue);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function NtlmServerChallengeBytes(const AChallenge: TNtlmChallenge): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, 8);

  for I:=0 to 7 do
    Result[I]:=AChallenge.ServerChallenge[I];
end;

procedure NtlmWriteSecurityBuffer(AWriter: TSmbBufferWriter; ALength: Integer; AOffset: UInt32);
begin
  if ALength > High(UInt16) then
    raise ESmbAuthError.Create(0, 'NTLM security buffer is too large');

  AWriter.WriteUInt16(UInt16(ALength));
  AWriter.WriteUInt16(UInt16(ALength));
  AWriter.WriteUInt32(AOffset);
end;

function NtlmBuildAuthenticate(
  const ADomain, AUsername, AWorkstation: string;
  const ALmChallengeResponse, ANtChallengeResponse, AEncryptedSessionKey: TBytes;
  ANegotiateFlags: UInt32
): TBytes;
var
  Writer: TSmbBufferWriter;
  DomainBytes: TBytes;
  UsernameBytes: TBytes;
  WorkstationBytes: TBytes;
  PayloadOffset: UInt32;
  LmOffset: UInt32;
  NtOffset: UInt32;
  DomainOffset: UInt32;
  UsernameOffset: UInt32;
  WorkstationOffset: UInt32;
  SessionKeyOffset: UInt32;
begin
  Result:=nil;

  DomainBytes:=NtlmUtf16LeBytes(ADomain);
  UsernameBytes:=NtlmUtf16LeBytes(AUsername);
  WorkstationBytes:=NtlmUtf16LeBytes(AWorkstation);

  PayloadOffset:=64;
  LmOffset:=PayloadOffset;
  NtOffset:=LmOffset + UInt32(Length(ALmChallengeResponse));
  DomainOffset:=NtOffset + UInt32(Length(ANtChallengeResponse));
  UsernameOffset:=DomainOffset + UInt32(Length(DomainBytes));
  WorkstationOffset:=UsernameOffset + UInt32(Length(UsernameBytes));
  SessionKeyOffset:=WorkstationOffset + UInt32(Length(WorkstationBytes));

  Writer:=TSmbBufferWriter.Create;
  try
    NtlmWriteSignature(Writer);
    Writer.WriteUInt32(3);
    NtlmWriteSecurityBuffer(Writer, Length(ALmChallengeResponse), LmOffset);
    NtlmWriteSecurityBuffer(Writer, Length(ANtChallengeResponse), NtOffset);
    NtlmWriteSecurityBuffer(Writer, Length(DomainBytes), DomainOffset);
    NtlmWriteSecurityBuffer(Writer, Length(UsernameBytes), UsernameOffset);
    NtlmWriteSecurityBuffer(Writer, Length(WorkstationBytes), WorkstationOffset);
    NtlmWriteSecurityBuffer(Writer, Length(AEncryptedSessionKey), SessionKeyOffset);
    Writer.WriteUInt32(ANegotiateFlags);
    Writer.WriteBytes(ALmChallengeResponse);
    Writer.WriteBytes(ANtChallengeResponse);
    Writer.WriteBytes(DomainBytes);
    Writer.WriteBytes(UsernameBytes);
    Writer.WriteBytes(WorkstationBytes);
    Writer.WriteBytes(AEncryptedSessionKey);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function NtlmNtowfv2(const ACrypto: ISmbCryptoProvider; const ADomain, AUsername, APassword: string): TBytes;
var
  PasswordHash: TBytes;
  IdentityBytes: TBytes;
begin
  Result:=nil;

  if NOT Assigned(ACrypto) then
    raise ESmbAuthError.Create(0, 'NTLMv2 requires a crypto provider');

  PasswordHash:=ACrypto.Md4(NtlmUtf16LeBytes(APassword));
  IdentityBytes:=NtlmUtf16LeBytes(UpperCase(AUsername) + ADomain);
  Result:=ACrypto.HmacMd5(PasswordHash, IdentityBytes);
end;

function NtlmBuildV2Blob(const ATargetInfo, AClientChallenge: TBytes; ATimestamp: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  if Length(AClientChallenge) <> 8 then
    raise ESmbAuthError.Create(0, 'NTLMv2 client challenge must be 8 bytes');

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt8($01);
    Writer.WriteUInt8($01);
    Writer.WriteUInt16(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt64(ATimestamp);
    Writer.WriteBytes(AClientChallenge);
    Writer.WriteUInt32(0);
    Writer.WriteBytes(ATargetInfo);
    Writer.WriteUInt32(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function NtlmBuildV2Authenticate(
  const ACrypto: ISmbCryptoProvider;
  const AChallenge: TNtlmChallenge;
  const ADomain, AUsername, APassword, AWorkstation: string;
  const AClientChallenge: TBytes;
  ATimestamp: UInt64
): TNtlmV2Authenticate;
var
  ResponseKeyNt: TBytes;
  ServerChallenge: TBytes;
  Blob: TBytes;
  NtProof: TBytes;
  LmHashInput: TBytes;
  NegotiateFlags: UInt32;
  EncryptedSessionKey: TBytes;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.LmChallengeResponse:=nil;
  Result.NtChallengeResponse:=nil;
  Result.SessionBaseKey:=nil;
  Result.ExportedSessionKey:=nil;
  Result.AuthenticateMessage:=nil;

  if NOT Assigned(ACrypto) then
    raise ESmbAuthError.Create(0, 'NTLMv2 requires a crypto provider');

  if Length(AClientChallenge) <> 8 then
    raise ESmbAuthError.Create(0, 'NTLMv2 client challenge must be 8 bytes');

  ResponseKeyNt:=NtlmNtowfv2(ACrypto, ADomain, AUsername, APassword);
  ServerChallenge:=NtlmServerChallengeBytes(AChallenge);
  Blob:=NtlmBuildV2Blob(AChallenge.TargetInfo, AClientChallenge, ATimestamp);
  NtProof:=ACrypto.HmacMd5(ResponseKeyNt, SmbConcatBytes(ServerChallenge, Blob));

  Result.NtChallengeResponse:=SmbConcatBytes(NtProof, Blob);
  LmHashInput:=SmbConcatBytes(ServerChallenge, AClientChallenge);
  Result.LmChallengeResponse:=SmbConcatBytes(ACrypto.HmacMd5(ResponseKeyNt, LmHashInput), AClientChallenge);
  Result.SessionBaseKey:=ACrypto.HmacMd5(ResponseKeyNt, NtProof);
  NegotiateFlags:=AChallenge.NegotiateFlags AND NTLMSSP_AUTHENTICATE_SUPPORTED_FLAGS;
  if (NegotiateFlags AND NTLMSSP_NEGOTIATE_KEY_EXCH) <> 0 then
  begin
    Result.ExportedSessionKey:=ACrypto.RandomBytes(16);
    EncryptedSessionKey:=NtlmRc4Crypt(Result.SessionBaseKey, Result.ExportedSessionKey);
  end
  else
  begin
    Result.ExportedSessionKey:=Copy(Result.SessionBaseKey, 0, Length(Result.SessionBaseKey));
    EncryptedSessionKey:=nil;
  end;
  Result.AuthenticateMessage:=NtlmBuildAuthenticate(
    ADomain,
    AUsername,
    AWorkstation,
    Result.LmChallengeResponse,
    Result.NtChallengeResponse,
    EncryptedSessionKey,
    NegotiateFlags
  );
end;

function NtlmParseChallenge(const AData: TBytes): TNtlmChallenge;
var
  Reader: TSmbBufferReader;
  MessageType: UInt32;
  TargetNameBuffer: TNtlmSecurityBuffer;
  TargetInfoBuffer: TNtlmSecurityBuffer;
  TargetNameBytes: TBytes;
  I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);
  Result.TargetInfo:=nil;

  Reader:=TSmbBufferReader.Create(AData);
  try
    NtlmValidateSignature(Reader);
    MessageType:=Reader.ReadUInt32;
    if MessageType <> 2 then
      raise ESmbAuthError.Create(0, 'NTLMSSP message is not a challenge');

    TargetNameBuffer:=NtlmReadSecurityBuffer(Reader);
    Result.NegotiateFlags:=Reader.ReadUInt32;

    for I:=0 to 7 do
      Result.ServerChallenge[I]:=Reader.ReadUInt8;

    Reader.Skip(8);
    TargetInfoBuffer:=NtlmReadSecurityBuffer(Reader);
  finally
    Reader.Free;
  end;

  TargetNameBytes:=NtlmReadSecurityBufferBytes(AData, TargetNameBuffer);
  if Length(TargetNameBytes) > 0 then
  begin
    Reader:=TSmbBufferReader.Create(TargetNameBytes);
    try
      Result.TargetName:=Reader.ReadUtf16LeString(Length(TargetNameBytes));
    finally
      Reader.Free;
    end;
  end;

  Result.TargetInfo:=NtlmReadSecurityBufferBytes(AData, TargetInfoBuffer);
end;

end.
