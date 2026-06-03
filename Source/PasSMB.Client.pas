unit PasSMB.Client;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  Classes,
  SysUtils,
  PasSMB.Exceptions,
  PasSMB.Messages.Close,
  PasSMB.Messages.Create,
  PasSMB.Messages.Logoff,
  PasSMB.Messages.Negotiate,
  PasSMB.Messages.QueryDirectory,
  PasSMB.Messages.QueryInfo,
  PasSMB.Messages.Read,
  PasSMB.Messages.SessionSetup,
  PasSMB.Messages.TreeConnect,
  PasSMB.Messages.TreeDisconnect,
  PasSMB.Path,
  PasSMB.Security.Crypto,
  PasSMB.Security.NTLM,
  PasSMB.Security.SPNEGO,
  PasSMB.Status,
  PasSMB.Transport,
  PasSMB.Types;

type
  TSmbClient = class
  private
    FTransport: ISmbTransport;
    FCrypto: ISmbCryptoProvider;
    FState: TSmbConnectionState;
    FNextMessageId: UInt64;
    FClientGuid: TSmbGuid;
    FSelectedDialect: TSmbDialect;
    FMaxTransactSize: UInt32;
    FMaxReadSize: UInt32;
    FMaxWriteSize: UInt32;
    FServerGuid: TSmbGuid;
    FSecurityBuffer: TBytes;
    FSessionId: UInt64;
    FSessionKey: TBytes;
    FSigningKey: TBytes;
    FEncryptionKey: TBytes;
    FDecryptionKey: TBytes;
    FEncryptionAlgorithm: UInt16;
    FPreauthIntegrityHash: TBytes;
    FSigningRequired: Boolean;
    FEncryptionRequired: Boolean;
    FAvailableCredits: UInt32;
    FLastSessionSetupToken: TBytes;
    FHost: string;
    FTree: TSmbTree;
    FOnLog: TSmbLogEvent;
    FOnReadProgress: TSmbReadProgressEvent;
    FMinProtocol: TSmbDialect;
    FMaxProtocol: TSmbDialect;

    procedure RequireTransport;
    procedure RequireCrypto;
    procedure InitializeClientGuid;
    function CurrentNtlmTimestamp: UInt64;
    procedure Log(ALevel: TSmbLogLevel; const AMessage: string);
    procedure NotifyReadProgress(const AFileId: TSmbFileId; AOffset: UInt64; ARequested: UInt32; AReceived: UInt32; ATotalReceived, ATotalRequested: UInt64);
    procedure SetMinProtocol(AValue: TSmbDialect);
    procedure SetMaxProtocol(AValue: TSmbDialect);
    function BuildNegotiationDialects: TSmbDialectArray;
    procedure ResetPreauthIntegrityHash;
    procedure UpdatePreauthIntegrityHash(const AMessage: TBytes);
    function BuildSmb3SigningKey(const ASessionKey: TBytes): TBytes;
    function BuildSmb3Key(const ASessionKey: TBytes; const ALabel, AContext: AnsiString): TBytes;
    procedure BuildSmb3EncryptionKeys;
    function CurrentSigningKey: TBytes;
    function EncryptRequest(const ARequest: TBytes): TBytes;
    function DecryptResponse(const AResponse: TBytes): TBytes;
    procedure SignRequest(var ARequest: TBytes);
    procedure SendRequest(var ARequest: TBytes; AAllowSigning: Boolean);
    procedure VerifyResponseSignature(const AResponse: TBytes);
    function ReceiveResponse(AExpectSigning: Boolean): TBytes;
    procedure AdvanceMessageId(const ARequest: TBytes);
    function MaxReadChunkSizeForCredits: UInt32;
    procedure SendTreeDisconnect;
    procedure SendLogoff;
  public
    constructor Create; overload;
    constructor Create(const ATransport: ISmbTransport); overload;
    constructor Create(const ATransport: ISmbTransport; const ACrypto: ISmbCryptoProvider); overload;
    destructor Destroy; override;

    procedure Connect(const AHost: string; APort: UInt16 = 445);
    procedure Disconnect;
    procedure CloseShare;
    procedure Negotiate;
    function BeginSessionSetup: TBytes;
    procedure CompleteSessionSetup(const ANtlmAuthenticateToken: TBytes);
    procedure Login(const ADomain, AUsername, APassword: string);
    procedure LoginGuest;
    procedure OpenShare(const AShareName: string);
    function OpenFileForRead(const APath: string): TSmbFileId;
    function QueryFileInfo(const AFileId: TSmbFileId): TSmbFileInfo;
    function GetFileInfo(const APath: string): TSmbFileInfo;
    function FileExists(const APath: string): Boolean;
    function DirectoryExists(const APath: string): Boolean;
    function ReadFileRangeBytes(const AFileId: TSmbFileId; AOffset: UInt64; ACount: UInt32): TBytes;
    procedure CloseFile(const AFileId: TSmbFileId);
    function OpenDirectory(const APath: string): TSmbFileId;
    function ListDirectory(const APath: string): TSmbDirectoryEntries;
    function OpenRead(const APath: string): TStream;
    function OpenBufferedRead(const APath: string; ABufferSize: Integer = SMB_DEFAULT_READ_BUFFER_SIZE): TStream;

    property State: TSmbConnectionState read FState;
    property SessionId: UInt64 read FSessionId;
    property SelectedDialect: TSmbDialect read FSelectedDialect;
    property MaxTransactSize: UInt32 read FMaxTransactSize;
    property MaxReadSize: UInt32 read FMaxReadSize;
    property MaxWriteSize: UInt32 read FMaxWriteSize;
    property ServerGuid: TSmbGuid read FServerGuid;
    property SecurityBuffer: TBytes read FSecurityBuffer;
    property LastSessionSetupToken: TBytes read FLastSessionSetupToken;
    property Tree: TSmbTree read FTree;
    property MinProtocol: TSmbDialect read FMinProtocol write SetMinProtocol;
    property MaxProtocol: TSmbDialect read FMaxProtocol write SetMaxProtocol;
    property OnLog: TSmbLogEvent read FOnLog write FOnLog;
    property OnReadProgress: TSmbReadProgressEvent read FOnReadProgress write FOnReadProgress;
  end;

implementation

uses
  PasSMB.Buffer,
  PasSMB.Packet,
  PasSMB.Streams.BufferedFileStream,
  PasSMB.Streams.FileStream;

function IsNotFoundStatus(AStatus: UInt32): Boolean;
begin
  Result:=(AStatus = STATUS_OBJECT_NAME_NOT_FOUND) OR (AStatus = STATUS_OBJECT_PATH_NOT_FOUND);
end;

function SmbPeekUInt32Le(const AData: TBytes; AOffset: Integer): UInt32;
begin
  if Length(AData) < AOffset + 4 then
    raise ESmbProtocolError.Create('SMB packet is too small to read UInt32');

  Result:=UInt32(AData[AOffset]) OR
    (UInt32(AData[AOffset + 1]) SHL 8) OR
    (UInt32(AData[AOffset + 2]) SHL 16) OR
    (UInt32(AData[AOffset + 3]) SHL 24);
end;

function SmbBytesToHex(const ABytes: array of Byte; ACount: Integer): string;
var
  I: Integer;
begin
  Result:='';

  for I:=0 to ACount - 1 do
    Result:=Result + LowerCase(IntToHex(ABytes[I], 2));
end;

function SmbEncryptionCipherName(ACipherId: UInt16): string;
begin
  case ACipherId of
    SMB2_ENCRYPTION_AES128_CCM: Result:='AES-128-CCM';
    SMB2_ENCRYPTION_AES128_GCM: Result:='AES-128-GCM';
  else
    Result:='none';
  end;
end;

constructor TSmbClient.Create;
begin
  inherited Create;

{$IFNDEF FPC}
  FTransport:=TIndySmbTransport.Create;
{$ENDIF}
  FCrypto:=TPureSmbCryptoProvider.Create;
  FState:=scsDisconnected;
  FNextMessageId:=0;
  FSelectedDialect:=sdUnknown;
  FSecurityBuffer:=nil;
  FSessionKey:=nil;
  FSigningKey:=nil;
  FEncryptionKey:=nil;
  FDecryptionKey:=nil;
  FEncryptionAlgorithm:=SMB2_ENCRYPTION_AES128_CCM;
  FPreauthIntegrityHash:=nil;
  FSigningRequired:=False;
  FEncryptionRequired:=False;
  FLastSessionSetupToken:=nil;
  FSessionId:=0;
  FAvailableCredits:=1;
  FHost:='';
  FMinProtocol:=sdSmb210;
  FMaxProtocol:=sdSmb311;
  FTree.TreeId:=0;
  FTree.ShareName:='';
  FOnLog:=nil;
  FOnReadProgress:=nil;
  FillChar(FServerGuid, SizeOf(FServerGuid), 0);
  InitializeClientGuid;
end;

constructor TSmbClient.Create(const ATransport: ISmbTransport);
begin
  inherited Create;

  FTransport:=ATransport;
  FCrypto:=TPureSmbCryptoProvider.Create;
  FState:=scsDisconnected;
  FNextMessageId:=0;
  FSelectedDialect:=sdUnknown;
  FSecurityBuffer:=nil;
  FSessionKey:=nil;
  FSigningKey:=nil;
  FEncryptionKey:=nil;
  FDecryptionKey:=nil;
  FEncryptionAlgorithm:=SMB2_ENCRYPTION_AES128_CCM;
  FPreauthIntegrityHash:=nil;
  FSigningRequired:=False;
  FEncryptionRequired:=False;
  FLastSessionSetupToken:=nil;
  FSessionId:=0;
  FAvailableCredits:=1;
  FHost:='';
  FMinProtocol:=sdSmb210;
  FMaxProtocol:=sdSmb311;
  FTree.TreeId:=0;
  FTree.ShareName:='';
  FOnLog:=nil;
  FOnReadProgress:=nil;
  FillChar(FServerGuid, SizeOf(FServerGuid), 0);
  InitializeClientGuid;
end;

constructor TSmbClient.Create(const ATransport: ISmbTransport; const ACrypto: ISmbCryptoProvider);
begin
  inherited Create;

  FTransport:=ATransport;
  FCrypto:=ACrypto;
  FState:=scsDisconnected;
  FNextMessageId:=0;
  FSelectedDialect:=sdUnknown;
  FSecurityBuffer:=nil;
  FSessionKey:=nil;
  FSigningKey:=nil;
  FEncryptionKey:=nil;
  FDecryptionKey:=nil;
  FEncryptionAlgorithm:=SMB2_ENCRYPTION_AES128_CCM;
  FPreauthIntegrityHash:=nil;
  FSigningRequired:=False;
  FEncryptionRequired:=False;
  FLastSessionSetupToken:=nil;
  FSessionId:=0;
  FAvailableCredits:=1;
  FHost:='';
  FMinProtocol:=sdSmb210;
  FMaxProtocol:=sdSmb311;
  FTree.TreeId:=0;
  FTree.ShareName:='';
  FOnLog:=nil;
  FOnReadProgress:=nil;
  FillChar(FServerGuid, SizeOf(FServerGuid), 0);
  InitializeClientGuid;
end;

destructor TSmbClient.Destroy;
begin
  Disconnect;

  inherited Destroy;
end;

procedure TSmbClient.RequireTransport;
begin
  if NOT Assigned(FTransport) then
    raise ESmbTransportError.Create('No SMB transport is available');
end;

procedure TSmbClient.RequireCrypto;
begin
  if NOT Assigned(FCrypto) then
    raise ESmbAuthError.Create(0, 'No SMB crypto provider is available');
end;

procedure TSmbClient.InitializeClientGuid;
var
  Guid: TGUID;
begin
  FillChar(FClientGuid, SizeOf(FClientGuid), 0);

  if CreateGUID(Guid) = 0 then
  begin
    FClientGuid[0]:=Byte(Guid.D1 AND $FF);
    FClientGuid[1]:=Byte((Guid.D1 SHR 8) AND $FF);
    FClientGuid[2]:=Byte((Guid.D1 SHR 16) AND $FF);
    FClientGuid[3]:=Byte((Guid.D1 SHR 24) AND $FF);
    FClientGuid[4]:=Byte(Guid.D2 AND $FF);
    FClientGuid[5]:=Byte((Guid.D2 SHR 8) AND $FF);
    FClientGuid[6]:=Byte(Guid.D3 AND $FF);
    FClientGuid[7]:=Byte((Guid.D3 SHR 8) AND $FF);
    Move(Guid.D4[0], FClientGuid[8], 8);
  end;
end;

function TSmbClient.CurrentNtlmTimestamp: UInt64;
begin
  Result:=UInt64(Round((Now - EncodeDate(1601, 1, 1)) * 864000000000.0));
end;

procedure TSmbClient.Log(ALevel: TSmbLogLevel; const AMessage: string);
begin
  if Assigned(FOnLog) then
    FOnLog(Self, ALevel, AMessage);
end;

procedure TSmbClient.NotifyReadProgress(const AFileId: TSmbFileId; AOffset: UInt64; ARequested: UInt32; AReceived: UInt32; ATotalReceived, ATotalRequested: UInt64);
begin
  if Assigned(FOnReadProgress) then
    FOnReadProgress(Self, AFileId, AOffset, ARequested, AReceived, ATotalReceived, ATotalRequested);
end;

procedure TSmbClient.SetMinProtocol(AValue: TSmbDialect);
begin
  if NOT (AValue IN [sdSmb202, sdSmb210, sdSmb300, sdSmb302, sdSmb311]) then
    raise ESmbProtocolError.Create('Invalid minimum SMB protocol');

  if SmbDialectToRevision(AValue) > SmbDialectToRevision(FMaxProtocol) then
    raise ESmbProtocolError.Create('Minimum SMB protocol is greater than maximum SMB protocol');

  FMinProtocol:=AValue;
end;

procedure TSmbClient.SetMaxProtocol(AValue: TSmbDialect);
begin
  if NOT (AValue IN [sdSmb202, sdSmb210, sdSmb300, sdSmb302, sdSmb311]) then
    raise ESmbProtocolError.Create('Invalid maximum SMB protocol');

  if SmbDialectToRevision(AValue) < SmbDialectToRevision(FMinProtocol) then
    raise ESmbProtocolError.Create('Maximum SMB protocol is less than minimum SMB protocol');

  FMaxProtocol:=AValue;
end;

function TSmbClient.BuildNegotiationDialects: TSmbDialectArray;
var
  Candidate: TSmbDialect;
begin
  Result:=nil;

  for Candidate:=sdSmb202 to sdSmb311 do
    if (SmbDialectToRevision(Candidate) >= SmbDialectToRevision(FMinProtocol)) AND
      (SmbDialectToRevision(Candidate) <= SmbDialectToRevision(FMaxProtocol)) then
    begin
      SetLength(Result, Length(Result) + 1);
      Result[Length(Result) - 1]:=Candidate;
    end;

  if Length(Result) = 0 then
    raise ESmbProtocolError.Create('SMB protocol range contains no dialects');
end;

function BuildAsciiNullBytes(const AValue: AnsiString): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AValue) + 1);

  for I:=1 to Length(AValue) do
    Result[I - 1]:=Byte(AValue[I]);

  Result[Length(Result) - 1]:=0;
end;

function BuildFixedBytes(const AValues: array of Byte): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AValues));

  for I:=0 to Length(AValues) - 1 do
    Result[I]:=AValues[I];
end;

function ConcatThreeBytes(const AFirst, ASecond, AThird: TBytes): TBytes;
begin
  Result:=SmbConcatBytes(SmbConcatBytes(AFirst, ASecond), AThird);
end;

function BuildSmb3KdfInput(const ALabel, AContext: TBytes): TBytes;
begin
  Result:=ConcatThreeBytes(
    BuildFixedBytes([$00, $00, $00, $01]),
    ALabel,
    BuildFixedBytes([$00])
  );
  Result:=SmbConcatBytes(Result, AContext);
  Result:=SmbConcatBytes(Result, BuildFixedBytes([$00, $00, $00, $80]));
end;

function SliceBytes(const AData: TBytes; AOffset, ACount: Integer): TBytes;
var
  I: Integer;
begin
  Result:=nil;

  if (AOffset < 0) OR (ACount < 0) OR (AOffset > Length(AData) - ACount) then
    raise ESmbProtocolError.Create('Invalid byte slice');

  SetLength(Result, ACount);
  for I:=0 to ACount - 1 do
    Result[I]:=AData[AOffset + I];
end;

procedure TSmbClient.ResetPreauthIntegrityHash;
begin
  SetLength(FPreauthIntegrityHash, 64);
  FillChar(FPreauthIntegrityHash[0], Length(FPreauthIntegrityHash), 0);
end;

procedure TSmbClient.UpdatePreauthIntegrityHash(const AMessage: TBytes);
begin
  if FSelectedDialect <> sdSmb311 then
    Exit;

  RequireCrypto;

  if Length(FPreauthIntegrityHash) = 0 then
    ResetPreauthIntegrityHash;

  FPreauthIntegrityHash:=FCrypto.Sha512(SmbConcatBytes(FPreauthIntegrityHash, AMessage));
end;

function TSmbClient.BuildSmb3SigningKey(const ASessionKey: TBytes): TBytes;
begin
  if FSelectedDialect = sdSmb311 then
    Result:=BuildSmb3Key(ASessionKey, 'SMBSigningKey', '')
  else
    Result:=BuildSmb3Key(ASessionKey, 'SMB2AESCMAC', 'SmbSign');
end;

function TSmbClient.BuildSmb3Key(const ASessionKey: TBytes; const ALabel, AContext: AnsiString): TBytes;
var
  DeriveInput: TBytes;
  Digest: TBytes;
begin
  Result:=nil;

  if FSelectedDialect = sdSmb311 then
  begin
    if Length(FPreauthIntegrityHash) <> 64 then
      raise ESmbProtocolError.Create('SMB 3.1.1 signing requires a preauth integrity hash');

    DeriveInput:=BuildSmb3KdfInput(
      BuildAsciiNullBytes(ALabel),
      FPreauthIntegrityHash
    );
  end
  else
  begin
    DeriveInput:=BuildSmb3KdfInput(
      BuildAsciiNullBytes(ALabel),
      BuildAsciiNullBytes(AContext)
    );
  end;
  Digest:=FCrypto.HmacSha256(ASessionKey, DeriveInput);
  Result:=Copy(Digest, 0, 16);
end;

procedure TSmbClient.BuildSmb3EncryptionKeys;
begin
  FEncryptionKey:=nil;
  FDecryptionKey:=nil;

  if FSelectedDialect = sdSmb311 then
  begin
    FEncryptionKey:=BuildSmb3Key(FSessionKey, 'SMBC2SCipherKey', '');
    FDecryptionKey:=BuildSmb3Key(FSessionKey, 'SMBS2CCipherKey', '');
  end
  else
  begin
    FEncryptionKey:=BuildSmb3Key(FSessionKey, 'SMB2AESCCM', 'ServerIn ');
    FDecryptionKey:=BuildSmb3Key(FSessionKey, 'SMB2AESCCM', 'ServerOut');
  end;
end;

function TSmbClient.CurrentSigningKey: TBytes;
begin
  if FSelectedDialect IN [sdSmb300, sdSmb302, sdSmb311] then
    Result:=FSigningKey
  else
    Result:=FSessionKey;
end;

function TSmbClient.EncryptRequest(const ARequest: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  Nonce: TBytes;
  FullNonce: TBytes;
  HeaderWithoutSignature: TBytes;
  Encrypted: TBytes;
  CipherText: TBytes;
  Tag: TBytes;
  I: Integer;
begin
  Result:=nil;

  if Length(FEncryptionKey) <> 16 then
    raise ESmbProtocolError.Create('SMB encryption requires an encryption key');

  if FEncryptionAlgorithm = SMB2_ENCRYPTION_AES128_GCM then
    Nonce:=FCrypto.RandomBytes(12)
  else
    Nonce:=FCrypto.RandomBytes(11);
  SetLength(FullNonce, 16);
  for I:=0 to Length(Nonce) - 1 do
    FullNonce[I]:=Nonce[I];
  for I:=Length(Nonce) to 15 do
    FullNonce[I]:=0;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt32(SMB2_TRANSFORM_PROTOCOL_ID);
    Writer.WriteZeroes(16);
    Writer.WriteBytes(FullNonce);
    Writer.WriteUInt32(UInt32(Length(ARequest)));
    Writer.WriteUInt16(0);
    if FSelectedDialect = sdSmb311 then
      Writer.WriteUInt16(1)
    else
      Writer.WriteUInt16(FEncryptionAlgorithm);
    Writer.WriteUInt64(FSessionId);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;

  HeaderWithoutSignature:=SliceBytes(Result, 20, 32);
  if FEncryptionAlgorithm = SMB2_ENCRYPTION_AES128_GCM then
    Encrypted:=FCrypto.Aes128GcmEncrypt(FEncryptionKey, Nonce, HeaderWithoutSignature, ARequest, 16)
  else
    Encrypted:=FCrypto.Aes128CcmEncrypt(FEncryptionKey, Nonce, HeaderWithoutSignature, ARequest, 16);
  CipherText:=SliceBytes(Encrypted, 0, Length(Encrypted) - 16);
  Tag:=SliceBytes(Encrypted, Length(Encrypted) - 16, 16);

  for I:=0 to 15 do
    Result[4 + I]:=Tag[I];

  Result:=SmbConcatBytes(Result, CipherText);
end;

function TSmbClient.DecryptResponse(const AResponse: TBytes): TBytes;
var
  Reader: TSmbBufferReader;
  ProtocolId: UInt32;
  Tag: TBytes;
  FullNonce: TBytes;
  Nonce: TBytes;
  OriginalSize: UInt32;
  Reserved: UInt16;
  AlgorithmOrFlags: UInt16;
  Algorithm: UInt16;
  TransformSessionId: UInt64;
  HeaderWithoutSignature: TBytes;
  CipherText: TBytes;
begin
  Result:=nil;

  if Length(FDecryptionKey) <> 16 then
    raise ESmbProtocolError.Create('SMB encrypted response requires a decryption key');

  if Length(AResponse) < 52 then
    raise ESmbProtocolError.Create('SMB transform response is too small');

  Reader:=TSmbBufferReader.Create(AResponse);
  try
    ProtocolId:=Reader.ReadUInt32;
    if ProtocolId <> SMB2_TRANSFORM_PROTOCOL_ID then
      raise ESmbProtocolError.Create('Invalid SMB transform protocol id');
    Tag:=Reader.ReadBytes(16);
    FullNonce:=Reader.ReadBytes(16);
    OriginalSize:=Reader.ReadUInt32;
    Reserved:=Reader.ReadUInt16;
    AlgorithmOrFlags:=Reader.ReadUInt16;
    TransformSessionId:=Reader.ReadUInt64;
  finally
    Reader.Free;
  end;

  if Reserved <> 0 then
    raise ESmbProtocolError.Create('Invalid SMB transform reserved field');
  if FSelectedDialect = sdSmb311 then
  begin
    if AlgorithmOrFlags <> 1 then
      raise ESmbProtocolError.Create('Invalid SMB 3.1.1 transform flags');
    Algorithm:=FEncryptionAlgorithm;
  end
  else
    Algorithm:=AlgorithmOrFlags;

  if NOT (Algorithm IN [SMB2_ENCRYPTION_AES128_CCM, SMB2_ENCRYPTION_AES128_GCM]) then
    raise ESmbProtocolError.Create('Unsupported SMB encryption algorithm');
  if TransformSessionId <> FSessionId then
    raise ESmbProtocolError.Create('SMB encrypted response session id mismatch');

  HeaderWithoutSignature:=SliceBytes(AResponse, 20, 32);
  CipherText:=SliceBytes(AResponse, 52, Length(AResponse) - 52);
  if Algorithm = SMB2_ENCRYPTION_AES128_GCM then
  begin
    Nonce:=SliceBytes(FullNonce, 0, 12);
    Result:=FCrypto.Aes128GcmDecrypt(FDecryptionKey, Nonce, HeaderWithoutSignature, CipherText, Tag);
  end
  else
  begin
    Nonce:=SliceBytes(FullNonce, 0, 11);
    Result:=FCrypto.Aes128CcmDecrypt(FDecryptionKey, Nonce, HeaderWithoutSignature, CipherText, Tag);
  end;

  if UInt32(Length(Result)) <> OriginalSize then
    raise ESmbProtocolError.Create('SMB encrypted response size mismatch');
end;

procedure TSmbClient.SignRequest(var ARequest: TBytes);
var
  Flags: UInt32;
  Signature: TBytes;
  SigningKey: TBytes;
  I: Integer;
begin
  if NOT FSigningRequired then
    Exit;

  RequireCrypto;

  SigningKey:=CurrentSigningKey;
  if Length(SigningKey) = 0 then
    raise ESmbProtocolError.Create('SMB signing requires a session key');

  if Length(ARequest) < SMB2_HEADER_SIZE then
    raise ESmbProtocolError.Create('SMB request is too small to sign');

  Flags:=UInt32(ARequest[SMB2_HEADER_FLAGS_OFFSET]) OR
    (UInt32(ARequest[SMB2_HEADER_FLAGS_OFFSET + 1]) SHL 8) OR
    (UInt32(ARequest[SMB2_HEADER_FLAGS_OFFSET + 2]) SHL 16) OR
    (UInt32(ARequest[SMB2_HEADER_FLAGS_OFFSET + 3]) SHL 24);
  Flags:=Flags OR SMB2_FLAGS_SIGNED;
  ARequest[SMB2_HEADER_FLAGS_OFFSET]:=UInt8(Flags AND $FF);
  ARequest[SMB2_HEADER_FLAGS_OFFSET + 1]:=UInt8((Flags SHR 8) AND $FF);
  ARequest[SMB2_HEADER_FLAGS_OFFSET + 2]:=UInt8((Flags SHR 16) AND $FF);
  ARequest[SMB2_HEADER_FLAGS_OFFSET + 3]:=UInt8((Flags SHR 24) AND $FF);

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    ARequest[SMB2_HEADER_SIGNATURE_OFFSET + I]:=0;

  if FSelectedDialect IN [sdSmb300, sdSmb302, sdSmb311] then
    Signature:=FCrypto.AesCmac(SigningKey, ARequest)
  else
    Signature:=FCrypto.HmacSha256(SigningKey, ARequest);

  if Length(Signature) < SMB2_SIGNATURE_SIZE then
    raise ESmbProtocolError.Create('SMB signing produced a short signature');

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    ARequest[SMB2_HEADER_SIGNATURE_OFFSET + I]:=Signature[I];
end;

procedure TSmbClient.SendRequest(var ARequest: TBytes; AAllowSigning: Boolean);
var
  CreditCharge: UInt16;
  WireRequest: TBytes;
begin
  if AAllowSigning AND (FState >= scsAuthenticated) AND NOT FEncryptionRequired then
    SignRequest(ARequest);

  CreditCharge:=Smb2PeekCreditCharge(ARequest);
  if UInt32(CreditCharge) > FAvailableCredits then
    raise ESmbProtocolError.Create('SMB request requires more credits than available');

  Dec(FAvailableCredits, CreditCharge);
  if AAllowSigning AND (FState >= scsAuthenticated) AND FEncryptionRequired then
    WireRequest:=EncryptRequest(ARequest)
  else
    WireRequest:=ARequest;
  FTransport.SendPacket(WireRequest);
end;

procedure TSmbClient.VerifyResponseSignature(const AResponse: TBytes);
var
  Flags: UInt32;
  ExpectedSignature: TBytes;
  ActualSignature: array[0..SMB2_SIGNATURE_SIZE - 1] of Byte;
  SignedBytes: TBytes;
  SigningKey: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  I: Integer;
begin
  if NOT FSigningRequired then
    Exit;

  RequireCrypto;

  SigningKey:=CurrentSigningKey;
  if Length(SigningKey) = 0 then
    raise ESmbProtocolError.Create('SMB signature verification requires a session key');

  if Length(AResponse) < SMB2_HEADER_SIZE then
    raise ESmbProtocolError.Create('SMB response is too small to verify');

  Reader:=TSmbBufferReader.Create(AResponse);
  try
    Header:=Smb2ReadHeader(Reader);
  finally
    Reader.Free;
  end;

  Flags:=UInt32(AResponse[SMB2_HEADER_FLAGS_OFFSET]) OR
    (UInt32(AResponse[SMB2_HEADER_FLAGS_OFFSET + 1]) SHL 8) OR
    (UInt32(AResponse[SMB2_HEADER_FLAGS_OFFSET + 2]) SHL 16) OR
    (UInt32(AResponse[SMB2_HEADER_FLAGS_OFFSET + 3]) SHL 24);

  if (Flags AND SMB2_FLAGS_SIGNED) = 0 then
    raise ESmbProtocolError.Create('SMB response is not signed');

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    ActualSignature[I]:=AResponse[SMB2_HEADER_SIGNATURE_OFFSET + I];

  SignedBytes:=Copy(AResponse, 0, Length(AResponse));
  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    SignedBytes[SMB2_HEADER_SIGNATURE_OFFSET + I]:=0;

  if FSelectedDialect IN [sdSmb300, sdSmb302, sdSmb311] then
    ExpectedSignature:=FCrypto.AesCmac(SigningKey, SignedBytes)
  else
    ExpectedSignature:=FCrypto.HmacSha256(SigningKey, SignedBytes);

  if Length(ExpectedSignature) < SMB2_SIGNATURE_SIZE then
    raise ESmbProtocolError.Create('SMB signature verification produced a short signature');

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    if ActualSignature[I] <> ExpectedSignature[I] then
      raise ESmbProtocolError.Create(Format(
        'SMB response signature mismatch command=%d status=%s actual=%s expected=%s',
        [Header.Command, SmbStatusName(Header.Status), SmbBytesToHex(ActualSignature, SMB2_SIGNATURE_SIZE), SmbBytesToHex(ExpectedSignature, SMB2_SIGNATURE_SIZE)]
      ));
end;

function TSmbClient.ReceiveResponse(AExpectSigning: Boolean): TBytes;
var
  GrantedCredits: UInt16;
begin
  Result:=FTransport.ReceivePacket;

  if (Length(Result) >= 4) AND (SmbPeekUInt32Le(Result, 0) = SMB2_TRANSFORM_PROTOCOL_ID) then
  begin
    Result:=DecryptResponse(Result);
    AExpectSigning:=False;
  end;

  if AExpectSigning AND (FState >= scsAuthenticated) then
    VerifyResponseSignature(Result);

  GrantedCredits:=Smb2PeekCreditResponse(Result);
  Inc(FAvailableCredits, GrantedCredits);
  if FAvailableCredits > SMB2_MAX_TRACKED_CREDITS then
    FAvailableCredits:=SMB2_MAX_TRACKED_CREDITS;
end;

procedure TSmbClient.AdvanceMessageId(const ARequest: TBytes);
begin
  Inc(FNextMessageId, Smb2PeekCreditCharge(ARequest));
end;

function TSmbClient.MaxReadChunkSizeForCredits: UInt32;
var
  MaxPayload: UInt64;
begin
  if FAvailableCredits = 0 then
    raise ESmbProtocolError.Create('SMB read has no available credits');

  MaxPayload:=UInt64(FAvailableCredits) * 65536;
  if MaxPayload <= 16 then
    raise ESmbProtocolError.Create('SMB read credit window is too small');

  Dec(MaxPayload, 16);
  if MaxPayload > SMB_DEFAULT_READ_CHUNK_SIZE then
    MaxPayload:=SMB_DEFAULT_READ_CHUNK_SIZE;

  Result:=UInt32(MaxPayload);
end;

procedure TSmbClient.Connect(const AHost: string; APort: UInt16);
begin
  RequireTransport;

  Log(sllInfo, Format('connect host=%s port=%d', [AHost, APort]));
  FTransport.Connect(AHost, APort);
  FHost:=AHost;
  FState:=scsTcpConnected;
end;

procedure TSmbClient.SendTreeDisconnect;
var
  Request: TBytes;
  ResponseBytes: TBytes;
begin
  if (FState < scsTreeConnected) OR (FTree.TreeId = 0) then
    Exit;

  Request:=Smb2BuildTreeDisconnectRequest(FNextMessageId, FSessionId, FTree.TreeId);
  SendRequest(Request, True);
  ResponseBytes:=ReceiveResponse(True);
  Smb2ParseTreeDisconnectResponse(ResponseBytes, FNextMessageId);
  Log(sllInfo, Format('tree_disconnect tree_id=%.8x', [FTree.TreeId]));
  AdvanceMessageId(Request);

  FTree.TreeId:=0;
  FTree.ShareName:='';
  FState:=scsAuthenticated;
end;

procedure TSmbClient.SendLogoff;
var
  Request: TBytes;
  ResponseBytes: TBytes;
begin
  if (FState < scsAuthenticated) OR (FSessionId = 0) then
    Exit;

  Request:=Smb2BuildLogoffRequest(FNextMessageId, FSessionId);
  SendRequest(Request, True);
  ResponseBytes:=ReceiveResponse(True);
  Smb2ParseLogoffResponse(ResponseBytes, FNextMessageId);
  Log(sllInfo, Format('logoff session_id=%.16x', [FSessionId]));
  AdvanceMessageId(Request);

  FSessionId:=0;
  FState:=scsTcpConnected;
end;

procedure TSmbClient.CloseShare;
begin
  RequireTransport;
  SendTreeDisconnect;
end;

procedure TSmbClient.Disconnect;
begin
  if Assigned(FTransport) AND FTransport.Connected then
  begin
    try
      SendTreeDisconnect;
      SendLogoff;
    except
      on ESmbError do
      begin
      end;
    end;
  end;

  if Assigned(FTransport) AND FTransport.Connected then
    FTransport.Disconnect;

  FState:=scsDisconnected;
  FSelectedDialect:=sdUnknown;
  FSecurityBuffer:=nil;
  FSessionKey:=nil;
  FSigningKey:=nil;
  FEncryptionKey:=nil;
  FDecryptionKey:=nil;
  FEncryptionAlgorithm:=SMB2_ENCRYPTION_AES128_CCM;
  FPreauthIntegrityHash:=nil;
  FSigningRequired:=False;
  FEncryptionRequired:=False;
  FLastSessionSetupToken:=nil;
  FSessionId:=0;
  FAvailableCredits:=1;
  FTree.TreeId:=0;
  FTree.ShareName:='';
end;

procedure TSmbClient.Negotiate;
var
  Request: TBytes;
  Dialects: TSmbDialectArray;
  ResponseBytes: TBytes;
  Response: TSmbNegotiateResponse;
begin
  RequireTransport;

  if FState < scsTcpConnected then
    raise ESmbProtocolError.Create('SMB transport is not connected');

  Dialects:=BuildNegotiationDialects;
  Log(sllDebug, Format('negotiate request protocols=%s dialects=%s', [SmbDialectRangeText(FMinProtocol, FMaxProtocol), SmbDialectListText(Dialects)]));
  Request:=Smb2BuildNegotiateRequest(FNextMessageId, Dialects, FClientGuid);
  SendRequest(Request, False);
  ResponseBytes:=ReceiveResponse(False);
  Response:=Smb2ParseNegotiateResponse(ResponseBytes, FNextMessageId);

  FSelectedDialect:=Response.Dialect;
  if FSelectedDialect = sdUnknown then
    raise ESmbProtocolError.Create(Format(
      'SMB server selected unsupported dialect $%s for requested protocol range %s',
      [IntToHex(Response.DialectRevision, 4), SmbDialectRangeText(FMinProtocol, FMaxProtocol)]
    ));

  if (SmbDialectToRevision(FSelectedDialect) < SmbDialectToRevision(FMinProtocol)) OR
    (SmbDialectToRevision(FSelectedDialect) > SmbDialectToRevision(FMaxProtocol)) then
    raise ESmbProtocolError.Create(Format(
      'SMB server selected %s outside requested protocol range %s',
      [SmbDialectName(FSelectedDialect), SmbDialectRangeText(FMinProtocol, FMaxProtocol)]
    ));

  if FSelectedDialect = sdSmb311 then
  begin
    if Response.PreauthHashAlgorithm <> SMB2_PREAUTH_INTEGRITY_SHA512 then
      raise ESmbProtocolError.Create('SMB 3.1.1 server did not select SHA-512 preauth integrity');
    if (Response.SigningAlgorithm <> 0) AND (Response.SigningAlgorithm <> SMB2_SIGNING_AES_CMAC) then
      raise ESmbProtocolError.Create('SMB 3.1.1 server selected an unsupported signing algorithm');
    if (Response.CipherId <> 0) AND NOT (Response.CipherId IN [SMB2_ENCRYPTION_AES128_CCM, SMB2_ENCRYPTION_AES128_GCM]) then
      raise ESmbProtocolError.Create('SMB 3.1.1 server selected an unsupported encryption cipher');
    if Response.CipherId <> 0 then
      FEncryptionAlgorithm:=Response.CipherId;

    ResetPreauthIntegrityHash;
    UpdatePreauthIntegrityHash(Request);
    UpdatePreauthIntegrityHash(ResponseBytes);
  end;
  FMaxTransactSize:=Response.MaxTransactSize;
  FMaxReadSize:=Response.MaxReadSize;
  FMaxWriteSize:=Response.MaxWriteSize;
  FServerGuid:=Response.ServerGuid;
  FSecurityBuffer:=Response.SecurityBuffer;
  FSigningRequired:=(Response.SecurityMode AND SMB2_NEGOTIATE_SIGNING_REQUIRED) <> 0;
  Log(sllInfo, Format('negotiate dialect=%s max_read=%d signing_required=%s cipher=%s', [SmbDialectName(FSelectedDialect), FMaxReadSize, BoolToStr(FSigningRequired, True), SmbEncryptionCipherName(FEncryptionAlgorithm)]));
  AdvanceMessageId(Request);
  FState:=scsNegotiated;
end;

function TSmbClient.BeginSessionSetup: TBytes;
var
  NtlmToken: TBytes;
  SpnegoToken: TBytes;
  Request: TBytes;
  ResponseBytes: TBytes;
  Response: TSmbSessionSetupResponse;
begin
  Result:=nil;

  RequireTransport;

  if FState < scsNegotiated then
    raise ESmbProtocolError.Create('SMB session setup requires a negotiated connection');

  NtlmToken:=NtlmBuildNegotiate;
  SpnegoToken:=SpnegoWrapNtlmNegTokenInit(NtlmToken);
  Request:=Smb2BuildSessionSetupRequest(FNextMessageId, 0, SpnegoToken);
  SendRequest(Request, False);
  UpdatePreauthIntegrityHash(Request);
  ResponseBytes:=ReceiveResponse(False);
  UpdatePreauthIntegrityHash(ResponseBytes);
  Response:=Smb2ParseSessionSetupResponse(ResponseBytes, FNextMessageId);

  FSessionId:=Response.SessionId;
  FSecurityBuffer:=Response.SecurityBuffer;
  FLastSessionSetupToken:=SpnegoExtractNtlmToken(Response.SecurityBuffer);
  Log(sllDebug, Format('session_setup begin status=%.8x session_id=%.16x', [Response.Status, FSessionId]));
  AdvanceMessageId(Request);

  if Response.Status = STATUS_MORE_PROCESSING_REQUIRED then
    Result:=FLastSessionSetupToken
  else
  if Response.Status = STATUS_SUCCESS then
    FState:=scsAuthenticated;
end;

procedure TSmbClient.CompleteSessionSetup(const ANtlmAuthenticateToken: TBytes);
var
  SpnegoToken: TBytes;
  Request: TBytes;
  ResponseBytes: TBytes;
  Response: TSmbSessionSetupResponse;
begin
  RequireTransport;

  if FSessionId = 0 then
    raise ESmbProtocolError.Create('SMB session setup has no pending session id');

  SpnegoToken:=SpnegoWrapNtlmNegTokenResp(ANtlmAuthenticateToken);
  Request:=Smb2BuildSessionSetupRequest(FNextMessageId, FSessionId, SpnegoToken);
  SendRequest(Request, False);
  UpdatePreauthIntegrityHash(Request);
  ResponseBytes:=ReceiveResponse(False);
  Response:=Smb2ParseSessionSetupResponse(ResponseBytes, FNextMessageId);

  FSessionId:=Response.SessionId;
  FSecurityBuffer:=Response.SecurityBuffer;
  Log(sllInfo, Format('session_setup complete status=%.8x session_id=%.16x', [Response.Status, FSessionId]));
  AdvanceMessageId(Request);

  if Response.Status = STATUS_SUCCESS then
  begin
    if FSelectedDialect IN [sdSmb300, sdSmb302, sdSmb311] then
    begin
      FSigningKey:=BuildSmb3SigningKey(FSessionKey);
      BuildSmb3EncryptionKeys;
    end
    else
      FSigningKey:=Copy(FSessionKey, 0, Length(FSessionKey));
    UpdatePreauthIntegrityHash(ResponseBytes);
    FEncryptionRequired:=(Response.SessionFlags AND SMB2_SESSION_FLAG_ENCRYPT_DATA) <> 0;
    if (FSelectedDialect = sdSmb311) AND
      ((Response.SessionFlags AND (SMB2_SESSION_FLAG_IS_GUEST OR SMB2_SESSION_FLAG_IS_NULL)) = 0) then
      FSigningRequired:=True;
    FState:=scsAuthenticated;
  end;
end;

procedure TSmbClient.Login(const ADomain, AUsername, APassword: string);
var
  ChallengeToken: TBytes;
  Challenge: TNtlmChallenge;
  Auth: TNtlmV2Authenticate;
begin
  RequireCrypto;

  try
    ChallengeToken:=BeginSessionSetup;
    Challenge:=NtlmParseChallenge(ChallengeToken);
    Auth:=NtlmBuildV2Authenticate(
      FCrypto,
      Challenge,
      ADomain,
      AUsername,
      APassword,
      'PasSMB',
      FCrypto.RandomBytes(8),
      CurrentNtlmTimestamp
    );
    FSessionKey:=Copy(Auth.ExportedSessionKey, 0, Length(Auth.ExportedSessionKey));
    CompleteSessionSetup(Auth.AuthenticateMessage);
  except
    on E: ESmbStatusError do
      raise ESmbAuthError.Create(E.Status, Format('SMB login failed for user "%s": %s', [AUsername, E.Message]));
  end;
end;

procedure TSmbClient.LoginGuest;
var
  ChallengeToken: TBytes;
  Challenge: TNtlmChallenge;
  Auth: TNtlmV2Authenticate;
begin
  RequireCrypto;

  if FState < scsNegotiated then
    raise ESmbProtocolError.Create('SMB guest login requires a negotiated connection');

  try
    ChallengeToken:=BeginSessionSetup;
    Challenge:=NtlmParseChallenge(ChallengeToken);
    Auth:=NtlmBuildV2Authenticate(
      FCrypto,
      Challenge,
      '',
      '',
      '',
      'PasSMB',
      FCrypto.RandomBytes(8),
      CurrentNtlmTimestamp
    );
  FSessionKey:=Copy(Auth.ExportedSessionKey, 0, Length(Auth.ExportedSessionKey));
    CompleteSessionSetup(Auth.AuthenticateMessage);
  except
    on E: ESmbStatusError do
      raise ESmbAuthError.Create(E.Status, 'SMB guest login failed: ' + E.Message);
  end;
end;

procedure TSmbClient.OpenShare(const AShareName: string);
var
  Request: TBytes;
  ResponseBytes: TBytes;
  Response: TSmbTreeConnectResponse;
begin
  RequireTransport;

  if FState < scsAuthenticated then
    raise ESmbProtocolError.Create('SMB tree connect requires an authenticated session');

  try
    Request:=Smb2BuildTreeConnectRequest(FNextMessageId, FSessionId, BuildSmbSharePath(FHost, AShareName));
    SendRequest(Request, True);
    ResponseBytes:=ReceiveResponse(True);
    Response:=Smb2ParseTreeConnectResponse(ResponseBytes, FNextMessageId);
  except
    on E: ESmbStatusError do
      raise ESmbStatusError.Create(E.Status, Format('SMB tree connect failed for share "%s": %s', [AShareName, E.Message]));
  end;

  FTree.TreeId:=Response.TreeId;
  FTree.ShareName:=AShareName;
  if (Response.ShareFlags AND SMB2_SHAREFLAG_ENCRYPT_DATA) <> 0 then
    FEncryptionRequired:=True;
  Log(sllInfo, Format('tree_connect share=%s tree_id=%.8x', [AShareName, FTree.TreeId]));
  AdvanceMessageId(Request);
  FState:=scsTreeConnected;
end;

function TSmbClient.OpenFileForRead(const APath: string): TSmbFileId;
var
  Request: TBytes;
  ResponseBytes: TBytes;
  Response: TSmbCreateResponse;
  WirePath: string;
begin
  FillChar(Result, SizeOf(Result), 0);
  RequireTransport;

  if FState < scsTreeConnected then
    raise ESmbProtocolError.Create('SMB file open requires a connected tree');

  WirePath:=NormalizeSmbPath(APath);
  if Copy(WirePath, 1, 1) = '\' then
    Delete(WirePath, 1, 1);

  Request:=Smb2BuildCreateRequest(
    FNextMessageId,
    FSessionId,
    FTree.TreeId,
    WirePath,
    FILE_READ_DATA OR FILE_READ_ATTRIBUTES OR SYNCHRONIZE,
    FILE_NON_DIRECTORY_FILE
  );
  Log(sllTrace, Format('create file request path=%s message_id=%d', [WirePath, FNextMessageId]));
  SendRequest(Request, True);
  ResponseBytes:=ReceiveResponse(True);
  try
    try
      Response:=Smb2ParseCreateResponse(ResponseBytes, FNextMessageId);
      Log(sllDebug, Format('create file path=%s size=%d', [WirePath, Response.EndOfFile]));
    except
      on E: ESmbStatusError do
        raise ESmbStatusError.Create(E.Status, Format('SMB file open failed for "%s": %s', [APath, E.Message]));
    end;
  finally
    AdvanceMessageId(Request);
  end;
  Result:=Response.FileId;
end;

function TSmbClient.OpenDirectory(const APath: string): TSmbFileId;
var
  Request: TBytes;
  ResponseBytes: TBytes;
  Response: TSmbCreateResponse;
  NormalizedPath: string;
begin
  FillChar(Result, SizeOf(Result), 0);
  RequireTransport;

  if FState < scsTreeConnected then
    raise ESmbProtocolError.Create('SMB directory open requires a connected tree');

  NormalizedPath:=NormalizeSmbPath(APath);
  if Copy(NormalizedPath, 1, 1) = '\' then
    Delete(NormalizedPath, 1, 1);

  Request:=Smb2BuildCreateRequest(
    FNextMessageId,
    FSessionId,
    FTree.TreeId,
    NormalizedPath,
    FILE_LIST_DIRECTORY OR FILE_READ_ATTRIBUTES OR SYNCHRONIZE,
    FILE_DIRECTORY_FILE OR FILE_SYNCHRONOUS_IO_NONALERT
  );
  Log(sllTrace, Format('create directory request path=%s message_id=%d', [NormalizedPath, FNextMessageId]));
  SendRequest(Request, True);
  ResponseBytes:=ReceiveResponse(True);
  try
    try
      Response:=Smb2ParseCreateResponse(ResponseBytes, FNextMessageId);
      Log(sllDebug, Format('create directory path=%s', [NormalizedPath]));
    except
      on E: ESmbStatusError do
        raise ESmbStatusError.Create(E.Status, Format('SMB directory open failed for "%s": %s', [APath, E.Message]));
    end;
  finally
    AdvanceMessageId(Request);
  end;
  Result:=Response.FileId;
end;

function TSmbClient.QueryFileInfo(const AFileId: TSmbFileId): TSmbFileInfo;
var
  Request: TBytes;
  ResponseBytes: TBytes;
begin
  FillChar(Result, SizeOf(Result), 0);
  RequireTransport;

  if FState < scsTreeConnected then
    raise ESmbProtocolError.Create('SMB query info requires a connected tree');

  Request:=Smb2BuildQueryFileStandardInfoRequest(FNextMessageId, FSessionId, FTree.TreeId, AFileId);
  SendRequest(Request, True);
  ResponseBytes:=ReceiveResponse(True);
  try
    try
      Result:=Smb2ParseQueryFileStandardInfoResponse(ResponseBytes, FNextMessageId);
      Log(sllTrace, Format('query_info size=%d allocation=%d', [Result.Size, Result.AllocationSize]));
    except
      on E: ESmbStatusError do
        raise ESmbStatusError.Create(E.Status, Format('SMB query info failed for file id %.16x:%.16x: %s', [AFileId.Persistent, AFileId.Volatile, E.Message]));
    end;
  finally
    AdvanceMessageId(Request);
  end;
end;

function TSmbClient.GetFileInfo(const APath: string): TSmbFileInfo;
var
  FileId: TSmbFileId;
begin
  FillChar(Result, SizeOf(Result), 0);

  FileId:=OpenFileForRead(APath);
  try
    Result:=QueryFileInfo(FileId);
  finally
    CloseFile(FileId);
  end;
end;

function TSmbClient.FileExists(const APath: string): Boolean;
var
  FileId: TSmbFileId;
begin
  Result:=False;

  try
    FileId:=OpenFileForRead(APath);
  except
    on E: ESmbStatusError do
    begin
      if IsNotFoundStatus(E.Status) then
        Exit;

      raise;
    end;
  end;

  try
    Result:=True;
  finally
    CloseFile(FileId);
  end;
end;

function TSmbClient.DirectoryExists(const APath: string): Boolean;
var
  DirectoryId: TSmbFileId;
begin
  Result:=False;

  try
    DirectoryId:=OpenDirectory(APath);
  except
    on E: ESmbStatusError do
    begin
      if IsNotFoundStatus(E.Status) then
        Exit;

      raise;
    end;
  end;

  try
    Result:=True;
  finally
    CloseFile(DirectoryId);
  end;
end;

function TSmbClient.ReadFileRangeBytes(const AFileId: TSmbFileId; AOffset: UInt64; ACount: UInt32): TBytes;
var
  Request: TBytes;
  ResponseBytes: TBytes;
  Chunk: TBytes;
  ChunkSize: UInt32;
  Remaining: UInt32;
  CurrentOffset: UInt64;
  OldLength: Integer;
begin
  Result:=nil;
  RequireTransport;

  if FState < scsTreeConnected then
    raise ESmbProtocolError.Create('SMB read requires a connected tree');

  Remaining:=ACount;
  CurrentOffset:=AOffset;

  while Remaining > 0 do
  begin
    ChunkSize:=Remaining;
    if (FMaxReadSize > 0) AND (ChunkSize > FMaxReadSize) then
      ChunkSize:=FMaxReadSize;
    if ChunkSize > MaxReadChunkSizeForCredits then
      ChunkSize:=MaxReadChunkSizeForCredits;

    Request:=Smb2BuildReadRequest(FNextMessageId, FSessionId, FTree.TreeId, AFileId, CurrentOffset, ChunkSize);
    SendRequest(Request, True);
    ResponseBytes:=ReceiveResponse(True);
    try
      try
        Chunk:=Smb2ParseReadResponse(ResponseBytes, FNextMessageId);
        Log(sllTrace, Format('read offset=%d requested=%d received=%d', [CurrentOffset, ChunkSize, Length(Chunk)]));
        NotifyReadProgress(AFileId, CurrentOffset, ChunkSize, UInt32(Length(Chunk)), UInt64(ACount - Remaining) + UInt64(Length(Chunk)), ACount);
      except
        on E: ESmbStatusError do
          raise ESmbStatusError.Create(E.Status, Format('SMB read failed for file id %.16x:%.16x offset=%d length=%d: %s', [AFileId.Persistent, AFileId.Volatile, CurrentOffset, ChunkSize, E.Message]));
      end;
    finally
      AdvanceMessageId(Request);
    end;

    if Length(Chunk) = 0 then
      Break;

    OldLength:=Length(Result);
    SetLength(Result, OldLength + Length(Chunk));
    Move(Chunk[0], Result[OldLength], Length(Chunk));
    Inc(CurrentOffset, UInt64(Length(Chunk)));
    Dec(Remaining, UInt32(Length(Chunk)));

    if UInt32(Length(Chunk)) < ChunkSize then
      Break;
  end;
end;

procedure TSmbClient.CloseFile(const AFileId: TSmbFileId);
var
  Request: TBytes;
  ResponseBytes: TBytes;
begin
  RequireTransport;

  if FState < scsTreeConnected then
    raise ESmbProtocolError.Create('SMB close requires a connected tree');

  Request:=Smb2BuildCloseRequest(FNextMessageId, FSessionId, FTree.TreeId, AFileId);
  SendRequest(Request, True);
  ResponseBytes:=ReceiveResponse(True);
  try
    try
      Smb2ParseCloseResponse(ResponseBytes, FNextMessageId);
      Log(sllDebug, 'close file');
    except
      on E: ESmbStatusError do
        raise ESmbStatusError.Create(E.Status, Format('SMB close failed for file id %.16x:%.16x: %s', [AFileId.Persistent, AFileId.Volatile, E.Message]));
    end;
  finally
    AdvanceMessageId(Request);
  end;
end;

function TSmbClient.ListDirectory(const APath: string): TSmbDirectoryEntries;
var
  DirectoryId: TSmbFileId;
  Request: TBytes;
  ResponseBytes: TBytes;
  Response: TSmbQueryDirectoryResponse;
  Entry: TSmbDirectoryEntry;
  I: Integer;
begin
  Result:=nil;

  DirectoryId:=OpenDirectory(APath);
  try
    repeat
      Request:=Smb2BuildQueryDirectoryRequest(FNextMessageId, FSessionId, FTree.TreeId, DirectoryId, '*', Length(Result) = 0, 65536);
      Log(sllTrace, Format('query_directory request path=%s message_id=%d', [APath, FNextMessageId]));
      SendRequest(Request, True);
      ResponseBytes:=ReceiveResponse(True);
      Response:=Smb2ParseQueryDirectoryResponse(ResponseBytes, FNextMessageId);
      Log(sllTrace, Format('query_directory path=%s entries=%d no_more=%s', [APath, Length(Response.Entries), BoolToStr(Response.NoMoreFiles, True)]));
      AdvanceMessageId(Request);

      for I:=0 to Length(Response.Entries) - 1 do
      begin
        Entry:=Response.Entries[I];
        SetLength(Result, Length(Result) + 1);
        Result[Length(Result) - 1]:=Entry;
      end;
    until Response.NoMoreFiles OR (Length(Response.Entries) = 0);
  finally
    CloseFile(DirectoryId);
  end;
end;

function TSmbClient.OpenRead(const APath: string): TStream;
begin
  Result:=TSmbFileStream.Create(Self, APath);
end;

function TSmbClient.OpenBufferedRead(const APath: string; ABufferSize: Integer): TStream;
var
  BaseStream: TSmbFileStream;
begin
  BaseStream:=TSmbFileStream.Create(Self, APath);
  try
    Result:=TSmbBufferedFileStream.Create(BaseStream, ABufferSize, True);
    BaseStream:=nil;
  finally
    BaseStream.Free;
  end;
end;

end.
