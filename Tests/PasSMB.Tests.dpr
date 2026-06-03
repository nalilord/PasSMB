program PasSMB.Tests;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

{$APPTYPE CONSOLE}

uses
  Classes,
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Client,
  PasSMB.Exceptions,
  PasSMB.Messages.Close,
  PasSMB.Messages.Create,
  PasSMB.Messages.Logoff,
  PasSMB.Packet,
  PasSMB.Path,
  PasSMB.Messages.QueryDirectory,
  PasSMB.Messages.QueryInfo,
  PasSMB.Messages.Read,
  PasSMB.Security.Crypto,
  PasSMB.Security.NTLM,
  PasSMB.Security.SPNEGO,
  PasSMB.Streams.BufferedFileStream,
  PasSMB.Streams.FileStream,
  PasSMB.Status,
  PasSMB.Transport,
  PasSMB.Types,
  PasSMB.Messages.Negotiate,
  PasSMB.Messages.SessionSetup,
  PasSMB.Messages.TreeConnect,
  PasSMB.Messages.TreeDisconnect;

type
  TPacketArray = array of TBytes;

  TFakeTransport = class(TInterfacedObject, ISmbTransport)
  private
    FConnected: Boolean;
    FSentPacket: TBytes;
    FReceivePackets: TPacketArray;
    FReceiveIndex: Integer;
  public
    constructor Create(const AReceivePacket: TBytes);
    constructor CreateQueue(const AReceivePackets: array of TBytes);

    procedure Connect(const AHost: string; APort: UInt16);
    procedure Disconnect;
    procedure SendPacket(const AData: TBytes);
    function ReceivePacket: TBytes;
    function Connected: Boolean;

    property SentPacket: TBytes read FSentPacket;
  end;

  TSigningTestCryptoProvider = class(TInterfacedObject, ISmbCryptoProvider)
  private
    FInner: ISmbCryptoProvider;
  public
    constructor Create;

    function Md4(const AData: TBytes): TBytes;
    function Md5(const AData: TBytes): TBytes;
    function Sha512(const AData: TBytes): TBytes;
    function HmacMd5(const AKey, AData: TBytes): TBytes;
    function HmacSha256(const AKey, AData: TBytes): TBytes;
    function AesCmac(const AKey, AData: TBytes): TBytes;
    function Aes128CcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
    function Aes128CcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
    function Aes128GcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
    function Aes128GcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
    function RandomBytes(ACount: Integer): TBytes;
  end;

  TTransformTestCryptoProvider = class(TInterfacedObject, ISmbCryptoProvider)
  private
    FInner: ISmbCryptoProvider;
    FCcmEncryptCalls: Integer;
    FCcmDecryptCalls: Integer;
    FGcmEncryptCalls: Integer;
    FGcmDecryptCalls: Integer;
    FLastNonceLength: Integer;
  public
    constructor Create;

    function Md4(const AData: TBytes): TBytes;
    function Md5(const AData: TBytes): TBytes;
    function Sha512(const AData: TBytes): TBytes;
    function HmacMd5(const AKey, AData: TBytes): TBytes;
    function HmacSha256(const AKey, AData: TBytes): TBytes;
    function AesCmac(const AKey, AData: TBytes): TBytes;
    function Aes128CcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
    function Aes128CcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
    function Aes128GcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
    function Aes128GcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
    function RandomBytes(ACount: Integer): TBytes;

    property CcmEncryptCalls: Integer read FCcmEncryptCalls;
    property CcmDecryptCalls: Integer read FCcmDecryptCalls;
    property GcmEncryptCalls: Integer read FGcmEncryptCalls;
    property GcmDecryptCalls: Integer read FGcmDecryptCalls;
    property LastNonceLength: Integer read FLastNonceLength;
  end;

  TReadProgressRecorder = class
  private
    FCallCount: Integer;
    FLastOffset: UInt64;
    FLastRequested: UInt32;
    FLastReceived: UInt32;
    FLastTotalReceived: UInt64;
    FLastTotalRequested: UInt64;
  public
    procedure HandleReadProgress(
      ASender: TObject;
      const AFileId: TSmbFileId;
      AOffset: UInt64;
      ARequested: UInt32;
      AReceived: UInt32;
      ATotalReceived: UInt64;
      ATotalRequested: UInt64
    );

    property CallCount: Integer read FCallCount;
    property LastOffset: UInt64 read FLastOffset;
    property LastRequested: UInt32 read FLastRequested;
    property LastReceived: UInt32 read FLastReceived;
    property LastTotalReceived: UInt64 read FLastTotalReceived;
    property LastTotalRequested: UInt64 read FLastTotalRequested;
  end;

constructor TFakeTransport.Create(const AReceivePacket: TBytes);
begin
  inherited Create;

  FConnected:=False;
  FSentPacket:=nil;
  FReceiveIndex:=0;
  SetLength(FReceivePackets, 1);
  FReceivePackets[0]:=Copy(AReceivePacket, 0, Length(AReceivePacket));
end;

constructor TFakeTransport.CreateQueue(const AReceivePackets: array of TBytes);
var
  I: Integer;
begin
  inherited Create;

  FConnected:=False;
  FSentPacket:=nil;
  FReceiveIndex:=0;
  SetLength(FReceivePackets, Length(AReceivePackets));

  for I:=0 to Length(AReceivePackets) - 1 do
    FReceivePackets[I]:=Copy(AReceivePackets[I], 0, Length(AReceivePackets[I]));
end;

procedure TFakeTransport.Connect(const AHost: string; APort: UInt16);
begin
  if AHost = '' then
    raise ESmbTransportError.Create('Fake host is empty');

  if APort = 0 then
    raise ESmbTransportError.Create('Fake port is zero');

  FConnected:=True;
end;

procedure TFakeTransport.Disconnect;
begin
  FConnected:=False;
end;

procedure TFakeTransport.SendPacket(const AData: TBytes);
begin
  FSentPacket:=Copy(AData, 0, Length(AData));
end;

function TFakeTransport.ReceivePacket: TBytes;
begin
  Result:=nil;

  if FReceiveIndex >= Length(FReceivePackets) then
    raise ESmbTransportError.Create('Fake transport has no packet to receive');

  Result:=Copy(FReceivePackets[FReceiveIndex], 0, Length(FReceivePackets[FReceiveIndex]));
  Inc(FReceiveIndex);
end;

function TFakeTransport.Connected: Boolean;
begin
  Result:=FConnected;
end;

constructor TSigningTestCryptoProvider.Create;
begin
  inherited Create;

  FInner:=TPureSmbCryptoProvider.Create;
end;

function TSigningTestCryptoProvider.Md4(const AData: TBytes): TBytes;
begin
  Result:=FInner.Md4(AData);
end;

function TSigningTestCryptoProvider.Md5(const AData: TBytes): TBytes;
begin
  Result:=FInner.Md5(AData);
end;

function TSigningTestCryptoProvider.Sha512(const AData: TBytes): TBytes;
begin
  Result:=FInner.Sha512(AData);
end;

function TSigningTestCryptoProvider.HmacMd5(const AKey, AData: TBytes): TBytes;
begin
  Result:=FInner.HmacMd5(AKey, AData);
end;

function TSigningTestCryptoProvider.HmacSha256(const AKey, AData: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, 32);

  for I:=0 to Length(Result) - 1 do
    Result[I]:=Byte($A0 + I);
end;

function TSigningTestCryptoProvider.AesCmac(const AKey, AData: TBytes): TBytes;
begin
  Result:=FInner.AesCmac(AKey, AData);
end;

function TSigningTestCryptoProvider.Aes128CcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
begin
  Result:=FInner.Aes128CcmEncrypt(AKey, ANonce, AAssociatedData, APlainText, ATagSize);
end;

function TSigningTestCryptoProvider.Aes128CcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
begin
  Result:=FInner.Aes128CcmDecrypt(AKey, ANonce, AAssociatedData, ACipherText, ATag);
end;

function TSigningTestCryptoProvider.Aes128GcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
begin
  Result:=FInner.Aes128GcmEncrypt(AKey, ANonce, AAssociatedData, APlainText, ATagSize);
end;

function TSigningTestCryptoProvider.Aes128GcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
begin
  Result:=FInner.Aes128GcmDecrypt(AKey, ANonce, AAssociatedData, ACipherText, ATag);
end;

function TSigningTestCryptoProvider.RandomBytes(ACount: Integer): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, ACount);

  for I:=0 to ACount - 1 do
    Result[I]:=Byte($10 + I);
end;

constructor TTransformTestCryptoProvider.Create;
begin
  inherited Create;

  FInner:=TPureSmbCryptoProvider.Create;
end;

function TTransformTestCryptoProvider.Md4(const AData: TBytes): TBytes;
begin
  Result:=FInner.Md4(AData);
end;

function TTransformTestCryptoProvider.Md5(const AData: TBytes): TBytes;
begin
  Result:=FInner.Md5(AData);
end;

function TTransformTestCryptoProvider.Sha512(const AData: TBytes): TBytes;
begin
  Result:=FInner.Sha512(AData);
end;

function TTransformTestCryptoProvider.HmacMd5(const AKey, AData: TBytes): TBytes;
begin
  Result:=FInner.HmacMd5(AKey, AData);
end;

function TTransformTestCryptoProvider.HmacSha256(const AKey, AData: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, 32);

  for I:=0 to Length(Result) - 1 do
    Result[I]:=Byte($A0 + I);
end;

function TTransformTestCryptoProvider.AesCmac(const AKey, AData: TBytes): TBytes;
begin
  Result:=FInner.AesCmac(AKey, AData);
end;

function TTransformTestCryptoProvider.Aes128CcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
var
  I: Integer;
begin
  Inc(FCcmEncryptCalls);
  FLastNonceLength:=Length(ANonce);
  Result:=nil;
  SetLength(Result, Length(APlainText) + 16);
  for I:=0 to Length(APlainText) - 1 do
    Result[I]:=APlainText[I];
  for I:=0 to 15 do
    Result[Length(APlainText) + I]:=Byte($C0 + I);
end;

function TTransformTestCryptoProvider.Aes128CcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
begin
  Inc(FCcmDecryptCalls);
  FLastNonceLength:=Length(ANonce);
  Result:=Copy(ACipherText, 0, Length(ACipherText));
end;

function TTransformTestCryptoProvider.Aes128GcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
var
  I: Integer;
begin
  Inc(FGcmEncryptCalls);
  FLastNonceLength:=Length(ANonce);
  Result:=nil;
  SetLength(Result, Length(APlainText) + 16);
  for I:=0 to Length(APlainText) - 1 do
    Result[I]:=APlainText[I];
  for I:=0 to 15 do
    Result[Length(APlainText) + I]:=Byte($D0 + I);
end;

function TTransformTestCryptoProvider.Aes128GcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
begin
  Inc(FGcmDecryptCalls);
  FLastNonceLength:=Length(ANonce);
  Result:=Copy(ACipherText, 0, Length(ACipherText));
end;

function TTransformTestCryptoProvider.RandomBytes(ACount: Integer): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, ACount);

  for I:=0 to ACount - 1 do
    Result[I]:=Byte($10 + I);
end;

procedure TReadProgressRecorder.HandleReadProgress(
  ASender: TObject;
  const AFileId: TSmbFileId;
  AOffset: UInt64;
  ARequested: UInt32;
  AReceived: UInt32;
  ATotalReceived: UInt64;
  ATotalRequested: UInt64
);
begin
  Inc(FCallCount);
  FLastOffset:=AOffset;
  FLastRequested:=ARequested;
  FLastReceived:=AReceived;
  FLastTotalReceived:=ATotalReceived;
  FLastTotalRequested:=ATotalRequested;
end;

procedure Fail(const AMessage: string);
begin
  raise Exception.Create(AMessage);
end;

procedure AssertTrue(ACondition: Boolean; const AMessage: string);
begin
  if NOT ACondition then
    Fail(AMessage);
end;

procedure AssertEqualsInt(AExpected, AActual: Int64; const AMessage: string);
begin
  if AExpected <> AActual then
    Fail(Format('%s Expected %d, got %d.', [AMessage, AExpected, AActual]));
end;

procedure AssertEqualsUInt64(AExpected, AActual: UInt64; const AMessage: string);
begin
  if AExpected <> AActual then
    Fail(Format('%s Expected %.16x, got %.16x.', [AMessage, AExpected, AActual]));
end;

procedure AssertEqualsString(const AExpected, AActual, AMessage: string);
begin
  if AExpected <> AActual then
    Fail(Format('%s Expected "%s", got "%s".', [AMessage, AExpected, AActual]));
end;

procedure AssertBytesEqual(const AExpected, AActual: TBytes; const AMessage: string);
var
  I: Integer;
begin
  AssertEqualsInt(Length(AExpected), Length(AActual), AMessage + ' Length mismatch.');

  for I:=0 to Length(AExpected) - 1 do
    if AExpected[I] <> AActual[I] then
      Fail(Format('%s Byte %d expected %.2x, got %.2x.', [AMessage, I, AExpected[I], AActual[I]]));
end;

function Bytes(const AValues: array of Byte): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AValues));

  for I:=0 to Length(AValues) - 1 do
    Result[I]:=AValues[I];
end;

function RepeatedBytes(ACount: Integer; AValue: Byte): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, ACount);

  for I:=0 to ACount - 1 do
    Result[I]:=AValue;
end;

function AsciiBytes(const AValue: AnsiString): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AValue));

  for I:=1 to Length(AValue) do
    Result[I - 1]:=Byte(AValue[I]);
end;

function HexToBytes(const AValue: string): TBytes;
var
  I: Integer;
  ByteText: string;
begin
  Result:=nil;

  if (Length(AValue) MOD 2) <> 0 then
    Fail('Hex string has odd length.');

  SetLength(Result, Length(AValue) DIV 2);

  for I:=0 to Length(Result) - 1 do
  begin
    ByteText:=Copy(AValue, (I * 2) + 1, 2);
    Result[I]:=Byte(StrToInt('$' + ByteText));
  end;
end;

function BytesToHex(const ABytes: TBytes): string;
var
  I: Integer;
begin
  Result:='';

  for I:=0 to Length(ABytes) - 1 do
    Result:=Result + LowerCase(IntToHex(ABytes[I], 2));
end;

function SignatureIsZero(const AHeader: TSmb2Header): Boolean;
var
  I: Integer;
begin
  Result:=True;

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    if AHeader.Signature[I] <> 0 then
      Result:=False;
end;

function SignSyntheticResponseForTest(const AResponse: TBytes; const ACrypto: ISmbCryptoProvider): TBytes;
var
  Signature: TBytes;
  Flags: UInt32;
  I: Integer;
begin
  Result:=Copy(AResponse, 0, Length(AResponse));

  Flags:=UInt32(Result[SMB2_HEADER_FLAGS_OFFSET]) OR
    (UInt32(Result[SMB2_HEADER_FLAGS_OFFSET + 1]) SHL 8) OR
    (UInt32(Result[SMB2_HEADER_FLAGS_OFFSET + 2]) SHL 16) OR
    (UInt32(Result[SMB2_HEADER_FLAGS_OFFSET + 3]) SHL 24);
  Flags:=Flags OR SMB2_FLAGS_SIGNED;
  Result[SMB2_HEADER_FLAGS_OFFSET]:=UInt8(Flags AND $FF);
  Result[SMB2_HEADER_FLAGS_OFFSET + 1]:=UInt8((Flags SHR 8) AND $FF);
  Result[SMB2_HEADER_FLAGS_OFFSET + 2]:=UInt8((Flags SHR 16) AND $FF);
  Result[SMB2_HEADER_FLAGS_OFFSET + 3]:=UInt8((Flags SHR 24) AND $FF);

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    Result[SMB2_HEADER_SIGNATURE_OFFSET + I]:=0;

  Signature:=ACrypto.HmacSha256(Bytes([$01]), Result);

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    Result[SMB2_HEADER_SIGNATURE_OFFSET + I]:=Signature[I];
end;

function SignSyntheticSmb3ResponseForTest(const AResponse: TBytes; const ACrypto: ISmbCryptoProvider): TBytes;
var
  Signature: TBytes;
  SigningKey: TBytes;
  Flags: UInt32;
  I: Integer;
begin
  Result:=Copy(AResponse, 0, Length(AResponse));

  Flags:=UInt32(Result[SMB2_HEADER_FLAGS_OFFSET]) OR
    (UInt32(Result[SMB2_HEADER_FLAGS_OFFSET + 1]) SHL 8) OR
    (UInt32(Result[SMB2_HEADER_FLAGS_OFFSET + 2]) SHL 16) OR
    (UInt32(Result[SMB2_HEADER_FLAGS_OFFSET + 3]) SHL 24);
  Flags:=Flags OR SMB2_FLAGS_SIGNED;
  Result[SMB2_HEADER_FLAGS_OFFSET]:=UInt8(Flags AND $FF);
  Result[SMB2_HEADER_FLAGS_OFFSET + 1]:=UInt8((Flags SHR 8) AND $FF);
  Result[SMB2_HEADER_FLAGS_OFFSET + 2]:=UInt8((Flags SHR 16) AND $FF);
  Result[SMB2_HEADER_FLAGS_OFFSET + 3]:=UInt8((Flags SHR 24) AND $FF);

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    Result[SMB2_HEADER_SIGNATURE_OFFSET + I]:=0;

  SigningKey:=Bytes([$A0, $A1, $A2, $A3, $A4, $A5, $A6, $A7, $A8, $A9, $AA, $AB, $AC, $AD, $AE, $AF]);
  Signature:=ACrypto.AesCmac(SigningKey, Result);

  for I:=0 to SMB2_SIGNATURE_SIZE - 1 do
    Result[SMB2_HEADER_SIGNATURE_OFFSET + I]:=Signature[I];
end;

function GuidBytes: TSmbGuid;
var
  I: Integer;
begin
  FillChar(Result, SizeOf(Result), 0);

  for I:=0 to 15 do
    Result[I]:=Byte(I + 1);
end;

function UnicodePair: string;
begin
  Result:='';
  SetLength(Result, 2);
  Result[1]:=Char($00E4);
  Result[2]:=Char($6D4B);
end;

procedure TestBufferEndianWrite;
var
  Writer: TSmbBufferWriter;
  Actual: TBytes;
begin
  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt8($12);
    Writer.WriteUInt16($3456);
    Writer.WriteUInt32($789ABCDE);
    Writer.WriteUInt64($0123456789ABCDEF);

    Actual:=Writer.ToBytes;
    AssertBytesEqual(
      Bytes([$12, $56, $34, $DE, $BC, $9A, $78, $EF, $CD, $AB, $89, $67, $45, $23, $01]),
      Actual,
      'Endian write failed.'
    );
  finally
    Writer.Free;
  end;
end;

procedure TestBufferEndianRead;
var
  Reader: TSmbBufferReader;
begin
  Reader:=TSmbBufferReader.Create(Bytes([$12, $56, $34, $DE, $BC, $9A, $78, $EF, $CD, $AB, $89, $67, $45, $23, $01]));
  try
    AssertEqualsInt($12, Reader.ReadUInt8, 'UInt8 read failed.');
    AssertEqualsInt($3456, Reader.ReadUInt16, 'UInt16 read failed.');
    AssertEqualsInt($789ABCDE, Reader.ReadUInt32, 'UInt32 read failed.');
    AssertTrue(Reader.ReadUInt64 = UInt64($0123456789ABCDEF), 'UInt64 read failed.');
    AssertEqualsInt(0, Reader.Remaining, 'Reader remaining failed.');
  finally
    Reader.Free;
  end;
end;

procedure TestBufferBytesAndUtf16;
var
  Writer: TSmbBufferWriter;
  Reader: TSmbBufferReader;
  Data: TBytes;
begin
  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(Bytes([$AA, $BB, $CC]));
    Writer.WriteUtf16LeString('Az');
    Writer.WriteUtf16LeString(UnicodePair);
    Data:=Writer.ToBytes;
  finally
    Writer.Free;
  end;

  AssertBytesEqual(Bytes([$AA, $BB, $CC, $41, $00, $7A, $00, $E4, $00, $4B, $6D]), Data, 'UTF-16LE write failed.');

  Reader:=TSmbBufferReader.Create(Data);
  try
    AssertBytesEqual(Bytes([$AA, $BB, $CC]), Reader.ReadBytes(3), 'Byte read failed.');
    AssertEqualsString('Az', Reader.ReadUtf16LeString(4), 'ASCII UTF-16LE read failed.');
    AssertEqualsString(UnicodePair, Reader.ReadUtf16LeString(4), 'Unicode UTF-16LE read failed.');
  finally
    Reader.Free;
  end;
end;

procedure TestBufferBoundsChecking;
var
  Reader: TSmbBufferReader;
  Writer: TSmbBufferWriter;
begin
  Reader:=TSmbBufferReader.Create(Bytes([$01, $02]));
  try
    try
      Reader.ReadUInt32;
      Fail('Out-of-range read did not fail. Expected ESmbBufferError.');
    except
      on ESmbBufferError do
      begin
      end;
    end;
  finally
    Reader.Free;
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt16($1234);
    try
      Writer.PatchUInt32(0, $56789ABC);
      Fail('Out-of-range patch did not fail. Expected ESmbBufferError.');
    except
      on ESmbBufferError do
      begin
      end;
    end;
  finally
    Writer.Free;
  end;
end;

procedure TestPacketHeaderEncodeDecode;
var
  Header: TSmb2Header;
  Reader: TSmbBufferReader;
  Encoded: TBytes;
  Decoded: TSmb2Header;
begin
  Header:=Smb2CreateRequestHeader(SMB2_COMMAND_TREE_CONNECT, 7, $1122334455667788, $AABBCCDD);
  Encoded:=Smb2EncodeHeader(Header);

  AssertEqualsInt(SMB2_HEADER_SIZE, Length(Encoded), 'Header length failed.');
  AssertBytesEqual(Bytes([$FE, $53, $4D, $42, $40, $00, $01, $00]), Copy(Encoded, 0, 8), 'Header prefix failed.');

  Reader:=TSmbBufferReader.Create(Encoded);
  try
    Decoded:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_TREE_CONNECT, Decoded.Command, 'Header command failed.');
    AssertEqualsUInt64(7, Decoded.MessageId, 'Header message id failed.');
    AssertEqualsInt($AABBCCDD, Decoded.TreeId, 'Header tree id failed.');
    AssertEqualsUInt64($1122334455667788, Decoded.SessionId, 'Header session id failed.');
  finally
    Reader.Free;
  end;
end;

procedure TestPacketHeaderRejectsInvalid;
var
  Header: TSmb2Header;
  Encoded: TBytes;
  Reader: TSmbBufferReader;
begin
  Header:=Smb2CreateRequestHeader(SMB2_COMMAND_NEGOTIATE, 0, 0, 0);
  Encoded:=Smb2EncodeHeader(Header);
  Encoded[0]:=0;

  Reader:=TSmbBufferReader.Create(Encoded);
  try
    try
      Smb2ReadHeader(Reader);
      Fail('Invalid protocol id did not fail.');
    except
      on ESmbProtocolError do
      begin
      end;
    end;
  finally
    Reader.Free;
  end;
end;

procedure TestStatusAndDialectHelpers;
begin
  AssertEqualsString('SMB 2.1', SmbDialectName(sdSmb210), 'Dialect name failed.');
  AssertEqualsInt(SMB2_DIALECT_300, SmbDialectToRevision(sdSmb300), 'Dialect revision failed.');
  AssertTrue(SmbRevisionToDialect(SMB2_DIALECT_302) = sdSmb302, 'Revision dialect failed.');
  AssertEqualsString('SMB 2.1..SMB 3.1.1', SmbDialectRangeText(sdSmb210, sdSmb311), 'Dialect range text failed.');
  AssertEqualsString('SMB 2.1, SMB 3.0.2', SmbDialectListText([sdSmb210, sdSmb302]), 'Dialect list text failed.');
  AssertEqualsString('STATUS_NO_MORE_FILES', SmbStatusName(STATUS_NO_MORE_FILES), 'Status name failed.');
  AssertEqualsString(
    'STATUS_ACCESS_DENIED ($C0000022): Access was denied. Check the credentials, share permissions, and filesystem permissions.',
    SmbStatusText(STATUS_ACCESS_DENIED),
    'Status text failed.'
  );
  AssertTrue(SmbStatusSucceeded(STATUS_SUCCESS), 'Status success failed.');
end;

procedure TestDirectTcpFraming;
var
  Prefix: TBytes;
begin
  Prefix:=SmbEncodeDirectTcpPrefix($123456);
  AssertBytesEqual(Bytes([$00, $12, $34, $56]), Prefix, 'Direct TCP prefix encode failed.');
  AssertEqualsInt($123456, SmbDecodeDirectTcpPrefix(Prefix), 'Direct TCP prefix decode failed.');

  try
    SmbDecodeDirectTcpPrefix(Bytes([$01, $00, $00, $00]));
    Fail('Invalid direct TCP reserved byte did not fail.');
  except
    on ESmbTransportError do
    begin
    end;
  end;
end;

procedure TestPathHelpers;
begin
  AssertEqualsString('\Movies\clip.mkv', NormalizeSmbPath('/Movies/clip.mkv'), 'Normalize SMB path failed.');
  AssertEqualsString('\', NormalizeSmbPath(''), 'Normalize root SMB path failed.');
  AssertEqualsString('\\server\media', BuildSmbSharePath('server', '\media\'), 'Build SMB share path failed.');

  try
    NormalizeSmbPath('\\server\share\file.txt');
    Fail('UNC share-relative path did not fail.');
  except
    on ESmbProtocolError do
    begin
    end;
  end;
end;

procedure TestCryptoVectors;
var
  Crypto: ISmbCryptoProvider;
  Key: TBytes;
  Nonce: TBytes;
  AssociatedData: TBytes;
  PlainText: TBytes;
  Encrypted: TBytes;
  CipherText: TBytes;
  Tag: TBytes;
begin
  Crypto:=TPureSmbCryptoProvider.Create;

  AssertEqualsString('31d6cfe0d16ae931b73c59d7e0c089c0', BytesToHex(Crypto.Md4(Bytes([]))), 'MD4 empty vector failed.');
  AssertEqualsString('a448017aaf21d8525fc10ae87aa6729d', BytesToHex(Crypto.Md4(AsciiBytes('abc'))), 'MD4 abc vector failed.');
  AssertEqualsString('d41d8cd98f00b204e9800998ecf8427e', BytesToHex(Crypto.Md5(Bytes([]))), 'MD5 empty vector failed.');
  AssertEqualsString('900150983cd24fb0d6963f7d28e17f72', BytesToHex(Crypto.Md5(AsciiBytes('abc'))), 'MD5 abc vector failed.');
  AssertEqualsString(
    '9294727a3638bb1c13f48ef8158bfc9d',
    BytesToHex(Crypto.HmacMd5(Bytes([$0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B, $0B]), AsciiBytes('Hi There'))),
    'HMAC-MD5 vector failed.'
  );
  AssertEqualsString(
    'b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7',
    BytesToHex(Crypto.HmacSha256(HexToBytes('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'), AsciiBytes('Hi There'))),
    'HMAC-SHA256 vector failed.'
  );
  AssertEqualsString(
    'cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e',
    BytesToHex(Crypto.Sha512(Bytes([]))),
    'SHA-512 empty vector failed.'
  );
  AssertEqualsString(
    'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
    BytesToHex(Crypto.Sha512(AsciiBytes('abc'))),
    'SHA-512 abc vector failed.'
  );
  AssertEqualsString(
    'bb1d6929e95937287fa37d129b756746',
    BytesToHex(Crypto.AesCmac(HexToBytes('2b7e151628aed2a6abf7158809cf4f3c'), Bytes([]))),
    'AES-CMAC empty vector failed.'
  );
  AssertEqualsString(
    '070a16b46b4d4144f79bdd9dd04a287c',
    BytesToHex(Crypto.AesCmac(HexToBytes('2b7e151628aed2a6abf7158809cf4f3c'), HexToBytes('6bc1bee22e409f96e93d7e117393172a'))),
    'AES-CMAC 16-byte vector failed.'
  );
  AssertEqualsString(
    '51f0bebf7e3b9d92fc49741779363cfe',
    BytesToHex(Crypto.AesCmac(
      HexToBytes('2b7e151628aed2a6abf7158809cf4f3c'),
      HexToBytes('6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710')
    )),
    'AES-CMAC 64-byte vector failed.'
  );

  Key:=HexToBytes('404142434445464748494a4b4c4d4e4f');
  Nonce:=HexToBytes('101112131415161718191a');
  AssociatedData:=HexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  PlainText:=AsciiBytes('PasSMB AES-CCM roundtrip');
  Encrypted:=Crypto.Aes128CcmEncrypt(Key, Nonce, AssociatedData, PlainText, 16);
  CipherText:=Copy(Encrypted, 0, Length(Encrypted) - 16);
  Tag:=Copy(Encrypted, Length(Encrypted) - 16, 16);
  AssertBytesEqual(PlainText, Crypto.Aes128CcmDecrypt(Key, Nonce, AssociatedData, CipherText, Tag), 'AES-CCM roundtrip failed.');
  Tag[0]:=Tag[0] XOR $01;
  try
    Crypto.Aes128CcmDecrypt(Key, Nonce, AssociatedData, CipherText, Tag);
    Fail('AES-CCM tampered tag did not fail.');
  except
    on ESmbProtocolError do
    begin
    end;
  end;

  Key:=HexToBytes('00000000000000000000000000000000');
  Nonce:=HexToBytes('000000000000000000000000');
  AssociatedData:=Bytes([]);
  PlainText:=HexToBytes('00000000000000000000000000000000');
  Encrypted:=Crypto.Aes128GcmEncrypt(Key, Nonce, AssociatedData, PlainText, 16);
  CipherText:=Copy(Encrypted, 0, Length(Encrypted) - 16);
  Tag:=Copy(Encrypted, Length(Encrypted) - 16, 16);
  AssertEqualsString('0388dace60b6a392f328c2b971b2fe78', BytesToHex(CipherText), 'AES-GCM ciphertext vector failed.');
  AssertEqualsString('ab6e47d42cec13bdf53a67b21257bddf', BytesToHex(Tag), 'AES-GCM tag vector failed.');
  AssertBytesEqual(PlainText, Crypto.Aes128GcmDecrypt(Key, Nonce, AssociatedData, CipherText, Tag), 'AES-GCM decrypt vector failed.');
  Tag[0]:=Tag[0] XOR $01;
  try
    Crypto.Aes128GcmDecrypt(Key, Nonce, AssociatedData, CipherText, Tag);
    Fail('AES-GCM tampered tag did not fail.');
  except
    on ESmbProtocolError do
    begin
    end;
  end;

  Key:=HexToBytes('404142434445464748494a4b4c4d4e4f');
  Nonce:=HexToBytes('101112131415161718191a1b');
  AssociatedData:=HexToBytes('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f');
  PlainText:=AsciiBytes('PasSMB AES-GCM roundtrip');
  Encrypted:=Crypto.Aes128GcmEncrypt(Key, Nonce, AssociatedData, PlainText, 16);
  CipherText:=Copy(Encrypted, 0, Length(Encrypted) - 16);
  Tag:=Copy(Encrypted, Length(Encrypted) - 16, 16);
  AssertEqualsString('3976df66c4da51499c027a2aafeb5685e0021a123c43c74e', BytesToHex(CipherText), 'AES-GCM AAD ciphertext vector failed.');
  AssertEqualsString('2f24a0da3f2921ca965b645ee639efb8', BytesToHex(Tag), 'AES-GCM AAD tag vector failed.');
  AssertBytesEqual(PlainText, Crypto.Aes128GcmDecrypt(Key, Nonce, AssociatedData, CipherText, Tag), 'AES-GCM AAD decrypt vector failed.');
end;

procedure TestNegotiateRequest;
var
  Data: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  ClientGuid: TSmbGuid;
  I: Integer;
begin
  ClientGuid:=GuidBytes;
  Data:=Smb2BuildNegotiateRequest(5, [sdSmb210, sdSmb300, sdSmb302], ClientGuid);

  Reader:=TSmbBufferReader.Create(Data);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_NEGOTIATE, Header.Command, 'Negotiate header command failed.');
    AssertEqualsUInt64(5, Header.MessageId, 'Negotiate message id failed.');
    AssertEqualsInt(36, Reader.ReadUInt16, 'Negotiate structure size failed.');
    AssertEqualsInt(3, Reader.ReadUInt16, 'Negotiate dialect count failed.');
    AssertEqualsInt(SMB2_NEGOTIATE_SIGNING_ENABLED, Reader.ReadUInt16, 'Negotiate security mode failed.');
    Reader.Skip(6);

    for I:=0 to 15 do
      AssertEqualsInt(ClientGuid[I], Reader.ReadUInt8, 'Negotiate client guid failed.');

    Reader.Skip(8);
    AssertEqualsInt(SMB2_DIALECT_210, Reader.ReadUInt16, 'Negotiate dialect 2.1 failed.');
    AssertEqualsInt(SMB2_DIALECT_300, Reader.ReadUInt16, 'Negotiate dialect 3.0 failed.');
    AssertEqualsInt(SMB2_DIALECT_302, Reader.ReadUInt16, 'Negotiate dialect 3.0.2 failed.');
  finally
    Reader.Free;
  end;
end;

procedure TestNegotiateRequestSmb311Context;
var
  Data: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  ClientGuid: TSmbGuid;
  ContextOffset: UInt32;
begin
  ClientGuid:=GuidBytes;
  Data:=Smb2BuildNegotiateRequest(6, [sdSmb210, sdSmb300, sdSmb302, sdSmb311], ClientGuid);

  Reader:=TSmbBufferReader.Create(Data);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_NEGOTIATE, Header.Command, 'SMB 3.1.1 negotiate header command failed.');
    AssertEqualsUInt64(6, Header.MessageId, 'SMB 3.1.1 negotiate message id failed.');
    AssertEqualsInt(36, Reader.ReadUInt16, 'SMB 3.1.1 negotiate structure size failed.');
    AssertEqualsInt(4, Reader.ReadUInt16, 'SMB 3.1.1 negotiate dialect count failed.');
    AssertEqualsInt(SMB2_NEGOTIATE_SIGNING_ENABLED, Reader.ReadUInt16, 'SMB 3.1.1 negotiate security mode failed.');
    Reader.Skip(2);
    AssertEqualsInt(SMB2_GLOBAL_CAP_LARGE_MTU OR SMB2_GLOBAL_CAP_ENCRYPTION, Reader.ReadUInt32, 'SMB 3.1.1 negotiate capabilities failed.');
    Reader.Skip(16);
    ContextOffset:=Reader.ReadUInt32;
    AssertEqualsInt(3, Reader.ReadUInt16, 'SMB 3.1.1 negotiate context count failed.');
    Reader.Skip(2);
    AssertEqualsInt(SMB2_DIALECT_210, Reader.ReadUInt16, 'SMB 3.1.1 negotiate dialect 2.1 failed.');
    AssertEqualsInt(SMB2_DIALECT_300, Reader.ReadUInt16, 'SMB 3.1.1 negotiate dialect 3.0 failed.');
    AssertEqualsInt(SMB2_DIALECT_302, Reader.ReadUInt16, 'SMB 3.1.1 negotiate dialect 3.0.2 failed.');
    AssertEqualsInt(SMB2_DIALECT_311, Reader.ReadUInt16, 'SMB 3.1.1 negotiate dialect 3.1.1 failed.');

    AssertTrue((ContextOffset MOD 8) = 0, 'SMB 3.1.1 negotiate context offset is not aligned.');
    Reader.Seek(ContextOffset);
    AssertEqualsInt(SMB2_NEGOTIATE_CONTEXT_PREAUTH_INTEGRITY, Reader.ReadUInt16, 'SMB 3.1.1 preauth context type failed.');
    AssertEqualsInt(6, Reader.ReadUInt16, 'SMB 3.1.1 preauth context length failed.');
    Reader.Skip(4);
    AssertEqualsInt(1, Reader.ReadUInt16, 'SMB 3.1.1 preauth hash count failed.');
    AssertEqualsInt(0, Reader.ReadUInt16, 'SMB 3.1.1 preauth salt length failed.');
    AssertEqualsInt(SMB2_PREAUTH_INTEGRITY_SHA512, Reader.ReadUInt16, 'SMB 3.1.1 preauth hash algorithm failed.');

    Reader.Seek(ContextOffset + 16);
    AssertEqualsInt(SMB2_NEGOTIATE_CONTEXT_ENCRYPTION_CAPABILITIES, Reader.ReadUInt16, 'SMB 3.1.1 encryption context type failed.');
    AssertEqualsInt(6, Reader.ReadUInt16, 'SMB 3.1.1 encryption context length failed.');
    Reader.Skip(4);
    AssertEqualsInt(2, Reader.ReadUInt16, 'SMB 3.1.1 encryption cipher count failed.');
    AssertEqualsInt(SMB2_ENCRYPTION_AES128_GCM, Reader.ReadUInt16, 'SMB 3.1.1 encryption GCM cipher failed.');
    AssertEqualsInt(SMB2_ENCRYPTION_AES128_CCM, Reader.ReadUInt16, 'SMB 3.1.1 encryption CCM cipher failed.');

    Reader.Seek(ContextOffset + 32);
    AssertEqualsInt(SMB2_NEGOTIATE_CONTEXT_SIGNING_CAPABILITIES, Reader.ReadUInt16, 'SMB 3.1.1 signing context type failed.');
    AssertEqualsInt(4, Reader.ReadUInt16, 'SMB 3.1.1 signing context length failed.');
    Reader.Skip(4);
    AssertEqualsInt(1, Reader.ReadUInt16, 'SMB 3.1.1 signing algorithm count failed.');
    AssertEqualsInt(SMB2_SIGNING_AES_CMAC, Reader.ReadUInt16, 'SMB 3.1.1 signing algorithm failed.');
  finally
    Reader.Free;
  end;
end;

procedure TestNegotiateResponseParse;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
  Response: TSmbNegotiateResponse;
  Data: TBytes;
  I: Integer;
begin
  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_NEGOTIATE, 9, 0, 0);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);

    Writer.WriteUInt16(65);
    Writer.WriteUInt16(SMB2_NEGOTIATE_SIGNING_ENABLED);
    Writer.WriteUInt16(SMB2_DIALECT_300);
    Writer.WriteUInt16(0);

    for I:=0 to 15 do
      Writer.WriteUInt8(Byte($A0 + I));

    Writer.WriteUInt32($0000007F);
    Writer.WriteUInt32(65536);
    Writer.WriteUInt32(1048576);
    Writer.WriteUInt32(1048576);
    Writer.WriteUInt64($0102030405060708);
    Writer.WriteUInt64($1112131415161718);
    Writer.WriteUInt16(128);
    Writer.WriteUInt16(4);
    Writer.WriteUInt32(0);
    Writer.WriteZeroes(128 - Writer.Position);
    Writer.WriteBytes(Bytes([$60, $82, $01, $00]));
    Data:=Writer.ToBytes;
  finally
    Writer.Free;
  end;

  Response:=Smb2ParseNegotiateResponse(Data, 9);

  AssertTrue(Response.Dialect = sdSmb300, 'Negotiate response dialect failed.');
  AssertEqualsInt($0000007F, Response.Capabilities, 'Negotiate capabilities failed.');
  AssertEqualsInt(65536, Response.MaxTransactSize, 'Negotiate max transact failed.');
  AssertEqualsInt(1048576, Response.MaxReadSize, 'Negotiate max read failed.');
  AssertEqualsInt(1048576, Response.MaxWriteSize, 'Negotiate max write failed.');
  AssertBytesEqual(Bytes([$60, $82, $01, $00]), Response.SecurityBuffer, 'Negotiate security buffer failed.');
end;

function BuildSyntheticNtlmChallenge: TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(Bytes([$4E, $54, $4C, $4D, $53, $53, $50, $00]));
    Writer.WriteUInt32(2);
    Writer.WriteUInt16(6);
    Writer.WriteUInt16(6);
    Writer.WriteUInt32(56);
    Writer.WriteUInt32(NTLMSSP_NEGOTIATE_UNICODE OR NTLMSSP_NEGOTIATE_TARGET_INFO);
    Writer.WriteBytes(Bytes([$01, $02, $03, $04, $05, $06, $07, $08]));
    Writer.WriteZeroes(8);
    Writer.WriteUInt16(4);
    Writer.WriteUInt16(4);
    Writer.WriteUInt32(62);
    Writer.WriteUInt64(0);
    Writer.WriteUtf16LeString('SRV');
    Writer.WriteBytes(Bytes([$01, $00, $00, $00]));
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

procedure TestNtlmNegotiateAndChallenge;
var
  Negotiate: TBytes;
  Challenge: TNtlmChallenge;
begin
  Negotiate:=NtlmBuildNegotiate;
  AssertBytesEqual(Bytes([$4E, $54, $4C, $4D, $53, $53, $50, $00, $01, $00, $00, $00]), Copy(Negotiate, 0, 12), 'NTLM negotiate prefix failed.');
  AssertEqualsInt(32, Length(Negotiate), 'NTLM negotiate length failed.');

  Challenge:=NtlmParseChallenge(BuildSyntheticNtlmChallenge);
  AssertEqualsString('SRV', Challenge.TargetName, 'NTLM target name failed.');
  AssertEqualsInt(1, Challenge.ServerChallenge[0], 'NTLM challenge byte 0 failed.');
  AssertEqualsInt(8, Challenge.ServerChallenge[7], 'NTLM challenge byte 7 failed.');
  AssertBytesEqual(Bytes([$01, $00, $00, $00]), Challenge.TargetInfo, 'NTLM target info failed.');
end;

procedure TestNtlmV2Response;
var
  Crypto: ISmbCryptoProvider;
  Challenge: TNtlmChallenge;
  Auth: TNtlmV2Authenticate;
begin
  Crypto:=TPureSmbCryptoProvider.Create;

  AssertEqualsString('0c868a403bfd7a93a3001ef22ef02e3f', BytesToHex(NtlmNtowfv2(Crypto, 'Domain', 'User', 'Password')), 'NTOWFv2 vector failed.');

  Challenge:=NtlmParseChallenge(BuildSyntheticNtlmChallenge);
  Auth:=NtlmBuildV2Authenticate(
    Crypto,
    Challenge,
    'Domain',
    'User',
    'Password',
    'WORKSTATION',
    Bytes([$AA, $AA, $AA, $AA, $AA, $AA, $AA, $AA]),
    $0123456789ABCDEF
  );

  AssertEqualsInt(24, Length(Auth.LmChallengeResponse), 'LMv2 response length failed.');
  AssertEqualsInt(16 + 32 + Length(Challenge.TargetInfo), Length(Auth.NtChallengeResponse), 'NTLMv2 response length failed.');
  AssertEqualsInt(16, Length(Auth.SessionBaseKey), 'NTLMv2 session base key length failed.');
  AssertBytesEqual(Bytes([$4E, $54, $4C, $4D, $53, $53, $50, $00, $03, $00, $00, $00]), Copy(Auth.AuthenticateMessage, 0, 12), 'NTLMv2 auth message failed.');
end;

procedure TestNtlmAuthenticate;
var
  Authenticate: TBytes;
  Reader: TSmbBufferReader;
begin
  Authenticate:=NtlmBuildAuthenticate(
    'DOM',
    'user',
    'WS',
    Bytes([$AA, $BB]),
    Bytes([$CC, $DD, $EE]),
    Bytes([$11, $22, $33, $44]),
    NTLMSSP_DEFAULT_NEGOTIATE_FLAGS
  );

  AssertBytesEqual(Bytes([$4E, $54, $4C, $4D, $53, $53, $50, $00, $03, $00, $00, $00]), Copy(Authenticate, 0, 12), 'NTLM authenticate prefix failed.');

  Reader:=TSmbBufferReader.Create(Authenticate);
  try
    Reader.Skip(12);
    AssertEqualsInt(2, Reader.ReadUInt16, 'NTLM auth LM length failed.');
    Reader.Skip(2);
    AssertEqualsInt(64, Reader.ReadUInt32, 'NTLM auth LM offset failed.');
    AssertEqualsInt(3, Reader.ReadUInt16, 'NTLM auth NT length failed.');
    Reader.Skip(2);
    AssertEqualsInt(66, Reader.ReadUInt32, 'NTLM auth NT offset failed.');
    AssertEqualsInt(6, Reader.ReadUInt16, 'NTLM auth domain length failed.');
    Reader.Skip(2);
    AssertEqualsInt(69, Reader.ReadUInt32, 'NTLM auth domain offset failed.');
    AssertEqualsInt(8, Reader.ReadUInt16, 'NTLM auth user length failed.');
    Reader.Skip(2);
    AssertEqualsInt(75, Reader.ReadUInt32, 'NTLM auth user offset failed.');
  finally
    Reader.Free;
  end;

  AssertBytesEqual(Bytes([$AA, $BB, $CC, $DD, $EE]), Copy(Authenticate, 64, 5), 'NTLM auth payload start failed.');
end;

procedure TestSpnegoWrapAndExtract;
var
  NtlmToken: TBytes;
  Wrapped: TBytes;
  Extracted: TBytes;
begin
  NtlmToken:=BuildSyntheticNtlmChallenge;
  Wrapped:=SpnegoWrapNtlmNegTokenResp(NtlmToken);
  Extracted:=SpnegoExtractNtlmToken(Wrapped);

  AssertBytesEqual(NtlmToken, Extracted, 'SPNEGO NTLM extract failed.');

  Wrapped:=SpnegoWrapNtlmNegTokenInit(NtlmBuildNegotiate);
  Extracted:=SpnegoExtractNtlmToken(Wrapped);
  AssertBytesEqual(NtlmBuildNegotiate, Extracted, 'SPNEGO NegTokenInit NTLM extract failed.');
end;

function BuildSyntheticSessionSetupResponse(AMessageId, ASessionId: UInt64; const ASecurityBuffer: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_SESSION_SETUP, AMessageId, ASessionId, 0);
    Header.Status:=STATUS_MORE_PROCESSING_REQUIRED;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(9);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 8);
    Writer.WriteUInt16(UInt16(Length(ASecurityBuffer)));
    Writer.WriteBytes(ASecurityBuffer);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticSessionSetupSuccess(AMessageId, ASessionId: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_SESSION_SETUP, AMessageId, ASessionId, 0);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(9);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 8);
    Writer.WriteUInt16(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticTreeConnectResponseWithShareFlags(AMessageId, ASessionId: UInt64; ATreeId, AShareFlags: UInt32): TBytes; forward;

function BuildSyntheticTreeConnectResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
begin
  Result:=BuildSyntheticTreeConnectResponseWithShareFlags(AMessageId, ASessionId, ATreeId, 0);
end;

function BuildSyntheticTreeConnectResponseWithShareFlags(AMessageId, ASessionId: UInt64; ATreeId, AShareFlags: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_TREE_CONNECT, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(16);
    Writer.WriteUInt8(1);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(AShareFlags);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32($00120089);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticTransformResponse(ASessionId: UInt64; const APlainText: TBytes; ADialect: TSmbDialect; AAlgorithm: UInt16): TBytes;
var
  Writer: TSmbBufferWriter;
  I: Integer;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt32(SMB2_TRANSFORM_PROTOCOL_ID);
    for I:=0 to 15 do
      Writer.WriteUInt8(Byte($E0 + I));
    for I:=0 to 15 do
      Writer.WriteUInt8(Byte($30 + I));
    Writer.WriteUInt32(UInt32(Length(APlainText)));
    Writer.WriteUInt16(0);
    if ADialect = sdSmb311 then
      Writer.WriteUInt16(1)
    else
      Writer.WriteUInt16(AAlgorithm);
    Writer.WriteUInt64(ASessionId);
    Writer.WriteBytes(APlainText);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticTreeConnectResponseWithCredits(AMessageId, ASessionId: UInt64; ATreeId: UInt32; ACredits: UInt16): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_TREE_CONNECT, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Header.CreditsRequested:=ACredits;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(16);
    Writer.WriteUInt8(1);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteUInt32($00120089);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function SampleFileId: TSmbFileId;
begin
  Result.Persistent:=$0102030405060708;
  Result.Volatile:=$1112131415161718;
end;

function BuildSyntheticCreateResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32; const AFileId: TSmbFileId; ASize: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_CREATE, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(89);
    Writer.WriteUInt8(0);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(1);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(ASize);
    Writer.WriteUInt64(ASize);
    Writer.WriteUInt32(FILE_ATTRIBUTE_NORMAL);
    Writer.WriteUInt32(0);
    Writer.WriteUInt64(AFileId.Persistent);
    Writer.WriteUInt64(AFileId.Volatile);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticCreateStatusResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32; AStatus: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_CREATE, AMessageId, ASessionId, ATreeId);
    Header.Status:=AStatus;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(9);
    Writer.WriteUInt8(0);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticQueryInfoResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32; AAllocationSize, ASize: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_QUERY_INFO, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(9);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 8);
    Writer.WriteUInt32(24);
    Writer.WriteUInt64(AAllocationSize);
    Writer.WriteUInt64(ASize);
    Writer.WriteUInt32(1);
    Writer.WriteUInt8(0);
    Writer.WriteUInt8(0);
    Writer.WriteUInt16(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticReadResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32; const AData: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_READ, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(17);
    Writer.WriteUInt8(SMB2_HEADER_SIZE + 16);
    Writer.WriteUInt8(0);
    Writer.WriteUInt32(UInt32(Length(AData)));
    Writer.WriteUInt32(0);
    Writer.WriteUInt32(0);
    Writer.WriteBytes(AData);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticCloseResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_CLOSE, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(60);
    Writer.WriteZeroes(58);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticTreeDisconnectResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_TREE_DISCONNECT, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(4);
    Writer.WriteUInt16(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticLogoffResponse(AMessageId, ASessionId: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_LOGOFF, AMessageId, ASessionId, 0);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(4);
    Writer.WriteUInt16(0);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

procedure WriteSyntheticDirectoryEntry(AWriter: TSmbBufferWriter; ANextEntryOffset: UInt32; const AName: string; AAttributes: UInt32; ASize: UInt64);
var
  NameWriter: TSmbBufferWriter;
  NameBytes: TBytes;
begin
  NameWriter:=TSmbBufferWriter.Create;
  try
    NameWriter.WriteUtf16LeString(AName);
    NameBytes:=NameWriter.ToBytes;
  finally
    NameWriter.Free;
  end;

  AWriter.WriteUInt32(ANextEntryOffset);
  AWriter.WriteUInt32(0);
  AWriter.WriteUInt64(0);
  AWriter.WriteUInt64(0);
  AWriter.WriteUInt64(0);
  AWriter.WriteUInt64(0);
  AWriter.WriteUInt64(ASize);
  AWriter.WriteUInt64(ASize);
  AWriter.WriteUInt32(AAttributes);
  AWriter.WriteUInt32(UInt32(Length(NameBytes)));
  AWriter.WriteUInt32(0);
  AWriter.WriteBytes(NameBytes);
end;

function BuildSyntheticQueryDirectoryResponse(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  BodyWriter: TSmbBufferWriter;
  Header: TSmb2Header;
  Body: TBytes;
begin
  Result:=nil;

  BodyWriter:=TSmbBufferWriter.Create;
  try
    WriteSyntheticDirectoryEntry(BodyWriter, 80, 'Movies', SMB_FILE_ATTRIBUTE_DIRECTORY, 0);
    BodyWriter.Align(8);
    WriteSyntheticDirectoryEntry(BodyWriter, 0, 'sample.txt', FILE_ATTRIBUTE_NORMAL, 12345);
    Body:=BodyWriter.ToBytes;
  finally
    BodyWriter.Free;
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_QUERY_DIRECTORY, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(9);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 8);
    Writer.WriteUInt32(UInt32(Length(Body)));
    Writer.WriteBytes(Body);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticQueryDirectoryNoMore(AMessageId, ASessionId: UInt64; ATreeId: UInt32): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_QUERY_DIRECTORY, AMessageId, ASessionId, ATreeId);
    Header.Status:=STATUS_NO_MORE_FILES;
    Smb2WriteHeader(Writer, Header);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

procedure TestTreeConnectMessage;
var
  Request: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  PathOffset: UInt16;
  PathLength: UInt16;
  PathText: string;
  Response: TSmbTreeConnectResponse;
begin
  Request:=Smb2BuildTreeConnectRequest(21, $0102030405060708, '\\server\media');
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_TREE_CONNECT, Header.Command, 'Tree connect request command failed.');
    AssertEqualsUInt64($0102030405060708, Header.SessionId, 'Tree connect request session id failed.');
    AssertEqualsInt(9, Reader.ReadUInt16, 'Tree connect request structure failed.');
    Reader.Skip(2);
    PathOffset:=Reader.ReadUInt16;
    PathLength:=Reader.ReadUInt16;
    Reader.Seek(PathOffset);
    PathText:=Reader.ReadUtf16LeString(PathLength);
    AssertEqualsString('\\server\media', PathText, 'Tree connect request path failed.');
  finally
    Reader.Free;
  end;

  Response:=Smb2ParseTreeConnectResponse(BuildSyntheticTreeConnectResponse(21, $0102030405060708, $99), 21);
  AssertEqualsInt($99, Response.TreeId, 'Tree connect response tree id failed.');
  AssertEqualsInt(1, Response.ShareType, 'Tree connect response share type failed.');
  AssertEqualsInt($00120089, Response.MaximalAccess, 'Tree connect response maximal access failed.');
end;

procedure TestFileMessages;
var
  FileId: TSmbFileId;
  Request: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  NameOffset: UInt16;
  NameLength: UInt16;
  CreateResponse: TSmbCreateResponse;
  FileInfo: TSmbFileInfo;
  ReadData: TBytes;
begin
  FileId:=SampleFileId;
  Request:=Smb2BuildCreateRequest(
    31,
    $2222333344445555,
    $1234,
    '\Movies\sample.txt',
    FILE_READ_DATA OR FILE_READ_ATTRIBUTES OR SYNCHRONIZE,
    FILE_NON_DIRECTORY_FILE OR FILE_SYNCHRONOUS_IO_NONALERT
  );

  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_CREATE, Header.Command, 'Create request command failed.');
    AssertEqualsInt($1234, Header.TreeId, 'Create request tree id failed.');
    AssertEqualsInt(57, Reader.ReadUInt16, 'Create request structure failed.');
    Reader.Skip(42);
    NameOffset:=Reader.ReadUInt16;
    NameLength:=Reader.ReadUInt16;
    Reader.Seek(NameOffset);
    AssertEqualsString('\Movies\sample.txt', Reader.ReadUtf16LeString(NameLength), 'Create request name failed.');
  finally
    Reader.Free;
  end;

  Request:=Smb2BuildCreateRequest(
    30,
    $2222333344445555,
    $1234,
    '',
    FILE_LIST_DIRECTORY OR FILE_READ_ATTRIBUTES OR SYNCHRONIZE,
    FILE_DIRECTORY_FILE OR FILE_SYNCHRONOUS_IO_NONALERT
  );

  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_CREATE, Header.Command, 'Empty create request command failed.');
    AssertEqualsInt(57, Reader.ReadUInt16, 'Empty create request structure failed.');
    Reader.Skip(42);
    NameOffset:=Reader.ReadUInt16;
    NameLength:=Reader.ReadUInt16;
    AssertEqualsInt(SMB2_HEADER_SIZE + 56, NameOffset, 'Empty create name offset failed.');
    AssertEqualsInt(0, NameLength, 'Empty create name length failed.');
    Reader.Seek(NameOffset);
    AssertEqualsInt(0, Reader.ReadUInt8, 'Empty create buffer placeholder failed.');
  finally
    Reader.Free;
  end;

  CreateResponse:=Smb2ParseCreateResponse(BuildSyntheticCreateResponse(31, $2222333344445555, $1234, FileId, 12345), 31);
  AssertEqualsUInt64(FileId.Persistent, CreateResponse.FileId.Persistent, 'Create response persistent id failed.');
  AssertEqualsUInt64(FileId.Volatile, CreateResponse.FileId.Volatile, 'Create response volatile id failed.');
  AssertEqualsUInt64(12345, CreateResponse.EndOfFile, 'Create response EOF failed.');

  Request:=Smb2BuildQueryFileStandardInfoRequest(32, $2222333344445555, $1234, FileId);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_QUERY_INFO, Header.Command, 'Query info request command failed.');
    AssertEqualsInt(41, Reader.ReadUInt16, 'Query info request structure failed.');
    AssertEqualsInt(SMB2_0_INFO_FILE, Reader.ReadUInt8, 'Query info type failed.');
    AssertEqualsInt(FileStandardInformation, Reader.ReadUInt8, 'Query info class failed.');
  finally
    Reader.Free;
  end;

  FileInfo:=Smb2ParseQueryFileStandardInfoResponse(BuildSyntheticQueryInfoResponse(32, $2222333344445555, $1234, 16384, 12345), 32);
  AssertEqualsInt(12345, FileInfo.Size, 'Query file size failed.');
  AssertEqualsInt(16384, FileInfo.AllocationSize, 'Query allocation size failed.');

  Request:=Smb2BuildReadRequest(33, $2222333344445555, $1234, FileId, 5, 4096);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_READ, Header.Command, 'Read request command failed.');
    AssertEqualsInt(1, Header.CreditCharge, 'Small read credit charge failed.');
    AssertEqualsInt(49, Reader.ReadUInt16, 'Read request structure failed.');
    Reader.Skip(2);
    AssertEqualsInt(4096, Reader.ReadUInt32, 'Read request length failed.');
    AssertEqualsUInt64(5, Reader.ReadUInt64, 'Read request offset failed.');
  finally
    Reader.Free;
  end;

  Request:=Smb2BuildReadRequest(33, $2222333344445555, $1234, FileId, 0, 8 * 1024 * 1024);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(129, Header.CreditCharge, 'Large read credit charge failed.');
    AssertEqualsInt(129, Header.CreditsRequested, 'Large read credits requested failed.');
    AssertEqualsInt(129, Smb2PeekCreditCharge(Request), 'Large read peek credit charge failed.');
  finally
    Reader.Free;
  end;

  ReadData:=Smb2ParseReadResponse(BuildSyntheticReadResponse(33, $2222333344445555, $1234, Bytes([$DE, $AD, $BE, $EF])), 33);
  AssertBytesEqual(Bytes([$DE, $AD, $BE, $EF]), ReadData, 'Read response data failed.');

  Request:=Smb2BuildCloseRequest(34, $2222333344445555, $1234, FileId);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_CLOSE, Header.Command, 'Close request command failed.');
    AssertEqualsInt(24, Reader.ReadUInt16, 'Close request structure failed.');
  finally
    Reader.Free;
  end;
  Smb2ParseCloseResponse(BuildSyntheticCloseResponse(34, $2222333344445555, $1234), 34);
end;

procedure TestShutdownMessages;
var
  Request: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Request:=Smb2BuildTreeDisconnectRequest(51, $2222333344445555, $1234);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_TREE_DISCONNECT, Header.Command, 'Tree disconnect request command failed.');
    AssertEqualsInt(4, Reader.ReadUInt16, 'Tree disconnect request structure failed.');
  finally
    Reader.Free;
  end;
  Smb2ParseTreeDisconnectResponse(BuildSyntheticTreeDisconnectResponse(51, $2222333344445555, $1234), 51);

  Request:=Smb2BuildLogoffRequest(52, $2222333344445555);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_LOGOFF, Header.Command, 'Logoff request command failed.');
    AssertEqualsInt(4, Reader.ReadUInt16, 'Logoff request structure failed.');
  finally
    Reader.Free;
  end;
  Smb2ParseLogoffResponse(BuildSyntheticLogoffResponse(52, $2222333344445555), 52);
end;

procedure TestQueryDirectoryMessage;
var
  FileId: TSmbFileId;
  Request: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  PatternOffset: UInt16;
  PatternLength: UInt16;
  Response: TSmbQueryDirectoryResponse;
begin
  FileId:=SampleFileId;
  Request:=Smb2BuildQueryDirectoryRequest(41, $2222333344445555, $1234, FileId, '*', True, 65536);
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_QUERY_DIRECTORY, Header.Command, 'Query directory request command failed.');
    AssertEqualsInt(33, Reader.ReadUInt16, 'Query directory request structure failed.');
    AssertEqualsInt(FileFullDirectoryInformation, Reader.ReadUInt8, 'Query directory class failed.');
    AssertEqualsInt(SMB2_RESTART_SCANS, Reader.ReadUInt8, 'Query directory restart flag failed.');
    Reader.Skip(20);
    PatternOffset:=Reader.ReadUInt16;
    PatternLength:=Reader.ReadUInt16;
    Reader.Seek(PatternOffset);
    AssertEqualsString('*', Reader.ReadUtf16LeString(PatternLength), 'Query directory pattern failed.');
  finally
    Reader.Free;
  end;

  Response:=Smb2ParseQueryDirectoryResponse(BuildSyntheticQueryDirectoryResponse(41, $2222333344445555, $1234), 41);
  AssertEqualsInt(2, Length(Response.Entries), 'Query directory entry count failed.');
  AssertEqualsString('Movies', Response.Entries[0].Name, 'Query directory first name failed.');
  AssertTrue(Response.Entries[0].EntryType = sdetDirectory, 'Query directory directory type failed.');
  AssertEqualsString('sample.txt', Response.Entries[1].Name, 'Query directory second name failed.');
  AssertTrue(Response.Entries[1].EntryType = sdetFile, 'Query directory file type failed.');
  AssertEqualsInt(12345, Response.Entries[1].Size, 'Query directory file size failed.');

  Response:=Smb2ParseQueryDirectoryResponse(BuildSyntheticQueryDirectoryNoMore(42, $2222333344445555, $1234), 42);
  AssertTrue(Response.NoMoreFiles, 'Query directory no-more-files failed.');
end;

procedure TestSessionSetupMessage;
var
  Request: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  Response: TSmbSessionSetupResponse;
  SpnegoChallenge: TBytes;
begin
  Request:=Smb2BuildSessionSetupRequest(11, 0, SpnegoWrapNtlmNegTokenInit(NtlmBuildNegotiate));
  Reader:=TSmbBufferReader.Create(Request);
  try
    Header:=Smb2ReadHeader(Reader);
    AssertEqualsInt(SMB2_COMMAND_SESSION_SETUP, Header.Command, 'Session setup request command failed.');
    AssertEqualsInt(25, Reader.ReadUInt16, 'Session setup request structure failed.');
    Reader.Skip(10);
    AssertEqualsInt(SMB2_HEADER_SIZE + 24, Reader.ReadUInt16, 'Session setup request security offset failed.');
  finally
    Reader.Free;
  end;

  SpnegoChallenge:=SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge);
  Response:=Smb2ParseSessionSetupResponse(BuildSyntheticSessionSetupResponse(11, $0102030405060708, SpnegoChallenge), 11);
  AssertEqualsInt(STATUS_MORE_PROCESSING_REQUIRED, Response.Status, 'Session setup response status failed.');
  AssertEqualsUInt64($0102030405060708, Response.SessionId, 'Session setup response session id failed.');
  AssertBytesEqual(SpnegoChallenge, Response.SecurityBuffer, 'Session setup response security buffer failed.');
end;

function BuildSyntheticNegotiateResponseWithOptions(
  AMessageId: UInt64;
  AMaxReadSize: UInt32;
  ASecurityMode: UInt16;
  ADialectRevision: UInt16
): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
  I: Integer;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_NEGOTIATE, AMessageId, 0, 0);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);

    Writer.WriteUInt16(65);
    Writer.WriteUInt16(ASecurityMode);
    Writer.WriteUInt16(ADialectRevision);
    Writer.WriteUInt16(0);

    for I:=0 to 15 do
      Writer.WriteUInt8(Byte($10 + I));

    Writer.WriteUInt32($00000001);
    Writer.WriteUInt32(131072);
    Writer.WriteUInt32(AMaxReadSize);
    Writer.WriteUInt32(1048576);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(0);
    Writer.WriteUInt16(128);
    Writer.WriteUInt16(4);
    Writer.WriteUInt32(0);
    Writer.WriteZeroes(128 - Writer.Position);
    Writer.WriteBytes(Bytes([$60, $82, $02, $00]));
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticNegotiateResponseWithMaxRead(AMessageId: UInt64; AMaxReadSize: UInt32): TBytes;
begin
  Result:=BuildSyntheticNegotiateResponseWithOptions(
    AMessageId,
    AMaxReadSize,
    SMB2_NEGOTIATE_SIGNING_ENABLED,
    SMB2_DIALECT_302
  );
end;

function BuildSyntheticNegotiateResponseWithSigningRequired(AMessageId: UInt64): TBytes;
begin
  Result:=BuildSyntheticNegotiateResponseWithOptions(
    AMessageId,
    1048576,
    SMB2_NEGOTIATE_SIGNING_REQUIRED,
    SMB2_DIALECT_210
  );
end;

function BuildSyntheticSmb3NegotiateResponseWithSigningRequired(AMessageId: UInt64): TBytes;
begin
  Result:=BuildSyntheticNegotiateResponseWithOptions(
    AMessageId,
    1048576,
    SMB2_NEGOTIATE_SIGNING_REQUIRED,
    SMB2_DIALECT_302
  );
end;

function BuildSyntheticSmb311NegotiateResponseWithSigningRequired(AMessageId: UInt64): TBytes;
var
  Writer: TSmbBufferWriter;
  Header: TSmb2Header;
  ContextOffset: UInt32;
  I: Integer;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_NEGOTIATE, AMessageId, 0, 0);
    Header.Status:=STATUS_SUCCESS;
    Smb2WriteHeader(Writer, Header);

    Writer.WriteUInt16(65);
    Writer.WriteUInt16(SMB2_NEGOTIATE_SIGNING_REQUIRED);
    Writer.WriteUInt16(SMB2_DIALECT_311);
    Writer.WriteUInt16(2);

    for I:=0 to 15 do
      Writer.WriteUInt8(Byte($10 + I));

    Writer.WriteUInt32(SMB2_GLOBAL_CAP_LARGE_MTU);
    Writer.WriteUInt32(131072);
    Writer.WriteUInt32(1048576);
    Writer.WriteUInt32(1048576);
    Writer.WriteUInt64(0);
    Writer.WriteUInt64(0);
    Writer.WriteUInt16(128);
    Writer.WriteUInt16(4);
    Writer.WriteUInt32(0);
    Writer.WriteZeroes(128 - Writer.Position);
    Writer.WriteBytes(Bytes([$60, $82, $02, $00]));
    Writer.Align(8);
    ContextOffset:=UInt32(Writer.Position);
    Writer.PatchUInt32(124, ContextOffset);
    Writer.WriteUInt16(SMB2_NEGOTIATE_CONTEXT_PREAUTH_INTEGRITY);
    Writer.WriteUInt16(6);
    Writer.WriteUInt32(0);
    Writer.WriteUInt16(1);
    Writer.WriteUInt16(0);
    Writer.WriteUInt16(SMB2_PREAUTH_INTEGRITY_SHA512);

    Writer.Align(8);
    Writer.WriteUInt16(SMB2_NEGOTIATE_CONTEXT_ENCRYPTION_CAPABILITIES);
    Writer.WriteUInt16(4);
    Writer.WriteUInt32(0);
    Writer.WriteUInt16(1);
    Writer.WriteUInt16(SMB2_ENCRYPTION_AES128_GCM);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function BuildSyntheticNegotiateResponse(AMessageId: UInt64): TBytes;
begin
  Result:=BuildSyntheticNegotiateResponseWithMaxRead(AMessageId, 1048576);
end;

procedure TestClientNegotiate;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Transport:=TFakeTransport.Create(BuildSyntheticNegotiateResponse(0));
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf);
  try
    Client.Connect('example.test');
    AssertTrue(Client.State = scsTcpConnected, 'Client connect state failed.');

    Client.Negotiate;
    AssertTrue(Client.State = scsNegotiated, 'Client negotiate state failed.');
    AssertTrue(Client.SelectedDialect = sdSmb302, 'Client selected dialect failed.');
    AssertEqualsInt(131072, Client.MaxTransactSize, 'Client max transact failed.');
    AssertEqualsInt(1048576, Client.MaxReadSize, 'Client max read failed.');
    AssertEqualsInt(1048576, Client.MaxWriteSize, 'Client max write failed.');
    AssertBytesEqual(Bytes([$60, $82, $02, $00]), Client.SecurityBuffer, 'Client security buffer failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_NEGOTIATE, Header.Command, 'Client sent command failed.');
      AssertEqualsUInt64(0, Header.MessageId, 'Client sent message id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientNegotiateRejectsOutsideProtocolRange;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
begin
  Transport:=TFakeTransport.Create(BuildSyntheticNegotiateResponseWithOptions(
    0,
    1048576,
    SMB2_NEGOTIATE_SIGNING_ENABLED,
    SMB2_DIALECT_202
  ));
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf);
  try
    Client.Connect('example.test');
    try
      Client.Negotiate;
      Fail('Out-of-range negotiate dialect did not fail.');
    except
      on E: ESmbProtocolError do
        AssertTrue(Pos('outside requested protocol range', E.Message) > 0, 'Out-of-range negotiate message failed.');
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientBeginSessionSetup;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  ChallengeToken: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $1111222233334444, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge))
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf);
  try
    Client.Connect('example.test');
    Client.Negotiate;
    ChallengeToken:=Client.BeginSessionSetup;

    AssertEqualsUInt64($1111222233334444, Client.SessionId, 'Client session id failed.');
    AssertBytesEqual(BuildSyntheticNtlmChallenge, ChallengeToken, 'Client challenge token failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_SESSION_SETUP, Header.Command, 'Client session setup command failed.');
      AssertEqualsUInt64(1, Header.MessageId, 'Client session setup message id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientCompleteSessionSetup;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  AuthenticateToken: TBytes;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponseWithMaxRead(0, 3),
    BuildSyntheticSessionSetupResponse(1, $1111222233334444, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $1111222233334444)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf);
  try
    Client.Connect('example.test');
    Client.Negotiate;
    Client.BeginSessionSetup;

    AuthenticateToken:=NtlmBuildAuthenticate('DOM', 'user', 'WS', Bytes([$AA]), Bytes([$BB]), Bytes([]), NTLMSSP_DEFAULT_NEGOTIATE_FLAGS);
    Client.CompleteSessionSetup(AuthenticateToken);
    AssertTrue(Client.State = scsAuthenticated, 'Client authenticated state failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_SESSION_SETUP, Header.Command, 'Client complete session setup command failed.');
      AssertEqualsUInt64(2, Header.MessageId, 'Client complete session setup message id failed.');
      AssertEqualsUInt64($1111222233334444, Header.SessionId, 'Client complete session setup session id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientLogin;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $2222333344445555, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $2222333344445555)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('example.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    AssertTrue(Client.State = scsAuthenticated, 'Client login state failed.');
    AssertEqualsUInt64($2222333344445555, Client.SessionId, 'Client login session id failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsUInt64(2, Header.MessageId, 'Client login message id failed.');
      AssertEqualsUInt64($2222333344445555, Header.SessionId, 'Client login sent session id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientGuestLogin;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $777788889999AAAA, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $777788889999AAAA)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf);
  try
    Client.Connect('example.test');
    Client.Negotiate;
    Client.LoginGuest;
    AssertTrue(Client.State = scsAuthenticated, 'Client guest login state failed.');
    AssertEqualsUInt64($777788889999AAAA, Client.SessionId, 'Client guest session id failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_SESSION_SETUP, Header.Command, 'Client guest login command failed.');
      AssertEqualsUInt64(2, Header.MessageId, 'Client guest login message id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientOpenShare;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  PathOffset: UInt16;
  PathLength: UInt16;
begin
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $3333444455556666, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $3333444455556666),
    BuildSyntheticTreeConnectResponse(3, $3333444455556666, $1234)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    AssertTrue(Client.State = scsTreeConnected, 'Client tree connected state failed.');
    AssertEqualsInt($1234, Client.Tree.TreeId, 'Client tree id failed.');
    AssertEqualsString('media', Client.Tree.ShareName, 'Client share name failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_TREE_CONNECT, Header.Command, 'Client tree connect command failed.');
      AssertEqualsUInt64(3, Header.MessageId, 'Client tree connect message id failed.');
      AssertEqualsUInt64($3333444455556666, Header.SessionId, 'Client tree connect session id failed.');
      Reader.Skip(4);
      PathOffset:=Reader.ReadUInt16;
      PathLength:=Reader.ReadUInt16;
      Reader.Seek(PathOffset);
      AssertEqualsString('\\server.test\media', Reader.ReadUtf16LeString(PathLength), 'Client tree connect share path failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientSigningRequiredSignsTreeConnect;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Crypto: ISmbCryptoProvider;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Crypto:=TSigningTestCryptoProvider.Create;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponseWithSigningRequired(0),
    BuildSyntheticSessionSetupResponse(1, $0123456789ABCDEF, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $0123456789ABCDEF),
    SignSyntheticResponseForTest(BuildSyntheticTreeConnectResponse(3, $0123456789ABCDEF, $4321), Crypto)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, Crypto);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_TREE_CONNECT, Header.Command, 'Signed tree connect command failed.');
      AssertTrue((Header.Flags AND SMB2_FLAGS_SIGNED) <> 0, 'Signed tree connect flag missing.');
      AssertTrue(NOT SignatureIsZero(Header), 'Signed tree connect signature is empty.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientSmb3SigningRequiredSignsTreeConnect;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Crypto: ISmbCryptoProvider;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Crypto:=TSigningTestCryptoProvider.Create;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticSmb3NegotiateResponseWithSigningRequired(0),
    BuildSyntheticSessionSetupResponse(1, $0123456789ABCDEF, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $0123456789ABCDEF),
    SignSyntheticSmb3ResponseForTest(BuildSyntheticTreeConnectResponse(3, $0123456789ABCDEF, $4321), Crypto)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, Crypto);
  try
    Client.MaxProtocol:=sdSmb302;
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_TREE_CONNECT, Header.Command, 'SMB3 signed tree connect command failed.');
      AssertTrue(Client.SelectedDialect = sdSmb302, 'SMB3 signing test did not negotiate SMB 3.0.2.');
      AssertTrue((Header.Flags AND SMB2_FLAGS_SIGNED) <> 0, 'SMB3 signed tree connect flag missing.');
      AssertTrue(NOT SignatureIsZero(Header), 'SMB3 signed tree connect signature is empty.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientSmb311SigningRequiredSignsTreeConnect;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Crypto: ISmbCryptoProvider;
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
begin
  Crypto:=TSigningTestCryptoProvider.Create;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticSmb311NegotiateResponseWithSigningRequired(0),
    BuildSyntheticSessionSetupResponse(1, $0123456789ABCDEF, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $0123456789ABCDEF),
    SignSyntheticSmb3ResponseForTest(BuildSyntheticTreeConnectResponse(3, $0123456789ABCDEF, $4321), Crypto)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, Crypto);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_TREE_CONNECT, Header.Command, 'SMB 3.1.1 signed tree connect command failed.');
      AssertTrue(Client.SelectedDialect = sdSmb311, 'SMB 3.1.1 signing test did not negotiate SMB 3.1.1.');
      AssertTrue((Header.Flags AND SMB2_FLAGS_SIGNED) <> 0, 'SMB 3.1.1 signed tree connect flag missing.');
      AssertTrue(NOT SignatureIsZero(Header), 'SMB 3.1.1 signed tree connect signature is empty.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientSigningRejectsBadResponseSignature;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  Crypto: ISmbCryptoProvider;
  BadTreeConnect: TBytes;
begin
  Crypto:=TSigningTestCryptoProvider.Create;
  BadTreeConnect:=SignSyntheticResponseForTest(BuildSyntheticTreeConnectResponse(3, $0123456789ABCDEF, $4321), Crypto);
  BadTreeConnect[SMB2_HEADER_SIGNATURE_OFFSET]:=BadTreeConnect[SMB2_HEADER_SIGNATURE_OFFSET] XOR $FF;

  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponseWithSigningRequired(0),
    BuildSyntheticSessionSetupResponse(1, $0123456789ABCDEF, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $0123456789ABCDEF),
    BadTreeConnect
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, Crypto);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    try
      Client.OpenShare('media');
      Fail('Bad response signature did not fail.');
    except
      on ESmbProtocolError do
      begin
      end;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientSmb311EncryptedTransformGcmAfterShareConnect;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  CryptoObject: TTransformTestCryptoProvider;
  Crypto: ISmbCryptoProvider;
  FileId: TSmbFileId;
  OpenedId: TSmbFileId;
  Reader: TSmbBufferReader;
  Nonce: TBytes;
  OriginalSize: UInt32;
  Flags: UInt16;
begin
  CryptoObject:=TTransformTestCryptoProvider.Create;
  Crypto:=CryptoObject;
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticSmb311NegotiateResponseWithSigningRequired(0),
    BuildSyntheticSessionSetupResponse(1, $1020304050607080, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $1020304050607080),
    SignSyntheticSmb3ResponseForTest(
      BuildSyntheticTreeConnectResponseWithShareFlags(3, $1020304050607080, $7777, SMB2_SHAREFLAG_ENCRYPT_DATA),
      Crypto
    ),
    BuildSyntheticTransformResponse(
      $1020304050607080,
      BuildSyntheticCreateResponse(4, $1020304050607080, $7777, FileId, 0),
      sdSmb311,
      SMB2_ENCRYPTION_AES128_GCM
    )
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, Crypto);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    OpenedId:=Client.OpenDirectory('\');
    AssertEqualsUInt64(FileId.Persistent, OpenedId.Persistent, 'Encrypted SMB 3.1.1 create response persistent id failed.');
    AssertEqualsUInt64(FileId.Volatile, OpenedId.Volatile, 'Encrypted SMB 3.1.1 create response volatile id failed.');
    AssertEqualsInt(1, CryptoObject.GcmEncryptCalls, 'SMB 3.1.1 GCM encrypt call count failed.');
    AssertEqualsInt(1, CryptoObject.GcmDecryptCalls, 'SMB 3.1.1 GCM decrypt call count failed.');
    AssertEqualsInt(12, CryptoObject.LastNonceLength, 'SMB 3.1.1 GCM nonce length failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      AssertEqualsInt(SMB2_TRANSFORM_PROTOCOL_ID, Reader.ReadUInt32, 'SMB 3.1.1 encrypted request protocol id failed.');
      Reader.Skip(16);
      Nonce:=Reader.ReadBytes(16);
      AssertEqualsInt($10, Nonce[0], 'SMB 3.1.1 encrypted request nonce byte 0 failed.');
      AssertEqualsInt($1B, Nonce[11], 'SMB 3.1.1 encrypted request nonce byte 11 failed.');
      AssertEqualsInt(0, Nonce[12], 'SMB 3.1.1 encrypted request padded nonce byte failed.');
      OriginalSize:=Reader.ReadUInt32;
      AssertTrue(OriginalSize > SMB2_HEADER_SIZE, 'SMB 3.1.1 encrypted request original size failed.');
      AssertEqualsInt(0, Reader.ReadUInt16, 'SMB 3.1.1 encrypted request reserved failed.');
      Flags:=Reader.ReadUInt16;
      AssertEqualsInt(1, Flags, 'SMB 3.1.1 encrypted request transform flags failed.');
      AssertEqualsUInt64($1020304050607080, Reader.ReadUInt64, 'SMB 3.1.1 encrypted request session id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientSmb302EncryptedTransformCcmAfterShareConnect;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  CryptoObject: TTransformTestCryptoProvider;
  Crypto: ISmbCryptoProvider;
  FileId: TSmbFileId;
  OpenedId: TSmbFileId;
  Reader: TSmbBufferReader;
  Nonce: TBytes;
  Algorithm: UInt16;
begin
  CryptoObject:=TTransformTestCryptoProvider.Create;
  Crypto:=CryptoObject;
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticSmb3NegotiateResponseWithSigningRequired(0),
    BuildSyntheticSessionSetupResponse(1, $1122334455667788, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $1122334455667788),
    SignSyntheticSmb3ResponseForTest(
      BuildSyntheticTreeConnectResponseWithShareFlags(3, $1122334455667788, $8888, SMB2_SHAREFLAG_ENCRYPT_DATA),
      Crypto
    ),
    BuildSyntheticTransformResponse(
      $1122334455667788,
      BuildSyntheticCreateResponse(4, $1122334455667788, $8888, FileId, 0),
      sdSmb302,
      SMB2_ENCRYPTION_AES128_CCM
    )
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, Crypto);
  try
    Client.MaxProtocol:=sdSmb302;
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    OpenedId:=Client.OpenDirectory('\');
    AssertEqualsUInt64(FileId.Persistent, OpenedId.Persistent, 'Encrypted SMB 3.0.2 create response persistent id failed.');
    AssertEqualsUInt64(FileId.Volatile, OpenedId.Volatile, 'Encrypted SMB 3.0.2 create response volatile id failed.');
    AssertEqualsInt(1, CryptoObject.CcmEncryptCalls, 'SMB 3.0.2 CCM encrypt call count failed.');
    AssertEqualsInt(1, CryptoObject.CcmDecryptCalls, 'SMB 3.0.2 CCM decrypt call count failed.');
    AssertEqualsInt(11, CryptoObject.LastNonceLength, 'SMB 3.0.2 CCM nonce length failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      AssertEqualsInt(SMB2_TRANSFORM_PROTOCOL_ID, Reader.ReadUInt32, 'SMB 3.0.2 encrypted request protocol id failed.');
      Reader.Skip(16);
      Nonce:=Reader.ReadBytes(16);
      AssertEqualsInt($10, Nonce[0], 'SMB 3.0.2 encrypted request nonce byte 0 failed.');
      AssertEqualsInt($1A, Nonce[10], 'SMB 3.0.2 encrypted request nonce byte 10 failed.');
      AssertEqualsInt(0, Nonce[11], 'SMB 3.0.2 encrypted request padded nonce byte failed.');
      Reader.Skip(4);
      AssertEqualsInt(0, Reader.ReadUInt16, 'SMB 3.0.2 encrypted request reserved failed.');
      Algorithm:=Reader.ReadUInt16;
      AssertEqualsInt(SMB2_ENCRYPTION_AES128_CCM, Algorithm, 'SMB 3.0.2 encrypted request algorithm failed.');
      AssertEqualsUInt64($1122334455667788, Reader.ReadUInt64, 'SMB 3.0.2 encrypted request session id failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestClientFileLifecycle;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  FileId: TSmbFileId;
  Info: TSmbFileInfo;
  Data: TBytes;
begin
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $4444555566667777, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $4444555566667777),
    BuildSyntheticTreeConnectResponse(3, $4444555566667777, $2345),
    BuildSyntheticCreateResponse(4, $4444555566667777, $2345, FileId, 12345),
    BuildSyntheticQueryInfoResponse(5, $4444555566667777, $2345, 16384, 12345),
    BuildSyntheticReadResponse(6, $4444555566667777, $2345, Bytes([$41, $42, $43])),
    BuildSyntheticCloseResponse(7, $4444555566667777, $2345),
    BuildSyntheticTreeDisconnectResponse(8, $4444555566667777, $2345),
    BuildSyntheticLogoffResponse(9, $4444555566667777)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    FileId:=Client.OpenFileForRead('\Movies\sample.txt');
    Info:=Client.QueryFileInfo(FileId);
    Data:=Client.ReadFileRangeBytes(FileId, 0, 3);
    Client.CloseFile(FileId);

    AssertEqualsInt(12345, Info.Size, 'Client query file size failed.');
    AssertBytesEqual(Bytes([$41, $42, $43]), Data, 'Client read data failed.');
  finally
    Client.Free;
  end;
end;

procedure TestClientChunkedReadAndCloseShare;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  FileId: TSmbFileId;
  Data: TBytes;
begin
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponseWithMaxRead(0, 3),
    BuildSyntheticSessionSetupResponse(1, $4444555566667788, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $4444555566667788),
    BuildSyntheticTreeConnectResponse(3, $4444555566667788, $2468),
    BuildSyntheticCreateResponse(4, $4444555566667788, $2468, FileId, 8),
    BuildSyntheticReadResponse(5, $4444555566667788, $2468, Bytes([$01, $02, $03])),
    BuildSyntheticReadResponse(6, $4444555566667788, $2468, Bytes([$04, $05, $06])),
    BuildSyntheticReadResponse(7, $4444555566667788, $2468, Bytes([$07, $08])),
    BuildSyntheticCloseResponse(8, $4444555566667788, $2468),
    BuildSyntheticTreeDisconnectResponse(9, $4444555566667788, $2468),
    BuildSyntheticLogoffResponse(10, $4444555566667788)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    FileId:=Client.OpenFileForRead('\Movies\sample.txt');
    Data:=Client.ReadFileRangeBytes(FileId, 0, 8);
    Client.CloseFile(FileId);
    AssertBytesEqual(Bytes([$01, $02, $03, $04, $05, $06, $07, $08]), Data, 'Client chunked read failed.');

    Client.CloseShare;
    AssertTrue(Client.State = scsAuthenticated, 'Client close share state failed.');
  finally
    Client.Free;
  end;
end;

procedure TestClientMultiCreditReadUsesLargerChunk;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  FileId: TSmbFileId;
  Data: TBytes;
  Header: TSmb2Header;
  Reader: TSmbBufferReader;
  Progress: TReadProgressRecorder;
begin
  FileId:=SampleFileId;
  Progress:=TReadProgressRecorder.Create;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $4444555566667700, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $4444555566667700),
    BuildSyntheticTreeConnectResponseWithCredits(3, $4444555566667700, $2468, 32),
    BuildSyntheticReadResponse(4, $4444555566667700, $2468, RepeatedBytes(200000, $5A))
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf);
  try
    Client.OnReadProgress:=Progress.HandleReadProgress;
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    Data:=Client.ReadFileRangeBytes(FileId, 0, 200000);
    AssertEqualsInt(200000, Length(Data), 'Multi-credit read size failed.');
    AssertEqualsInt(1, Progress.CallCount, 'Read progress call count failed.');
    AssertEqualsUInt64(0, Progress.LastOffset, 'Read progress offset failed.');
    AssertEqualsInt(200000, Progress.LastRequested, 'Read progress requested bytes failed.');
    AssertEqualsInt(200000, Progress.LastReceived, 'Read progress received bytes failed.');
    AssertEqualsUInt64(200000, Progress.LastTotalReceived, 'Read progress total received failed.');
    AssertEqualsUInt64(200000, Progress.LastTotalRequested, 'Read progress total requested failed.');

    Reader:=TSmbBufferReader.Create(Transport.SentPacket);
    try
      Header:=Smb2ReadHeader(Reader);
      AssertEqualsInt(SMB2_COMMAND_READ, Header.Command, 'Multi-credit read command failed.');
      AssertEqualsInt(4, Header.CreditCharge, 'Multi-credit read credit charge failed.');
    finally
      Reader.Free;
    end;
  finally
    Client.Free;
    Progress.Free;
  end;
end;

procedure TestClientExistsHelpers;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  FileId: TSmbFileId;
begin
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $4444555566667799, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $4444555566667799),
    BuildSyntheticTreeConnectResponse(3, $4444555566667799, $3579),
    BuildSyntheticCreateResponse(4, $4444555566667799, $3579, FileId, 8),
    BuildSyntheticCloseResponse(5, $4444555566667799, $3579),
    BuildSyntheticCreateStatusResponse(6, $4444555566667799, $3579, STATUS_OBJECT_NAME_NOT_FOUND),
    BuildSyntheticCreateResponse(7, $4444555566667799, $3579, FileId, 0),
    BuildSyntheticCloseResponse(8, $4444555566667799, $3579),
    BuildSyntheticCreateStatusResponse(9, $4444555566667799, $3579, STATUS_OBJECT_PATH_NOT_FOUND)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    AssertTrue(Client.FileExists('\Movies\sample.txt'), 'Client file exists helper failed.');
    AssertTrue(NOT Client.FileExists('\Movies\missing.txt'), 'Client missing file helper failed.');
    AssertTrue(Client.DirectoryExists('\Movies'), 'Client directory exists helper failed.');
    AssertTrue(NOT Client.DirectoryExists('\Missing'), 'Client missing directory helper failed.');
  finally
    Client.Free;
  end;
end;

procedure TestClientListDirectory;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  DirectoryId: TSmbFileId;
  Entries: TSmbDirectoryEntries;
begin
  DirectoryId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $5555666677778888, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $5555666677778888),
    BuildSyntheticTreeConnectResponse(3, $5555666677778888, $3456),
    BuildSyntheticCreateResponse(4, $5555666677778888, $3456, DirectoryId, 0),
    BuildSyntheticQueryDirectoryResponse(5, $5555666677778888, $3456),
    BuildSyntheticQueryDirectoryNoMore(6, $5555666677778888, $3456),
    BuildSyntheticCloseResponse(7, $5555666677778888, $3456)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    Entries:=Client.ListDirectory('\');
    AssertEqualsInt(2, Length(Entries), 'Client list directory count failed.');
    AssertEqualsString('Movies', Entries[0].Name, 'Client list directory first name failed.');
    AssertEqualsString('sample.txt', Entries[1].Name, 'Client list directory second name failed.');
  finally
    Client.Free;
  end;
end;

procedure TestSmbFileStream;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  FileId: TSmbFileId;
  Stream: TSmbFileStream;
  Buffer: array[0..3] of Byte;
  Count: LongInt;
begin
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $6666777788889999, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $6666777788889999),
    BuildSyntheticTreeConnectResponse(3, $6666777788889999, $4567),
    BuildSyntheticCreateResponse(4, $6666777788889999, $4567, FileId, 8),
    BuildSyntheticQueryInfoResponse(5, $6666777788889999, $4567, 8, 8),
    BuildSyntheticReadResponse(6, $6666777788889999, $4567, Bytes([$01, $02, $03, $04])),
    BuildSyntheticReadResponse(7, $6666777788889999, $4567, Bytes([$05, $06])),
    BuildSyntheticCloseResponse(8, $6666777788889999, $4567)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    Stream:=TSmbFileStream.Create(Client, '\Movies\sample.txt');
    try
      AssertEqualsInt(8, Stream.Size, 'SMB file stream size failed.');
      Count:=Stream.Read(Buffer, 4);
      AssertEqualsInt(4, Count, 'SMB file stream first read count failed.');
      AssertEqualsInt(1, Buffer[0], 'SMB file stream first byte failed.');
      AssertEqualsInt(4, Buffer[3], 'SMB file stream fourth byte failed.');
      AssertEqualsInt(4, Stream.Position, 'SMB file stream position failed.');
      Stream.Seek(4, soBeginning);
      Count:=Stream.Read(Buffer, 2);
      AssertEqualsInt(2, Count, 'SMB file stream second read count failed.');
      AssertEqualsInt(5, Buffer[0], 'SMB file stream second read byte failed.');
      AssertEqualsInt(6, Buffer[1], 'SMB file stream second read byte 2 failed.');
    finally
      Stream.Free;
    end;
  finally
    Client.Free;
  end;
end;

procedure TestSmbBufferedFileStream;
var
  Transport: TFakeTransport;
  TransportIntf: ISmbTransport;
  Client: TSmbClient;
  FileId: TSmbFileId;
  BaseStream: TSmbFileStream;
  Stream: TSmbBufferedFileStream;
  Buffer: array[0..3] of Byte;
  Count: LongInt;
begin
  FileId:=SampleFileId;
  Transport:=TFakeTransport.CreateQueue([
    BuildSyntheticNegotiateResponse(0),
    BuildSyntheticSessionSetupResponse(1, $7777888899990001, SpnegoWrapNtlmNegTokenResp(BuildSyntheticNtlmChallenge)),
    BuildSyntheticSessionSetupSuccess(2, $7777888899990001),
    BuildSyntheticTreeConnectResponse(3, $7777888899990001, $5678),
    BuildSyntheticCreateResponse(4, $7777888899990001, $5678, FileId, 8),
    BuildSyntheticQueryInfoResponse(5, $7777888899990001, $5678, 8, 8),
    BuildSyntheticReadResponse(6, $7777888899990001, $5678, Bytes([$01, $02, $03, $04])),
    BuildSyntheticReadResponse(7, $7777888899990001, $5678, Bytes([$05, $06, $07, $08])),
    BuildSyntheticCloseResponse(8, $7777888899990001, $5678)
  ]);
  TransportIntf:=Transport;
  Client:=TSmbClient.Create(TransportIntf, TPureSmbCryptoProvider.Create);
  try
    Client.Connect('server.test');
    Client.Negotiate;
    Client.Login('Domain', 'User', 'Password');
    Client.OpenShare('media');

    BaseStream:=TSmbFileStream.Create(Client, '\Movies\sample.txt');
    Stream:=TSmbBufferedFileStream.Create(BaseStream, 4, True);
    try
      Count:=Stream.Read(Buffer, 2);
      AssertEqualsInt(2, Count, 'SMB buffered stream first read count failed.');
      AssertEqualsInt(1, Buffer[0], 'SMB buffered stream first byte failed.');
      AssertEqualsInt(2, Buffer[1], 'SMB buffered stream second byte failed.');
      Count:=Stream.Read(Buffer, 2);
      AssertEqualsInt(2, Count, 'SMB buffered stream buffer-hit read count failed.');
      AssertEqualsInt(3, Buffer[0], 'SMB buffered stream third byte failed.');
      AssertEqualsInt(4, Buffer[1], 'SMB buffered stream fourth byte failed.');
      Stream.Seek(4, soBeginning);
      Count:=Stream.Read(Buffer, 4);
      AssertEqualsInt(4, Count, 'SMB buffered stream second fill count failed.');
      AssertEqualsInt(5, Buffer[0], 'SMB buffered stream fifth byte failed.');
      AssertEqualsInt(8, Buffer[3], 'SMB buffered stream eighth byte failed.');
    finally
      Stream.Free;
    end;
  finally
    Client.Free;
  end;
end;

begin
  try
    TestBufferEndianWrite;
    TestBufferEndianRead;
    TestBufferBytesAndUtf16;
    TestBufferBoundsChecking;
    TestPacketHeaderEncodeDecode;
    TestPacketHeaderRejectsInvalid;
    TestStatusAndDialectHelpers;
    TestDirectTcpFraming;
    TestPathHelpers;
    TestCryptoVectors;
    TestNegotiateRequest;
    TestNegotiateRequestSmb311Context;
    TestNegotiateResponseParse;
    TestNtlmNegotiateAndChallenge;
    TestNtlmV2Response;
    TestNtlmAuthenticate;
    TestSpnegoWrapAndExtract;
    TestSessionSetupMessage;
    TestTreeConnectMessage;
    TestFileMessages;
    TestQueryDirectoryMessage;
    TestClientNegotiate;
    TestClientNegotiateRejectsOutsideProtocolRange;
    TestClientBeginSessionSetup;
    TestClientCompleteSessionSetup;
    TestClientLogin;
    TestClientGuestLogin;
    TestClientOpenShare;
    TestClientSigningRequiredSignsTreeConnect;
    TestClientSmb3SigningRequiredSignsTreeConnect;
    TestClientSmb311SigningRequiredSignsTreeConnect;
    TestClientSigningRejectsBadResponseSignature;
    TestClientSmb311EncryptedTransformGcmAfterShareConnect;
    TestClientSmb302EncryptedTransformCcmAfterShareConnect;
    TestClientFileLifecycle;
    TestClientChunkedReadAndCloseShare;
    TestClientMultiCreditReadUsesLargerChunk;
    TestClientExistsHelpers;
    TestClientListDirectory;
    TestSmbFileStream;
    TestSmbBufferedFileStream;

    Writeln('PasSMB tests passed.');
  except
    on E: Exception do
    begin
      Writeln('PasSMB tests failed: ', E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
