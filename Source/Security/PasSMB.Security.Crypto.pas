unit PasSMB.Security.Crypto;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions;

type
  ISmbCryptoProvider = interface
    ['{43368E9F-56DE-48C2-AF03-02F40E8661DE}']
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

  TPureSmbCryptoProvider = class(TInterfacedObject, ISmbCryptoProvider)
  public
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

function SmbConcatBytes(const AFirst, ASecond: TBytes): TBytes;

implementation

type
  THashState = array[0..3] of UInt32;
  TSha256State = array[0..7] of UInt32;
  TSha512State = array[0..7] of UInt64;

function SmbConcatBytes(const AFirst, ASecond: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AFirst) + Length(ASecond));

  for I:=0 to Length(AFirst) - 1 do
    Result[I]:=AFirst[I];

  for I:=0 to Length(ASecond) - 1 do
    Result[Length(AFirst) + I]:=ASecond[I];
end;

function RotateLeft(AValue: UInt32; ACount: UInt8): UInt32;
begin
  Result:=(AValue SHL ACount) OR (AValue SHR (32 - ACount));
end;

function ReadUInt32Le(const AData: TBytes; AOffset: Integer): UInt32;
begin
  Result:=UInt32(AData[AOffset]) OR
    (UInt32(AData[AOffset + 1]) SHL 8) OR
    (UInt32(AData[AOffset + 2]) SHL 16) OR
    (UInt32(AData[AOffset + 3]) SHL 24);
end;

function ReadUInt32Be(const AData: TBytes; AOffset: Integer): UInt32;
begin
  Result:=(UInt32(AData[AOffset]) SHL 24) OR
    (UInt32(AData[AOffset + 1]) SHL 16) OR
    (UInt32(AData[AOffset + 2]) SHL 8) OR
    UInt32(AData[AOffset + 3]);
end;

function ReadUInt64Be(const AData: TBytes; AOffset: Integer): UInt64;
begin
  Result:=(UInt64(AData[AOffset]) SHL 56) OR
    (UInt64(AData[AOffset + 1]) SHL 48) OR
    (UInt64(AData[AOffset + 2]) SHL 40) OR
    (UInt64(AData[AOffset + 3]) SHL 32) OR
    (UInt64(AData[AOffset + 4]) SHL 24) OR
    (UInt64(AData[AOffset + 5]) SHL 16) OR
    (UInt64(AData[AOffset + 6]) SHL 8) OR
    UInt64(AData[AOffset + 7]);
end;

procedure WriteUInt32Le(AWriter: TSmbBufferWriter; AValue: UInt32);
begin
  AWriter.WriteUInt32(AValue);
end;

function PadHashMessage(const AData: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  BitLength: UInt64;
  PaddingLength: Integer;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(AData);
    Writer.WriteUInt8($80);

    PaddingLength:=(56 - (Writer.Position MOD 64) + 64) MOD 64;
    Writer.WriteZeroes(PaddingLength);

    BitLength:=UInt64(Length(AData)) * 8;
    Writer.WriteUInt64(BitLength);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function PadSha256Message(const AData: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  BitLength: UInt64;
  PaddingLength: Integer;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(AData);
    Writer.WriteUInt8($80);

    PaddingLength:=(56 - (Writer.Position MOD 64) + 64) MOD 64;
    Writer.WriteZeroes(PaddingLength);

    BitLength:=UInt64(Length(AData)) * 8;
    Writer.WriteUInt8(UInt8((BitLength SHR 56) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 48) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 40) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 32) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 24) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 16) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 8) AND $FF));
    Writer.WriteUInt8(UInt8(BitLength AND $FF));
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function PadSha512Message(const AData: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
  BitLength: UInt64;
  PaddingLength: Integer;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(AData);
    Writer.WriteUInt8($80);

    PaddingLength:=(112 - (Writer.Position MOD 128) + 128) MOD 128;
    Writer.WriteZeroes(PaddingLength);

    Writer.WriteUInt64(0);
    BitLength:=UInt64(Length(AData)) * 8;
    Writer.WriteUInt8(UInt8((BitLength SHR 56) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 48) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 40) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 32) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 24) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 16) AND $FF));
    Writer.WriteUInt8(UInt8((BitLength SHR 8) AND $FF));
    Writer.WriteUInt8(UInt8(BitLength AND $FF));
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Md4F(X, Y, Z: UInt32): UInt32;
begin
  Result:=(X AND Y) OR ((NOT X) AND Z);
end;

function Md4G(X, Y, Z: UInt32): UInt32;
begin
  Result:=(X AND Y) OR (X AND Z) OR (Y AND Z);
end;

function Md4H(X, Y, Z: UInt32): UInt32;
begin
  Result:=X XOR Y XOR Z;
end;

procedure Md4Round1(var A: UInt32; B, C, D, X: UInt32; S: UInt8);
begin
  A:=RotateLeft(A + Md4F(B, C, D) + X, S);
end;

procedure Md4Round2(var A: UInt32; B, C, D, X: UInt32; S: UInt8);
begin
  A:=RotateLeft(A + Md4G(B, C, D) + X + UInt32($5A827999), S);
end;

procedure Md4Round3(var A: UInt32; B, C, D, X: UInt32; S: UInt8);
begin
  A:=RotateLeft(A + Md4H(B, C, D) + X + UInt32($6ED9EBA1), S);
end;

function TPureSmbCryptoProvider.Md4(const AData: TBytes): TBytes;
var
  Padded: TBytes;
  X: array[0..15] of UInt32;
  State: THashState;
  A: UInt32;
  B: UInt32;
  C: UInt32;
  D: UInt32;
  Offset: Integer;
  I: Integer;
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Padded:=PadHashMessage(AData);
  State[0]:=$67452301;
  State[1]:=$EFCDAB89;
  State[2]:=$98BADCFE;
  State[3]:=$10325476;
  Offset:=0;

  while Offset < Length(Padded) do
  begin
    for I:=0 to 15 do
      X[I]:=ReadUInt32Le(Padded, Offset + (I * 4));

    A:=State[0];
    B:=State[1];
    C:=State[2];
    D:=State[3];

    Md4Round1(A, B, C, D, X[0], 3);  Md4Round1(D, A, B, C, X[1], 7);  Md4Round1(C, D, A, B, X[2], 11);  Md4Round1(B, C, D, A, X[3], 19);
    Md4Round1(A, B, C, D, X[4], 3);  Md4Round1(D, A, B, C, X[5], 7);  Md4Round1(C, D, A, B, X[6], 11);  Md4Round1(B, C, D, A, X[7], 19);
    Md4Round1(A, B, C, D, X[8], 3);  Md4Round1(D, A, B, C, X[9], 7);  Md4Round1(C, D, A, B, X[10], 11); Md4Round1(B, C, D, A, X[11], 19);
    Md4Round1(A, B, C, D, X[12], 3); Md4Round1(D, A, B, C, X[13], 7); Md4Round1(C, D, A, B, X[14], 11); Md4Round1(B, C, D, A, X[15], 19);

    Md4Round2(A, B, C, D, X[0], 3);  Md4Round2(D, A, B, C, X[4], 5);  Md4Round2(C, D, A, B, X[8], 9);  Md4Round2(B, C, D, A, X[12], 13);
    Md4Round2(A, B, C, D, X[1], 3);  Md4Round2(D, A, B, C, X[5], 5);  Md4Round2(C, D, A, B, X[9], 9);  Md4Round2(B, C, D, A, X[13], 13);
    Md4Round2(A, B, C, D, X[2], 3);  Md4Round2(D, A, B, C, X[6], 5);  Md4Round2(C, D, A, B, X[10], 9); Md4Round2(B, C, D, A, X[14], 13);
    Md4Round2(A, B, C, D, X[3], 3);  Md4Round2(D, A, B, C, X[7], 5);  Md4Round2(C, D, A, B, X[11], 9); Md4Round2(B, C, D, A, X[15], 13);

    Md4Round3(A, B, C, D, X[0], 3);  Md4Round3(D, A, B, C, X[8], 9);  Md4Round3(C, D, A, B, X[4], 11);  Md4Round3(B, C, D, A, X[12], 15);
    Md4Round3(A, B, C, D, X[2], 3);  Md4Round3(D, A, B, C, X[10], 9); Md4Round3(C, D, A, B, X[6], 11);  Md4Round3(B, C, D, A, X[14], 15);
    Md4Round3(A, B, C, D, X[1], 3);  Md4Round3(D, A, B, C, X[9], 9);  Md4Round3(C, D, A, B, X[5], 11);  Md4Round3(B, C, D, A, X[13], 15);
    Md4Round3(A, B, C, D, X[3], 3);  Md4Round3(D, A, B, C, X[11], 9); Md4Round3(C, D, A, B, X[7], 11);  Md4Round3(B, C, D, A, X[15], 15);

    State[0]:=State[0] + A;
    State[1]:=State[1] + B;
    State[2]:=State[2] + C;
    State[3]:=State[3] + D;
    Inc(Offset, 64);
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    for I:=0 to 3 do
      WriteUInt32Le(Writer, State[I]);

    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Md5F(X, Y, Z: UInt32): UInt32;
begin
  Result:=(X AND Y) OR ((NOT X) AND Z);
end;

function Md5G(X, Y, Z: UInt32): UInt32;
begin
  Result:=(X AND Z) OR (Y AND (NOT Z));
end;

function Md5H(X, Y, Z: UInt32): UInt32;
begin
  Result:=X XOR Y XOR Z;
end;

function Md5I(X, Y, Z: UInt32): UInt32;
begin
  Result:=Y XOR (X OR (NOT Z));
end;

procedure Md5Step(var A: UInt32; B, C, D, X, T: UInt32; S: UInt8; AKind: Integer);
var
  F: UInt32;
begin
  F:=0;

  case AKind of
    1: F:=Md5F(B, C, D);
    2: F:=Md5G(B, C, D);
    3: F:=Md5H(B, C, D);
    4: F:=Md5I(B, C, D);
  end;

  A:=B + RotateLeft(A + F + X + T, S);
end;

function TPureSmbCryptoProvider.Md5(const AData: TBytes): TBytes;
const
  S: array[0..63] of UInt8 = (
    7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
    5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
    6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
  );
  K: array[0..63] of UInt32 = (
    $D76AA478, $E8C7B756, $242070DB, $C1BDCEEE, $F57C0FAF, $4787C62A, $A8304613, $FD469501,
    $698098D8, $8B44F7AF, $FFFF5BB1, $895CD7BE, $6B901122, $FD987193, $A679438E, $49B40821,
    $F61E2562, $C040B340, $265E5A51, $E9B6C7AA, $D62F105D, $02441453, $D8A1E681, $E7D3FBC8,
    $21E1CDE6, $C33707D6, $F4D50D87, $455A14ED, $A9E3E905, $FCEFA3F8, $676F02D9, $8D2A4C8A,
    $FFFA3942, $8771F681, $6D9D6122, $FDE5380C, $A4BEEA44, $4BDECFA9, $F6BB4B60, $BEBFBC70,
    $289B7EC6, $EAA127FA, $D4EF3085, $04881D05, $D9D4D039, $E6DB99E5, $1FA27CF8, $C4AC5665,
    $F4292244, $432AFF97, $AB9423A7, $FC93A039, $655B59C3, $8F0CCC92, $FFEFF47D, $85845DD1,
    $6FA87E4F, $FE2CE6E0, $A3014314, $4E0811A1, $F7537E82, $BD3AF235, $2AD7D2BB, $EB86D391
  );
var
  Padded: TBytes;
  X: array[0..15] of UInt32;
  State: THashState;
  A: UInt32;
  B: UInt32;
  C: UInt32;
  D: UInt32;
  Offset: Integer;
  I: Integer;
  G: Integer;
  Kind: Integer;
  Temp: UInt32;
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Padded:=PadHashMessage(AData);
  State[0]:=$67452301;
  State[1]:=$EFCDAB89;
  State[2]:=$98BADCFE;
  State[3]:=$10325476;
  Offset:=0;

  while Offset < Length(Padded) do
  begin
    for I:=0 to 15 do
      X[I]:=ReadUInt32Le(Padded, Offset + (I * 4));

    A:=State[0];
    B:=State[1];
    C:=State[2];
    D:=State[3];

    for I:=0 to 63 do
    begin
      if I < 16 then
      begin
        G:=I;
        Kind:=1;
      end else
      if I < 32 then
      begin
        G:=(5 * I + 1) MOD 16;
        Kind:=2;
      end else
      if I < 48 then
      begin
        G:=(3 * I + 5) MOD 16;
        Kind:=3;
      end else
      begin
        G:=(7 * I) MOD 16;
        Kind:=4;
      end;

      Md5Step(A, B, C, D, X[G], K[I], S[I], Kind);
      Temp:=D;
      D:=C;
      C:=B;
      B:=A;
      A:=Temp;
    end;

    State[0]:=State[0] + A;
    State[1]:=State[1] + B;
    State[2]:=State[2] + C;
    State[3]:=State[3] + D;
    Inc(Offset, 64);
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    for I:=0 to 3 do
      WriteUInt32Le(Writer, State[I]);

    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function TPureSmbCryptoProvider.HmacMd5(const AKey, AData: TBytes): TBytes;
var
  KeyBlock: TBytes;
  InnerPad: TBytes;
  OuterPad: TBytes;
  InnerHash: TBytes;
  I: Integer;
begin
  Result:=nil;

  if Length(AKey) > 64 then
    KeyBlock:=Md5(AKey)
  else
    KeyBlock:=Copy(AKey, 0, Length(AKey));

  SetLength(KeyBlock, 64);
  SetLength(InnerPad, 64);
  SetLength(OuterPad, 64);

  for I:=0 to 63 do
  begin
    InnerPad[I]:=KeyBlock[I] XOR $36;
    OuterPad[I]:=KeyBlock[I] XOR $5C;
  end;

  InnerHash:=Md5(SmbConcatBytes(InnerPad, AData));
  Result:=Md5(SmbConcatBytes(OuterPad, InnerHash));
end;

function RotateRight64(AValue: UInt64; ACount: UInt8): UInt64;
begin
  Result:=(AValue SHR ACount) OR (AValue SHL (64 - ACount));
end;

function RotateRight(AValue: UInt32; ACount: UInt8): UInt32;
begin
  Result:=(AValue SHR ACount) OR (AValue SHL (32 - ACount));
end;

function Sha512Ch(X, Y, Z: UInt64): UInt64;
begin
  Result:=(X AND Y) XOR ((NOT X) AND Z);
end;

function Sha512Maj(X, Y, Z: UInt64): UInt64;
begin
  Result:=(X AND Y) XOR (X AND Z) XOR (Y AND Z);
end;

function Sha512BigSigma0(X: UInt64): UInt64;
begin
  Result:=RotateRight64(X, 28) XOR RotateRight64(X, 34) XOR RotateRight64(X, 39);
end;

function Sha512BigSigma1(X: UInt64): UInt64;
begin
  Result:=RotateRight64(X, 14) XOR RotateRight64(X, 18) XOR RotateRight64(X, 41);
end;

function Sha512SmallSigma0(X: UInt64): UInt64;
begin
  Result:=RotateRight64(X, 1) XOR RotateRight64(X, 8) XOR (X SHR 7);
end;

function Sha512SmallSigma1(X: UInt64): UInt64;
begin
  Result:=RotateRight64(X, 19) XOR RotateRight64(X, 61) XOR (X SHR 6);
end;

function TPureSmbCryptoProvider.Sha512(const AData: TBytes): TBytes;
const
  K: array[0..79] of UInt64 = (
    $428A2F98D728AE22, $7137449123EF65CD, $B5C0FBCFEC4D3B2F, $E9B5DBA58189DBBC,
    $3956C25BF348B538, $59F111F1B605D019, $923F82A4AF194F9B, $AB1C5ED5DA6D8118,
    $D807AA98A3030242, $12835B0145706FBE, $243185BE4EE4B28C, $550C7DC3D5FFB4E2,
    $72BE5D74F27B896F, $80DEB1FE3B1696B1, $9BDC06A725C71235, $C19BF174CF692694,
    $E49B69C19EF14AD2, $EFBE4786384F25E3, $0FC19DC68B8CD5B5, $240CA1CC77AC9C65,
    $2DE92C6F592B0275, $4A7484AA6EA6E483, $5CB0A9DCBD41FBD4, $76F988DA831153B5,
    $983E5152EE66DFAB, $A831C66D2DB43210, $B00327C898FB213F, $BF597FC7BEEF0EE4,
    $C6E00BF33DA88FC2, $D5A79147930AA725, $06CA6351E003826F, $142929670A0E6E70,
    $27B70A8546D22FFC, $2E1B21385C26C926, $4D2C6DFC5AC42AED, $53380D139D95B3DF,
    $650A73548BAF63DE, $766A0ABB3C77B2A8, $81C2C92E47EDAEE6, $92722C851482353B,
    $A2BFE8A14CF10364, $A81A664BBC423001, $C24B8B70D0F89791, $C76C51A30654BE30,
    $D192E819D6EF5218, $D69906245565A910, $F40E35855771202A, $106AA07032BBD1B8,
    $19A4C116B8D2D0C8, $1E376C085141AB53, $2748774CDF8EEB99, $34B0BCB5E19B48A8,
    $391C0CB3C5C95A63, $4ED8AA4AE3418ACB, $5B9CCA4F7763E373, $682E6FF3D6B2B8A3,
    $748F82EE5DEFB2FC, $78A5636F43172F60, $84C87814A1F0AB72, $8CC702081A6439EC,
    $90BEFFFA23631E28, $A4506CEBDE82BDE9, $BEF9A3F7B2C67915, $C67178F2E372532B,
    $CA273ECEEA26619C, $D186B8C721C0C207, $EADA7DD6CDE0EB1E, $F57D4F7FEE6ED178,
    $06F067AA72176FBA, $0A637DC5A2C898A6, $113F9804BEF90DAE, $1B710B35131C471B,
    $28DB77F523047D84, $32CAAB7B40C72493, $3C9EBE0A15C9BEBC, $431D67C49C100D4C,
    $4CC5D4BECB3E42B6, $597F299CFC657E2A, $5FCB6FAB3AD6FAEC, $6C44198C4A475817
  );
var
  Padded: TBytes;
  H: TSha512State;
  W: array[0..79] of UInt64;
  A: UInt64;
  B: UInt64;
  C: UInt64;
  D: UInt64;
  E: UInt64;
  F: UInt64;
  G: UInt64;
  HH: UInt64;
  T1: UInt64;
  T2: UInt64;
  Offset: Integer;
  I: Integer;
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Padded:=PadSha512Message(AData);
  H[0]:=$6A09E667F3BCC908;
  H[1]:=$BB67AE8584CAA73B;
  H[2]:=$3C6EF372FE94F82B;
  H[3]:=$A54FF53A5F1D36F1;
  H[4]:=$510E527FADE682D1;
  H[5]:=$9B05688C2B3E6C1F;
  H[6]:=$1F83D9ABFB41BD6B;
  H[7]:=$5BE0CD19137E2179;
  Offset:=0;

  while Offset < Length(Padded) do
  begin
    for I:=0 to 15 do
      W[I]:=ReadUInt64Be(Padded, Offset + (I * 8));

    for I:=16 to 79 do
      W[I]:=Sha512SmallSigma1(W[I - 2]) + W[I - 7] + Sha512SmallSigma0(W[I - 15]) + W[I - 16];

    A:=H[0];
    B:=H[1];
    C:=H[2];
    D:=H[3];
    E:=H[4];
    F:=H[5];
    G:=H[6];
    HH:=H[7];

    for I:=0 to 79 do
    begin
      T1:=HH + Sha512BigSigma1(E) + Sha512Ch(E, F, G) + K[I] + W[I];
      T2:=Sha512BigSigma0(A) + Sha512Maj(A, B, C);
      HH:=G;
      G:=F;
      F:=E;
      E:=D + T1;
      D:=C;
      C:=B;
      B:=A;
      A:=T1 + T2;
    end;

    H[0]:=H[0] + A;
    H[1]:=H[1] + B;
    H[2]:=H[2] + C;
    H[3]:=H[3] + D;
    H[4]:=H[4] + E;
    H[5]:=H[5] + F;
    H[6]:=H[6] + G;
    H[7]:=H[7] + HH;
    Inc(Offset, 128);
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    for I:=0 to 7 do
    begin
      Writer.WriteUInt8(UInt8((H[I] SHR 56) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 48) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 40) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 32) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 24) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 16) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 8) AND $FF));
      Writer.WriteUInt8(UInt8(H[I] AND $FF));
    end;

    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function Sha256Ch(X, Y, Z: UInt32): UInt32;
begin
  Result:=(X AND Y) XOR ((NOT X) AND Z);
end;

function Sha256Maj(X, Y, Z: UInt32): UInt32;
begin
  Result:=(X AND Y) XOR (X AND Z) XOR (Y AND Z);
end;

function Sha256BigSigma0(X: UInt32): UInt32;
begin
  Result:=RotateRight(X, 2) XOR RotateRight(X, 13) XOR RotateRight(X, 22);
end;

function Sha256BigSigma1(X: UInt32): UInt32;
begin
  Result:=RotateRight(X, 6) XOR RotateRight(X, 11) XOR RotateRight(X, 25);
end;

function Sha256SmallSigma0(X: UInt32): UInt32;
begin
  Result:=RotateRight(X, 7) XOR RotateRight(X, 18) XOR (X SHR 3);
end;

function Sha256SmallSigma1(X: UInt32): UInt32;
begin
  Result:=RotateRight(X, 17) XOR RotateRight(X, 19) XOR (X SHR 10);
end;

function Sha256Digest(const AData: TBytes): TBytes;
const
  K: array[0..63] of UInt32 = (
    $428A2F98, $71374491, $B5C0FBCF, $E9B5DBA5, $3956C25B, $59F111F1, $923F82A4, $AB1C5ED5,
    $D807AA98, $12835B01, $243185BE, $550C7DC3, $72BE5D74, $80DEB1FE, $9BDC06A7, $C19BF174,
    $E49B69C1, $EFBE4786, $0FC19DC6, $240CA1CC, $2DE92C6F, $4A7484AA, $5CB0A9DC, $76F988DA,
    $983E5152, $A831C66D, $B00327C8, $BF597FC7, $C6E00BF3, $D5A79147, $06CA6351, $14292967,
    $27B70A85, $2E1B2138, $4D2C6DFC, $53380D13, $650A7354, $766A0ABB, $81C2C92E, $92722C85,
    $A2BFE8A1, $A81A664B, $C24B8B70, $C76C51A3, $D192E819, $D6990624, $F40E3585, $106AA070,
    $19A4C116, $1E376C08, $2748774C, $34B0BCB5, $391C0CB3, $4ED8AA4A, $5B9CCA4F, $682E6FF3,
    $748F82EE, $78A5636F, $84C87814, $8CC70208, $90BEFFFA, $A4506CEB, $BEF9A3F7, $C67178F2
  );
var
  Padded: TBytes;
  H: TSha256State;
  W: array[0..63] of UInt32;
  A: UInt32;
  B: UInt32;
  C: UInt32;
  D: UInt32;
  E: UInt32;
  F: UInt32;
  G: UInt32;
  HH: UInt32;
  T1: UInt32;
  T2: UInt32;
  Offset: Integer;
  I: Integer;
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Padded:=PadSha256Message(AData);
  H[0]:=$6A09E667;
  H[1]:=$BB67AE85;
  H[2]:=$3C6EF372;
  H[3]:=$A54FF53A;
  H[4]:=$510E527F;
  H[5]:=$9B05688C;
  H[6]:=$1F83D9AB;
  H[7]:=$5BE0CD19;
  Offset:=0;

  while Offset < Length(Padded) do
  begin
    for I:=0 to 15 do
      W[I]:=ReadUInt32Be(Padded, Offset + (I * 4));

    for I:=16 to 63 do
      W[I]:=Sha256SmallSigma1(W[I - 2]) + W[I - 7] + Sha256SmallSigma0(W[I - 15]) + W[I - 16];

    A:=H[0];
    B:=H[1];
    C:=H[2];
    D:=H[3];
    E:=H[4];
    F:=H[5];
    G:=H[6];
    HH:=H[7];

    for I:=0 to 63 do
    begin
      T1:=HH + Sha256BigSigma1(E) + Sha256Ch(E, F, G) + K[I] + W[I];
      T2:=Sha256BigSigma0(A) + Sha256Maj(A, B, C);
      HH:=G;
      G:=F;
      F:=E;
      E:=D + T1;
      D:=C;
      C:=B;
      B:=A;
      A:=T1 + T2;
    end;

    H[0]:=H[0] + A;
    H[1]:=H[1] + B;
    H[2]:=H[2] + C;
    H[3]:=H[3] + D;
    H[4]:=H[4] + E;
    H[5]:=H[5] + F;
    H[6]:=H[6] + G;
    H[7]:=H[7] + HH;
    Inc(Offset, 64);
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    for I:=0 to 7 do
    begin
      Writer.WriteUInt8(UInt8((H[I] SHR 24) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 16) AND $FF));
      Writer.WriteUInt8(UInt8((H[I] SHR 8) AND $FF));
      Writer.WriteUInt8(UInt8(H[I] AND $FF));
    end;

    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function TPureSmbCryptoProvider.HmacSha256(const AKey, AData: TBytes): TBytes;
var
  KeyBlock: TBytes;
  InnerPad: TBytes;
  OuterPad: TBytes;
  InnerHash: TBytes;
  I: Integer;
begin
  Result:=nil;

  if Length(AKey) > 64 then
    KeyBlock:=Sha256Digest(AKey)
  else
    KeyBlock:=Copy(AKey, 0, Length(AKey));

  SetLength(KeyBlock, 64);
  SetLength(InnerPad, 64);
  SetLength(OuterPad, 64);

  for I:=0 to 63 do
  begin
    InnerPad[I]:=KeyBlock[I] XOR $36;
    OuterPad[I]:=KeyBlock[I] XOR $5C;
  end;

  InnerHash:=Sha256Digest(SmbConcatBytes(InnerPad, AData));
  Result:=Sha256Digest(SmbConcatBytes(OuterPad, InnerHash));
end;

function AesGmul2(AValue: Byte): Byte;
begin
  Result:=Byte((AValue SHL 1) AND $FF);
  if (AValue AND $80) <> 0 then
    Result:=Result XOR $1B;
end;

function AesGmul3(AValue: Byte): Byte;
begin
  Result:=AesGmul2(AValue) XOR AValue;
end;

procedure AesSubBytes(var AState: array of Byte);
const
  SBox: array[0..255] of Byte = (
    $63, $7C, $77, $7B, $F2, $6B, $6F, $C5, $30, $01, $67, $2B, $FE, $D7, $AB, $76,
    $CA, $82, $C9, $7D, $FA, $59, $47, $F0, $AD, $D4, $A2, $AF, $9C, $A4, $72, $C0,
    $B7, $FD, $93, $26, $36, $3F, $F7, $CC, $34, $A5, $E5, $F1, $71, $D8, $31, $15,
    $04, $C7, $23, $C3, $18, $96, $05, $9A, $07, $12, $80, $E2, $EB, $27, $B2, $75,
    $09, $83, $2C, $1A, $1B, $6E, $5A, $A0, $52, $3B, $D6, $B3, $29, $E3, $2F, $84,
    $53, $D1, $00, $ED, $20, $FC, $B1, $5B, $6A, $CB, $BE, $39, $4A, $4C, $58, $CF,
    $D0, $EF, $AA, $FB, $43, $4D, $33, $85, $45, $F9, $02, $7F, $50, $3C, $9F, $A8,
    $51, $A3, $40, $8F, $92, $9D, $38, $F5, $BC, $B6, $DA, $21, $10, $FF, $F3, $D2,
    $CD, $0C, $13, $EC, $5F, $97, $44, $17, $C4, $A7, $7E, $3D, $64, $5D, $19, $73,
    $60, $81, $4F, $DC, $22, $2A, $90, $88, $46, $EE, $B8, $14, $DE, $5E, $0B, $DB,
    $E0, $32, $3A, $0A, $49, $06, $24, $5C, $C2, $D3, $AC, $62, $91, $95, $E4, $79,
    $E7, $C8, $37, $6D, $8D, $D5, $4E, $A9, $6C, $56, $F4, $EA, $65, $7A, $AE, $08,
    $BA, $78, $25, $2E, $1C, $A6, $B4, $C6, $E8, $DD, $74, $1F, $4B, $BD, $8B, $8A,
    $70, $3E, $B5, $66, $48, $03, $F6, $0E, $61, $35, $57, $B9, $86, $C1, $1D, $9E,
    $E1, $F8, $98, $11, $69, $D9, $8E, $94, $9B, $1E, $87, $E9, $CE, $55, $28, $DF,
    $8C, $A1, $89, $0D, $BF, $E6, $42, $68, $41, $99, $2D, $0F, $B0, $54, $BB, $16
  );
var
  I: Integer;
begin
  for I:=0 to 15 do
    AState[I]:=SBox[AState[I]];
end;

procedure AesShiftRows(var AState: array of Byte);
var
  Temp: Byte;
begin
  Temp:=AState[1];
  AState[1]:=AState[5];
  AState[5]:=AState[9];
  AState[9]:=AState[13];
  AState[13]:=Temp;

  Temp:=AState[2];
  AState[2]:=AState[10];
  AState[10]:=Temp;
  Temp:=AState[6];
  AState[6]:=AState[14];
  AState[14]:=Temp;

  Temp:=AState[15];
  AState[15]:=AState[11];
  AState[11]:=AState[7];
  AState[7]:=AState[3];
  AState[3]:=Temp;
end;

procedure AesMixColumns(var AState: array of Byte);
var
  C: Integer;
  A0: Byte;
  A1: Byte;
  A2: Byte;
  A3: Byte;
  Index: Integer;
begin
  for C:=0 to 3 do
  begin
    Index:=C * 4;
    A0:=AState[Index];
    A1:=AState[Index + 1];
    A2:=AState[Index + 2];
    A3:=AState[Index + 3];
    AState[Index]:=AesGmul2(A0) XOR AesGmul3(A1) XOR A2 XOR A3;
    AState[Index + 1]:=A0 XOR AesGmul2(A1) XOR AesGmul3(A2) XOR A3;
    AState[Index + 2]:=A0 XOR A1 XOR AesGmul2(A2) XOR AesGmul3(A3);
    AState[Index + 3]:=AesGmul3(A0) XOR A1 XOR A2 XOR AesGmul2(A3);
  end;
end;

procedure AesAddRoundKey(var AState: array of Byte; const ARoundKeys: TBytes; ARound: Integer);
var
  I: Integer;
begin
  for I:=0 to 15 do
    AState[I]:=AState[I] XOR ARoundKeys[(ARound * 16) + I];
end;

procedure AesKeyExpansionCore(var AWord: array of Byte; ARcon: Byte);
const
  SBox: array[0..255] of Byte = (
    $63, $7C, $77, $7B, $F2, $6B, $6F, $C5, $30, $01, $67, $2B, $FE, $D7, $AB, $76,
    $CA, $82, $C9, $7D, $FA, $59, $47, $F0, $AD, $D4, $A2, $AF, $9C, $A4, $72, $C0,
    $B7, $FD, $93, $26, $36, $3F, $F7, $CC, $34, $A5, $E5, $F1, $71, $D8, $31, $15,
    $04, $C7, $23, $C3, $18, $96, $05, $9A, $07, $12, $80, $E2, $EB, $27, $B2, $75,
    $09, $83, $2C, $1A, $1B, $6E, $5A, $A0, $52, $3B, $D6, $B3, $29, $E3, $2F, $84,
    $53, $D1, $00, $ED, $20, $FC, $B1, $5B, $6A, $CB, $BE, $39, $4A, $4C, $58, $CF,
    $D0, $EF, $AA, $FB, $43, $4D, $33, $85, $45, $F9, $02, $7F, $50, $3C, $9F, $A8,
    $51, $A3, $40, $8F, $92, $9D, $38, $F5, $BC, $B6, $DA, $21, $10, $FF, $F3, $D2,
    $CD, $0C, $13, $EC, $5F, $97, $44, $17, $C4, $A7, $7E, $3D, $64, $5D, $19, $73,
    $60, $81, $4F, $DC, $22, $2A, $90, $88, $46, $EE, $B8, $14, $DE, $5E, $0B, $DB,
    $E0, $32, $3A, $0A, $49, $06, $24, $5C, $C2, $D3, $AC, $62, $91, $95, $E4, $79,
    $E7, $C8, $37, $6D, $8D, $D5, $4E, $A9, $6C, $56, $F4, $EA, $65, $7A, $AE, $08,
    $BA, $78, $25, $2E, $1C, $A6, $B4, $C6, $E8, $DD, $74, $1F, $4B, $BD, $8B, $8A,
    $70, $3E, $B5, $66, $48, $03, $F6, $0E, $61, $35, $57, $B9, $86, $C1, $1D, $9E,
    $E1, $F8, $98, $11, $69, $D9, $8E, $94, $9B, $1E, $87, $E9, $CE, $55, $28, $DF,
    $8C, $A1, $89, $0D, $BF, $E6, $42, $68, $41, $99, $2D, $0F, $B0, $54, $BB, $16
  );
var
  Temp: Byte;
  I: Integer;
begin
  Temp:=AWord[0];
  AWord[0]:=AWord[1];
  AWord[1]:=AWord[2];
  AWord[2]:=AWord[3];
  AWord[3]:=Temp;

  for I:=0 to 3 do
    AWord[I]:=SBox[AWord[I]];

  AWord[0]:=AWord[0] XOR ARcon;
end;

function AesExpandKey128(const AKey: TBytes): TBytes;
const
  Rcon: array[1..10] of Byte = ($01, $02, $04, $08, $10, $20, $40, $80, $1B, $36);
var
  BytesGenerated: Integer;
  RconIteration: Integer;
  Temp: array[0..3] of Byte;
  I: Integer;
begin
  if Length(AKey) <> 16 then
    raise ESmbProtocolError.Create('AES-128 requires a 16-byte key');

  Result:=nil;
  SetLength(Result, 176);
  for I:=0 to 15 do
    Result[I]:=AKey[I];

  BytesGenerated:=16;
  RconIteration:=1;
  while BytesGenerated < 176 do
  begin
    for I:=0 to 3 do
      Temp[I]:=Result[BytesGenerated - 4 + I];

    if (BytesGenerated MOD 16) = 0 then
    begin
      AesKeyExpansionCore(Temp, Rcon[RconIteration]);
      Inc(RconIteration);
    end;

    for I:=0 to 3 do
    begin
      Result[BytesGenerated]:=Result[BytesGenerated - 16] XOR Temp[I];
      Inc(BytesGenerated);
    end;
  end;
end;

function AesEncryptBlock128(const AKey, ABlock: TBytes): TBytes;
var
  RoundKeys: TBytes;
  State: array[0..15] of Byte;
  Round: Integer;
  I: Integer;
begin
  if Length(ABlock) <> 16 then
    raise ESmbProtocolError.Create('AES block size must be 16 bytes');

  RoundKeys:=AesExpandKey128(AKey);
  for I:=0 to 15 do
    State[I]:=ABlock[I];

  AesAddRoundKey(State, RoundKeys, 0);
  for Round:=1 to 9 do
  begin
    AesSubBytes(State);
    AesShiftRows(State);
    AesMixColumns(State);
    AesAddRoundKey(State, RoundKeys, Round);
  end;

  AesSubBytes(State);
  AesShiftRows(State);
  AesAddRoundKey(State, RoundKeys, 10);

  Result:=nil;
  SetLength(Result, 16);
  for I:=0 to 15 do
    Result[I]:=State[I];
end;

function AesCmacShiftLeft(const ABlock: TBytes): TBytes;
var
  I: Integer;
  Carry: Byte;
  NextCarry: Byte;
begin
  Result:=nil;
  SetLength(Result, 16);
  Carry:=0;

  for I:=15 downto 0 do
  begin
    NextCarry:=(ABlock[I] AND $80) SHR 7;
    Result[I]:=Byte(((ABlock[I] SHL 1) AND $FF) OR Carry);
    Carry:=NextCarry;
  end;
end;

function AesCmacXorBlock(const ALeft, ARight: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, 16);
  for I:=0 to 15 do
    Result[I]:=ALeft[I] XOR ARight[I];
end;

function TPureSmbCryptoProvider.AesCmac(const AKey, AData: TBytes): TBytes;
var
  Zero: TBytes;
  L: TBytes;
  K1: TBytes;
  K2: TBytes;
  LastBlock: TBytes;
  X: TBytes;
  Y: TBytes;
  Block: TBytes;
  BlockCount: Integer;
  LastComplete: Boolean;
  I: Integer;
  Offset: Integer;
begin
  Result:=nil;

  if Length(AKey) <> 16 then
    raise ESmbProtocolError.Create('AES-CMAC requires a 16-byte key');

  SetLength(Zero, 16);
  L:=AesEncryptBlock128(AKey, Zero);
  K1:=AesCmacShiftLeft(L);
  if (L[0] AND $80) <> 0 then
    K1[15]:=K1[15] XOR $87;

  K2:=AesCmacShiftLeft(K1);
  if (K1[0] AND $80) <> 0 then
    K2[15]:=K2[15] XOR $87;

  if Length(AData) = 0 then
  begin
    BlockCount:=1;
    LastComplete:=False;
  end else
  begin
    BlockCount:=(Length(AData) + 15) DIV 16;
    LastComplete:=(Length(AData) MOD 16) = 0;
  end;

  SetLength(LastBlock, 16);
  if LastComplete then
  begin
    Offset:=(BlockCount - 1) * 16;
    for I:=0 to 15 do
      LastBlock[I]:=AData[Offset + I] XOR K1[I];
  end else
  begin
    Offset:=(BlockCount - 1) * 16;
    for I:=0 to 15 do
      LastBlock[I]:=0;

    for I:=0 to Length(AData) - Offset - 1 do
      LastBlock[I]:=AData[Offset + I];

    LastBlock[Length(AData) - Offset]:=$80;
    LastBlock:=AesCmacXorBlock(LastBlock, K2);
  end;

  SetLength(X, 16);
  for I:=0 to 15 do
    X[I]:=0;

  for I:=0 to BlockCount - 2 do
  begin
    Offset:=I * 16;
    Block:=Copy(AData, Offset, 16);
    Y:=AesCmacXorBlock(X, Block);
    X:=AesEncryptBlock128(AKey, Y);
  end;

  Y:=AesCmacXorBlock(X, LastBlock);
  Result:=AesEncryptBlock128(AKey, Y);
end;

function AesCcmXorBlock(const ALeft, ARight: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, 16);

  for I:=0 to 15 do
    Result[I]:=ALeft[I] XOR ARight[I];
end;

function AesCcmBuildBlock(const ANonce: TBytes; AFirstByte: Byte; ACounterOrLength: UInt32): TBytes;
var
  I: Integer;
begin
  Result:=nil;

  if Length(ANonce) <> 11 then
    raise ESmbProtocolError.Create('AES-CCM nonce must be 11 bytes for SMB3 AES-128-CCM');

  SetLength(Result, 16);
  Result[0]:=AFirstByte;
  for I:=0 to 10 do
    Result[1 + I]:=ANonce[I];
  Result[12]:=Byte((ACounterOrLength SHR 24) AND $FF);
  Result[13]:=Byte((ACounterOrLength SHR 16) AND $FF);
  Result[14]:=Byte((ACounterOrLength SHR 8) AND $FF);
  Result[15]:=Byte(ACounterOrLength AND $FF);
end;

function AesCcmMacBlock(const AKey, AX, ABlock: TBytes): TBytes;
begin
  Result:=AesEncryptBlock128(AKey, AesCcmXorBlock(AX, ABlock));
end;

function AesCcmComputeTag(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
var
  X: TBytes;
  Block: TBytes;
  S0: TBytes;
  Flags: Byte;
  Offset: Integer;
  I: Integer;
begin
  Result:=nil;

  if (ATagSize <> 16) then
    raise ESmbProtocolError.Create('AES-CCM tag size must be 16 bytes');
  if Length(APlainText) > High(UInt32) then
    raise ESmbProtocolError.Create('AES-CCM plaintext is too large');
  if Length(AAssociatedData) > 65279 then
    raise ESmbProtocolError.Create('AES-CCM associated data is too large for short encoding');

  Flags:=$40 OR Byte(((ATagSize - 2) DIV 2) SHL 3) OR $03;
  X:=AesEncryptBlock128(AKey, AesCcmBuildBlock(ANonce, Flags, UInt32(Length(APlainText))));

  if Length(AAssociatedData) > 0 then
  begin
    SetLength(Block, 16);
    Block[0]:=Byte((Length(AAssociatedData) SHR 8) AND $FF);
    Block[1]:=Byte(Length(AAssociatedData) AND $FF);
    Offset:=0;
    I:=2;
    while (I < 16) AND (Offset < Length(AAssociatedData)) do
    begin
      Block[I]:=AAssociatedData[Offset];
      Inc(I);
      Inc(Offset);
    end;
    X:=AesCcmMacBlock(AKey, X, Block);

    while Offset < Length(AAssociatedData) do
    begin
      SetLength(Block, 16);
      for I:=0 to 15 do
      begin
        if Offset < Length(AAssociatedData) then
        begin
          Block[I]:=AAssociatedData[Offset];
          Inc(Offset);
        end
        else
          Block[I]:=0;
      end;
      X:=AesCcmMacBlock(AKey, X, Block);
    end;
  end;

  Offset:=0;
  while Offset < Length(APlainText) do
  begin
    SetLength(Block, 16);
    for I:=0 to 15 do
    begin
      if Offset < Length(APlainText) then
      begin
        Block[I]:=APlainText[Offset];
        Inc(Offset);
      end
      else
        Block[I]:=0;
    end;
    X:=AesCcmMacBlock(AKey, X, Block);
  end;

  S0:=AesEncryptBlock128(AKey, AesCcmBuildBlock(ANonce, $03, 0));
  SetLength(Result, ATagSize);
  for I:=0 to ATagSize - 1 do
    Result[I]:=X[I] XOR S0[I];
end;

function TPureSmbCryptoProvider.Aes128CcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
var
  KeyStream: TBytes;
  Tag: TBytes;
  Counter: UInt32;
  Offset: Integer;
  I: Integer;
  Remaining: Integer;
begin
  Result:=nil;

  if Length(AKey) <> 16 then
    raise ESmbProtocolError.Create('AES-128-CCM requires a 16-byte key');

  Tag:=AesCcmComputeTag(AKey, ANonce, AAssociatedData, APlainText, ATagSize);
  SetLength(Result, Length(APlainText) + Length(Tag));

  Counter:=1;
  Offset:=0;
  while Offset < Length(APlainText) do
  begin
    KeyStream:=AesEncryptBlock128(AKey, AesCcmBuildBlock(ANonce, $03, Counter));
    Remaining:=Length(APlainText) - Offset;
    if Remaining > 16 then
      Remaining:=16;

    for I:=0 to Remaining - 1 do
      Result[Offset + I]:=APlainText[Offset + I] XOR KeyStream[I];

    Inc(Offset, Remaining);
    Inc(Counter);
  end;

  for I:=0 to Length(Tag) - 1 do
    Result[Length(APlainText) + I]:=Tag[I];
end;

function TPureSmbCryptoProvider.Aes128CcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
var
  KeyStream: TBytes;
  ExpectedTag: TBytes;
  Counter: UInt32;
  Offset: Integer;
  I: Integer;
  Remaining: Integer;
begin
  Result:=nil;

  if Length(AKey) <> 16 then
    raise ESmbProtocolError.Create('AES-128-CCM requires a 16-byte key');

  SetLength(Result, Length(ACipherText));
  Counter:=1;
  Offset:=0;
  while Offset < Length(ACipherText) do
  begin
    KeyStream:=AesEncryptBlock128(AKey, AesCcmBuildBlock(ANonce, $03, Counter));
    Remaining:=Length(ACipherText) - Offset;
    if Remaining > 16 then
      Remaining:=16;

    for I:=0 to Remaining - 1 do
      Result[Offset + I]:=ACipherText[Offset + I] XOR KeyStream[I];

    Inc(Offset, Remaining);
    Inc(Counter);
  end;

  ExpectedTag:=AesCcmComputeTag(AKey, ANonce, AAssociatedData, Result, Length(ATag));
  if Length(ExpectedTag) <> Length(ATag) then
    raise ESmbProtocolError.Create('AES-CCM tag size mismatch');

  for I:=0 to Length(ATag) - 1 do
    if ExpectedTag[I] <> ATag[I] then
      raise ESmbProtocolError.Create('AES-CCM authentication tag mismatch');
end;

function AesGcmXorBlock(const ALeft, ARight: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, 16);

  for I:=0 to 15 do
    Result[I]:=ALeft[I] XOR ARight[I];
end;

function AesGcmShiftRight(const ABlock: TBytes): TBytes;
var
  I: Integer;
  Carry: Byte;
  NextCarry: Byte;
begin
  Result:=nil;
  SetLength(Result, 16);
  Carry:=0;

  for I:=0 to 15 do
  begin
    NextCarry:=(ABlock[I] AND $01) SHL 7;
    Result[I]:=(ABlock[I] SHR 1) OR Carry;
    Carry:=NextCarry;
  end;
end;

function AesGcmMultiply(const AX, AY: TBytes): TBytes;
var
  Z: TBytes;
  V: TBytes;
  I: Integer;
  BitIndex: Integer;
  BitSet: Boolean;
  LeastBitSet: Boolean;
begin
  SetLength(Z, 16);
  V:=Copy(AY, 0, Length(AY));

  for I:=0 to 127 do
  begin
    BitIndex:=7 - (I MOD 8);
    BitSet:=((AX[I DIV 8] SHR BitIndex) AND $01) <> 0;
    if BitSet then
      Z:=AesGcmXorBlock(Z, V);

    LeastBitSet:=(V[15] AND $01) <> 0;
    V:=AesGcmShiftRight(V);
    if LeastBitSet then
      V[0]:=V[0] XOR $E1;
  end;

  Result:=Z;
end;

function AesGcmGhashBlock(const AH, AY, ABlock: TBytes): TBytes;
begin
  Result:=AesGcmMultiply(AesGcmXorBlock(AY, ABlock), AH);
end;

procedure AesGcmWriteUInt64Be(var ABlock: TBytes; AOffset: Integer; AValue: UInt64);
begin
  ABlock[AOffset]:=Byte((AValue SHR 56) AND $FF);
  ABlock[AOffset + 1]:=Byte((AValue SHR 48) AND $FF);
  ABlock[AOffset + 2]:=Byte((AValue SHR 40) AND $FF);
  ABlock[AOffset + 3]:=Byte((AValue SHR 32) AND $FF);
  ABlock[AOffset + 4]:=Byte((AValue SHR 24) AND $FF);
  ABlock[AOffset + 5]:=Byte((AValue SHR 16) AND $FF);
  ABlock[AOffset + 6]:=Byte((AValue SHR 8) AND $FF);
  ABlock[AOffset + 7]:=Byte(AValue AND $FF);
end;

function AesGcmGhash(const AH, AAssociatedData, ACipherText: TBytes): TBytes;
var
  Y: TBytes;
  Block: TBytes;
  Offset: Integer;
  I: Integer;
begin
  Result:=nil;
  SetLength(Y, 16);

  Offset:=0;
  while Offset < Length(AAssociatedData) do
  begin
    SetLength(Block, 16);
    for I:=0 to 15 do
      if Offset + I < Length(AAssociatedData) then
        Block[I]:=AAssociatedData[Offset + I]
      else
        Block[I]:=0;
    Y:=AesGcmGhashBlock(AH, Y, Block);
    Inc(Offset, 16);
  end;

  Offset:=0;
  while Offset < Length(ACipherText) do
  begin
    SetLength(Block, 16);
    for I:=0 to 15 do
      if Offset + I < Length(ACipherText) then
        Block[I]:=ACipherText[Offset + I]
      else
        Block[I]:=0;
    Y:=AesGcmGhashBlock(AH, Y, Block);
    Inc(Offset, 16);
  end;

  SetLength(Block, 16);
  AesGcmWriteUInt64Be(Block, 0, UInt64(Length(AAssociatedData)) * 8);
  AesGcmWriteUInt64Be(Block, 8, UInt64(Length(ACipherText)) * 8);
  Result:=AesGcmGhashBlock(AH, Y, Block);
end;

function AesGcmIncrementCounter(const ACounter: TBytes): TBytes;
var
  Value: UInt32;
  I: Integer;
begin
  Result:=Copy(ACounter, 0, Length(ACounter));
  Value:=(UInt32(Result[12]) SHL 24) OR (UInt32(Result[13]) SHL 16) OR (UInt32(Result[14]) SHL 8) OR UInt32(Result[15]);
  Inc(Value);
  Result[12]:=Byte((Value SHR 24) AND $FF);
  Result[13]:=Byte((Value SHR 16) AND $FF);
  Result[14]:=Byte((Value SHR 8) AND $FF);
  Result[15]:=Byte(Value AND $FF);

  for I:=0 to 11 do
    Result[I]:=ACounter[I];
end;

function AesGcmBuildJ0(const ANonce: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;

  if Length(ANonce) <> 12 then
    raise ESmbProtocolError.Create('AES-GCM nonce must be 12 bytes for SMB3 AES-128-GCM');

  SetLength(Result, 16);
  for I:=0 to 11 do
    Result[I]:=ANonce[I];
  Result[12]:=0;
  Result[13]:=0;
  Result[14]:=0;
  Result[15]:=1;
end;

function AesGcmComputeTag(const AKey, ANonce, AAssociatedData, ACipherText: TBytes; ATagSize: Integer): TBytes;
var
  H: TBytes;
  J0: TBytes;
  S: TBytes;
  E0: TBytes;
  Zero: TBytes;
  I: Integer;
begin
  Result:=nil;

  if ATagSize <> 16 then
    raise ESmbProtocolError.Create('AES-GCM tag size must be 16 bytes');

  SetLength(Zero, 16);
  H:=AesEncryptBlock128(AKey, Zero);
  J0:=AesGcmBuildJ0(ANonce);
  S:=AesGcmGhash(H, AAssociatedData, ACipherText);
  E0:=AesEncryptBlock128(AKey, J0);

  SetLength(Result, ATagSize);
  for I:=0 to ATagSize - 1 do
    Result[I]:=E0[I] XOR S[I];
end;

function TPureSmbCryptoProvider.Aes128GcmEncrypt(const AKey, ANonce, AAssociatedData, APlainText: TBytes; ATagSize: Integer): TBytes;
var
  J0: TBytes;
  Counter: TBytes;
  KeyStream: TBytes;
  CipherText: TBytes;
  Tag: TBytes;
  Offset: Integer;
  I: Integer;
  Remaining: Integer;
begin
  Result:=nil;

  if Length(AKey) <> 16 then
    raise ESmbProtocolError.Create('AES-128-GCM requires a 16-byte key');

  J0:=AesGcmBuildJ0(ANonce);
  Counter:=J0;
  SetLength(CipherText, Length(APlainText));
  Offset:=0;
  while Offset < Length(APlainText) do
  begin
    Counter:=AesGcmIncrementCounter(Counter);
    KeyStream:=AesEncryptBlock128(AKey, Counter);
    Remaining:=Length(APlainText) - Offset;
    if Remaining > 16 then
      Remaining:=16;

    for I:=0 to Remaining - 1 do
      CipherText[Offset + I]:=APlainText[Offset + I] XOR KeyStream[I];

    Inc(Offset, Remaining);
  end;

  Tag:=AesGcmComputeTag(AKey, ANonce, AAssociatedData, CipherText, ATagSize);
  SetLength(Result, Length(CipherText) + Length(Tag));
  for I:=0 to Length(CipherText) - 1 do
    Result[I]:=CipherText[I];
  for I:=0 to Length(Tag) - 1 do
    Result[Length(CipherText) + I]:=Tag[I];
end;

function TPureSmbCryptoProvider.Aes128GcmDecrypt(const AKey, ANonce, AAssociatedData, ACipherText, ATag: TBytes): TBytes;
var
  J0: TBytes;
  Counter: TBytes;
  KeyStream: TBytes;
  ExpectedTag: TBytes;
  Offset: Integer;
  I: Integer;
  Remaining: Integer;
begin
  Result:=nil;

  if Length(AKey) <> 16 then
    raise ESmbProtocolError.Create('AES-128-GCM requires a 16-byte key');

  ExpectedTag:=AesGcmComputeTag(AKey, ANonce, AAssociatedData, ACipherText, Length(ATag));
  if Length(ExpectedTag) <> Length(ATag) then
    raise ESmbProtocolError.Create('AES-GCM tag size mismatch');

  for I:=0 to Length(ATag) - 1 do
    if ExpectedTag[I] <> ATag[I] then
      raise ESmbProtocolError.Create('AES-GCM authentication tag mismatch');

  J0:=AesGcmBuildJ0(ANonce);
  Counter:=J0;
  SetLength(Result, Length(ACipherText));
  Offset:=0;
  while Offset < Length(ACipherText) do
  begin
    Counter:=AesGcmIncrementCounter(Counter);
    KeyStream:=AesEncryptBlock128(AKey, Counter);
    Remaining:=Length(ACipherText) - Offset;
    if Remaining > 16 then
      Remaining:=16;

    for I:=0 to Remaining - 1 do
      Result[Offset + I]:=ACipherText[Offset + I] XOR KeyStream[I];

    Inc(Offset, Remaining);
  end;
end;

function TPureSmbCryptoProvider.RandomBytes(ACount: Integer): TBytes;
var
  I: Integer;
begin
  Result:=nil;

  if ACount < 0 then
    raise ESmbProtocolError.Create('Random byte count is negative');

  SetLength(Result, ACount);
  Randomize;

  for I:=0 to ACount - 1 do
    Result[I]:=Byte(Random(256));
end;

end.
