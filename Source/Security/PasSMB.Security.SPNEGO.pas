unit PasSMB.Security.SPNEGO;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions;

function SpnegoWrapNtlmNegTokenInit(const ANtlmToken: TBytes): TBytes;
function SpnegoWrapNtlmNegTokenResp(const ANtlmToken: TBytes): TBytes;
function SpnegoExtractNtlmToken(const ASpnegoToken: TBytes): TBytes;

implementation

const
  ASN1_SEQUENCE = UInt8($30);
  ASN1_OBJECT_IDENTIFIER = UInt8($06);
  ASN1_OCTET_STRING = UInt8($04);
  ASN1_APPLICATION_0 = UInt8($60);
  ASN1_CONTEXT_0 = UInt8($A0);
  ASN1_CONTEXT_1 = UInt8($A1);
  ASN1_CONTEXT_2 = UInt8($A2);

function DerBytes(const AValues: array of Byte): TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, Length(AValues));

  for I:=0 to Length(AValues) - 1 do
    Result[I]:=AValues[I];
end;

procedure DerWriteLength(AWriter: TSmbBufferWriter; ALength: Integer);
begin
  if ALength < 0 then
    raise ESmbProtocolError.Create('DER length is negative');

  if ALength < 128 then
    AWriter.WriteUInt8(UInt8(ALength))
  else
  if ALength <= $FF then
  begin
    AWriter.WriteUInt8($81);
    AWriter.WriteUInt8(UInt8(ALength));
  end else
  if ALength <= $FFFF then
  begin
    AWriter.WriteUInt8($82);
    AWriter.WriteUInt8(UInt8((ALength SHR 8) AND $FF));
    AWriter.WriteUInt8(UInt8(ALength AND $FF));
  end else
    raise ESmbProtocolError.Create('DER length is too large');
end;

function DerTlv(ATag: UInt8; const AValue: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt8(ATag);
    DerWriteLength(Writer, Length(AValue));
    Writer.WriteBytes(AValue);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function DerConcat(const AFirst, ASecond: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(AFirst);
    Writer.WriteBytes(ASecond);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function DerConcat3(const AFirst, ASecond, AThird: TBytes): TBytes;
var
  Writer: TSmbBufferWriter;
begin
  Result:=nil;

  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteBytes(AFirst);
    Writer.WriteBytes(ASecond);
    Writer.WriteBytes(AThird);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

function SpnegoOid: TBytes;
begin
  Result:=DerTlv(ASN1_OBJECT_IDENTIFIER, DerBytes([$2B, $06, $01, $05, $05, $02]));
end;

function NtlmOid: TBytes;
begin
  Result:=DerTlv(ASN1_OBJECT_IDENTIFIER, DerBytes([$2B, $06, $01, $04, $01, $82, $37, $02, $02, $0A]));
end;

function SpnegoWrapNtlmNegTokenInit(const ANtlmToken: TBytes): TBytes;
var
  MechTypes: TBytes;
  MechToken: TBytes;
  NegTokenInit: TBytes;
  InitialToken: TBytes;
begin
  MechTypes:=DerTlv(ASN1_CONTEXT_0, DerTlv(ASN1_SEQUENCE, NtlmOid));
  MechToken:=DerTlv(ASN1_CONTEXT_2, DerTlv(ASN1_OCTET_STRING, ANtlmToken));
  NegTokenInit:=DerTlv(ASN1_CONTEXT_0, DerTlv(ASN1_SEQUENCE, DerConcat(MechTypes, MechToken)));
  InitialToken:=DerConcat(SpnegoOid, NegTokenInit);
  Result:=DerTlv(ASN1_APPLICATION_0, InitialToken);
end;

function SpnegoWrapNtlmNegTokenResp(const ANtlmToken: TBytes): TBytes;
var
  ResponseToken: TBytes;
begin
  ResponseToken:=DerTlv(ASN1_CONTEXT_2, DerTlv(ASN1_OCTET_STRING, ANtlmToken));
  Result:=DerTlv(ASN1_CONTEXT_1, DerTlv(ASN1_SEQUENCE, ResponseToken));
end;

function SpnegoExtractNtlmToken(const ASpnegoToken: TBytes): TBytes;
var
  I: Integer;
begin
  Result:=nil;

  for I:=0 to Length(ASpnegoToken) - 8 do
  begin
    if (ASpnegoToken[I] = $4E) AND
      (ASpnegoToken[I + 1] = $54) AND
      (ASpnegoToken[I + 2] = $4C) AND
      (ASpnegoToken[I + 3] = $4D) AND
      (ASpnegoToken[I + 4] = $53) AND
      (ASpnegoToken[I + 5] = $53) AND
      (ASpnegoToken[I + 6] = $50) AND
      (ASpnegoToken[I + 7] = $00) then
    begin
      Result:=Copy(ASpnegoToken, I, Length(ASpnegoToken) - I);
      Exit;
    end;
  end;

  raise ESmbAuthError.Create(0, 'SPNEGO token does not contain an NTLMSSP token');
end;

end.
