program PasSMB.Tests.Buffer;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

{$APPTYPE CONSOLE}

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions;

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

function UnicodePair: string;
begin
  Result:='';
  SetLength(Result, 2);
  Result[1]:=Char($00E4);
  Result[2]:=Char($6D4B);
end;

procedure TestEndianWrite;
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
    AssertEqualsInt(15, Writer.Position, 'Writer position failed.');
  finally
    Writer.Free;
  end;
end;

procedure TestEndianRead;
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

procedure TestBytesAndUtf16;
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

procedure TestAlignAndPatch;
var
  Writer: TSmbBufferWriter;
begin
  Writer:=TSmbBufferWriter.Create;
  try
    Writer.WriteUInt8($11);
    Writer.Align(4);
    Writer.WriteUInt32(0);
    Writer.PatchUInt16(1, $2233);
    Writer.PatchUInt32(4, $44556677);

    AssertBytesEqual(Bytes([$11, $33, $22, $00, $77, $66, $55, $44]), Writer.ToBytes, 'Align or patch failed.');
  finally
    Writer.Free;
  end;
end;

procedure TestBoundsChecking;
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

  Reader:=TSmbBufferReader.Create(Bytes([$41, $00, $42]));
  try
    try
      Reader.ReadUtf16LeString(3);
      Fail('Odd UTF-16 byte count did not fail. Expected ESmbBufferError.');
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

begin
  try
    TestEndianWrite;
    TestEndianRead;
    TestBytesAndUtf16;
    TestAlignAndPatch;
    TestBoundsChecking;

    Writeln('PasSMB buffer tests passed.');
  except
    on E: Exception do
    begin
      Writeln('PasSMB buffer tests failed: ', E.ClassName, ': ', E.Message);
      Halt(1);
    end;
  end;
end.
