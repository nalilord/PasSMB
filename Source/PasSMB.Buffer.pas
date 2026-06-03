unit PasSMB.Buffer;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Exceptions;

type
  TSmbBufferWriter = class
  private
    FData: TBytes;
    FPosition: Integer;

    procedure EnsureCapacity(ACapacity: Integer);
    procedure CheckPatchRange(AOffset, ACount: Integer);
  public
    constructor Create;

    procedure Clear;
    procedure WriteUInt8(AValue: UInt8);
    procedure WriteUInt16(AValue: UInt16);
    procedure WriteUInt32(AValue: UInt32);
    procedure WriteUInt64(AValue: UInt64);
    procedure WriteBytes(const ABytes: TBytes);
    procedure WriteUtf16LeString(const AValue: string);
    procedure WriteZeroes(ACount: Integer);
    procedure Align(ABoundary: Integer);
    procedure PatchUInt16(AOffset: Integer; AValue: UInt16);
    procedure PatchUInt32(AOffset: Integer; AValue: UInt32);
    function ToBytes: TBytes;
    function Position: Integer;
  end;

  TSmbBufferReader = class
  private
    FData: TBytes;
    FPosition: Integer;

    procedure CheckReadRange(ACount: Integer);
  public
    constructor Create(const AData: TBytes);

    function ReadUInt8: UInt8;
    function ReadUInt16: UInt16;
    function ReadUInt32: UInt32;
    function ReadUInt64: UInt64;
    function ReadBytes(ACount: Integer): TBytes;
    function ReadUtf16LeString(AByteCount: Integer): string;
    procedure Skip(ACount: Integer);
    procedure Seek(AOffset: Integer);
    function Position: Integer;
    function Size: Integer;
    function Remaining: Integer;
  end;

implementation

constructor TSmbBufferWriter.Create;
begin
  inherited Create;

  FData:=nil;
  FPosition:=0;
end;

procedure TSmbBufferWriter.EnsureCapacity(ACapacity: Integer);
var
  NewCapacity: Integer;
begin
  if ACapacity < 0 then
    raise ESmbBufferError.Create('Buffer capacity overflow');

  if Length(FData) >= ACapacity then
    Exit;

  NewCapacity:=Length(FData);
  if NewCapacity = 0 then
    NewCapacity:=256;

  while NewCapacity < ACapacity do
  begin
    if NewCapacity > (High(Integer) DIV 2) then
      NewCapacity:=ACapacity
    else
      NewCapacity:=NewCapacity * 2;
  end;

  SetLength(FData, NewCapacity);
end;

procedure TSmbBufferWriter.CheckPatchRange(AOffset, ACount: Integer);
begin
  if AOffset < 0 then
    raise ESmbBufferError.Create('Patch offset is negative');

  if ACount < 0 then
    raise ESmbBufferError.Create('Patch count is negative');

  if AOffset > FPosition - ACount then
    raise ESmbBufferError.Create('Patch range is outside the written buffer');
end;

procedure TSmbBufferWriter.Clear;
begin
  FData:=nil;
  FPosition:=0;
end;

procedure TSmbBufferWriter.WriteUInt8(AValue: UInt8);
begin
  EnsureCapacity(FPosition + 1);
  FData[FPosition]:=AValue;
  Inc(FPosition);
end;

procedure TSmbBufferWriter.WriteUInt16(AValue: UInt16);
begin
  EnsureCapacity(FPosition + 2);
  FData[FPosition]:=UInt8(AValue AND $FF);
  FData[FPosition + 1]:=UInt8((AValue SHR 8) AND $FF);
  Inc(FPosition, 2);
end;

procedure TSmbBufferWriter.WriteUInt32(AValue: UInt32);
begin
  EnsureCapacity(FPosition + 4);
  FData[FPosition]:=UInt8(AValue AND $FF);
  FData[FPosition + 1]:=UInt8((AValue SHR 8) AND $FF);
  FData[FPosition + 2]:=UInt8((AValue SHR 16) AND $FF);
  FData[FPosition + 3]:=UInt8((AValue SHR 24) AND $FF);
  Inc(FPosition, 4);
end;

procedure TSmbBufferWriter.WriteUInt64(AValue: UInt64);
begin
  EnsureCapacity(FPosition + 8);
  FData[FPosition]:=UInt8(AValue AND $FF);
  FData[FPosition + 1]:=UInt8((AValue SHR 8) AND $FF);
  FData[FPosition + 2]:=UInt8((AValue SHR 16) AND $FF);
  FData[FPosition + 3]:=UInt8((AValue SHR 24) AND $FF);
  FData[FPosition + 4]:=UInt8((AValue SHR 32) AND $FF);
  FData[FPosition + 5]:=UInt8((AValue SHR 40) AND $FF);
  FData[FPosition + 6]:=UInt8((AValue SHR 48) AND $FF);
  FData[FPosition + 7]:=UInt8((AValue SHR 56) AND $FF);
  Inc(FPosition, 8);
end;

procedure TSmbBufferWriter.WriteBytes(const ABytes: TBytes);
var
  I: Integer;
begin
  if Length(ABytes) = 0 then
    Exit;

  EnsureCapacity(FPosition + Length(ABytes));

  for I:=0 to Length(ABytes) - 1 do
    FData[FPosition + I]:=ABytes[I];

  Inc(FPosition, Length(ABytes));
end;

procedure TSmbBufferWriter.WriteUtf16LeString(const AValue: string);
var
  I: Integer;
  CodeUnit: UInt16;
begin
  EnsureCapacity(FPosition + (Length(AValue) * 2));

  for I:=1 to Length(AValue) do
  begin
    CodeUnit:=Ord(AValue[I]);
    FData[FPosition]:=UInt8(CodeUnit AND $FF);
    FData[FPosition + 1]:=UInt8((CodeUnit SHR 8) AND $FF);
    Inc(FPosition, 2);
  end;
end;

procedure TSmbBufferWriter.WriteZeroes(ACount: Integer);
var
  I: Integer;
begin
  if ACount < 0 then
    raise ESmbBufferError.Create('Zero fill count is negative');

  if ACount = 0 then
    Exit;

  EnsureCapacity(FPosition + ACount);

  for I:=0 to ACount - 1 do
    FData[FPosition + I]:=0;

  Inc(FPosition, ACount);
end;

procedure TSmbBufferWriter.Align(ABoundary: Integer);
var
  Padding: Integer;
begin
  if ABoundary <= 0 then
    raise ESmbBufferError.Create('Alignment boundary must be positive');

  Padding:=FPosition MOD ABoundary;
  if Padding > 0 then
    WriteZeroes(ABoundary - Padding);
end;

procedure TSmbBufferWriter.PatchUInt16(AOffset: Integer; AValue: UInt16);
begin
  CheckPatchRange(AOffset, 2);

  FData[AOffset]:=UInt8(AValue AND $FF);
  FData[AOffset + 1]:=UInt8((AValue SHR 8) AND $FF);
end;

procedure TSmbBufferWriter.PatchUInt32(AOffset: Integer; AValue: UInt32);
begin
  CheckPatchRange(AOffset, 4);

  FData[AOffset]:=UInt8(AValue AND $FF);
  FData[AOffset + 1]:=UInt8((AValue SHR 8) AND $FF);
  FData[AOffset + 2]:=UInt8((AValue SHR 16) AND $FF);
  FData[AOffset + 3]:=UInt8((AValue SHR 24) AND $FF);
end;

function TSmbBufferWriter.ToBytes: TBytes;
var
  I: Integer;
begin
  Result:=nil;
  SetLength(Result, FPosition);

  for I:=0 to FPosition - 1 do
    Result[I]:=FData[I];
end;

function TSmbBufferWriter.Position: Integer;
begin
  Result:=FPosition;
end;

constructor TSmbBufferReader.Create(const AData: TBytes);
var
  I: Integer;
begin
  inherited Create;

  SetLength(FData, Length(AData));
  for I:=0 to Length(AData) - 1 do
    FData[I]:=AData[I];

  FPosition:=0;
end;

procedure TSmbBufferReader.CheckReadRange(ACount: Integer);
begin
  if ACount < 0 then
    raise ESmbBufferError.Create('Read count is negative');

  if ACount > Remaining then
    raise ESmbBufferError.Create('Read range is outside the buffer');
end;

function TSmbBufferReader.ReadUInt8: UInt8;
begin
  Result:=0;

  CheckReadRange(1);

  Result:=FData[FPosition];
  Inc(FPosition);
end;

function TSmbBufferReader.ReadUInt16: UInt16;
begin
  Result:=0;

  CheckReadRange(2);

  Result:=UInt16(FData[FPosition]) OR (UInt16(FData[FPosition + 1]) SHL 8);
  Inc(FPosition, 2);
end;

function TSmbBufferReader.ReadUInt32: UInt32;
begin
  Result:=0;

  CheckReadRange(4);

  Result:=UInt32(FData[FPosition]) OR
    (UInt32(FData[FPosition + 1]) SHL 8) OR
    (UInt32(FData[FPosition + 2]) SHL 16) OR
    (UInt32(FData[FPosition + 3]) SHL 24);
  Inc(FPosition, 4);
end;

function TSmbBufferReader.ReadUInt64: UInt64;
begin
  Result:=0;

  CheckReadRange(8);

  Result:=UInt64(FData[FPosition]) OR
    (UInt64(FData[FPosition + 1]) SHL 8) OR
    (UInt64(FData[FPosition + 2]) SHL 16) OR
    (UInt64(FData[FPosition + 3]) SHL 24) OR
    (UInt64(FData[FPosition + 4]) SHL 32) OR
    (UInt64(FData[FPosition + 5]) SHL 40) OR
    (UInt64(FData[FPosition + 6]) SHL 48) OR
    (UInt64(FData[FPosition + 7]) SHL 56);
  Inc(FPosition, 8);
end;

function TSmbBufferReader.ReadBytes(ACount: Integer): TBytes;
var
  I: Integer;
begin
  Result:=nil;

  CheckReadRange(ACount);

  SetLength(Result, ACount);
  for I:=0 to ACount - 1 do
    Result[I]:=FData[FPosition + I];

  Inc(FPosition, ACount);
end;

function TSmbBufferReader.ReadUtf16LeString(AByteCount: Integer): string;
var
  I: Integer;
  CharCount: Integer;
  CodeUnit: UInt16;
begin
  Result:='';

  if (AByteCount MOD 2) <> 0 then
    raise ESmbBufferError.Create('UTF-16LE byte count must be even');

  CheckReadRange(AByteCount);

  CharCount:=AByteCount DIV 2;
  SetLength(Result, CharCount);

  for I:=1 to CharCount do
  begin
    CodeUnit:=UInt16(FData[FPosition]) OR (UInt16(FData[FPosition + 1]) SHL 8);
    Result[I]:=Char(CodeUnit);
    Inc(FPosition, 2);
  end;
end;

procedure TSmbBufferReader.Skip(ACount: Integer);
begin
  CheckReadRange(ACount);
  Inc(FPosition, ACount);
end;

procedure TSmbBufferReader.Seek(AOffset: Integer);
begin
  if AOffset < 0 then
    raise ESmbBufferError.Create('Seek offset is negative');

  if AOffset > Length(FData) then
    raise ESmbBufferError.Create('Seek offset is outside the buffer');

  FPosition:=AOffset;
end;

function TSmbBufferReader.Position: Integer;
begin
  Result:=FPosition;
end;

function TSmbBufferReader.Size: Integer;
begin
  Result:=Length(FData);
end;

function TSmbBufferReader.Remaining: Integer;
begin
  Result:=Length(FData) - FPosition;
end;

end.
