unit PasSMB.Streams.BufferedFileStream;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  Classes,
  SysUtils,
  PasSMB.Exceptions,
  PasSMB.Streams.FileStream,
  PasSMB.Types;

type
  TSmbBufferedFileStream = class(TStream)
  private
    FBaseStream: TSmbFileStream;
    FOwnsBaseStream: Boolean;
    FBuffer: TBytes;
    FBufferStart: Int64;
    FBufferValid: Integer;
    FPosition: Int64;

    function BufferContains(APosition: Int64): Boolean;
    procedure FillBuffer(APosition: Int64);
  protected
    function GetSize: Int64; override;
  public
    constructor Create(ABaseStream: TSmbFileStream; ABufferSize: Integer; AOwnsBaseStream: Boolean);
    destructor Destroy; override;

    function Read(var Buffer; Count: LongInt): LongInt; override;
    function Write(const Buffer; Count: LongInt): LongInt; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;
  end;

implementation

constructor TSmbBufferedFileStream.Create(ABaseStream: TSmbFileStream; ABufferSize: Integer; AOwnsBaseStream: Boolean);
begin
  inherited Create;

  if NOT Assigned(ABaseStream) then
    raise ESmbProtocolError.Create('SMB buffered stream requires a base stream');

  if ABufferSize <= 0 then
    raise ESmbProtocolError.Create('SMB buffered stream buffer size must be positive');

  FBaseStream:=ABaseStream;
  FOwnsBaseStream:=AOwnsBaseStream;
  SetLength(FBuffer, ABufferSize);
  FBufferStart:=0;
  FBufferValid:=0;
  FPosition:=FBaseStream.Position;
end;

destructor TSmbBufferedFileStream.Destroy;
begin
  if FOwnsBaseStream then
    FBaseStream.Free;

  inherited Destroy;
end;

function TSmbBufferedFileStream.GetSize: Int64;
begin
  Result:=FBaseStream.Size;
end;

function TSmbBufferedFileStream.BufferContains(APosition: Int64): Boolean;
begin
  Result:=(FBufferValid > 0) AND (APosition >= FBufferStart) AND (APosition < FBufferStart + FBufferValid);
end;

procedure TSmbBufferedFileStream.FillBuffer(APosition: Int64);
var
  ReadSize: Integer;
begin
  FBufferStart:=APosition;
  FBaseStream.Seek(APosition, soBeginning);

  ReadSize:=Length(FBuffer);
  if APosition + ReadSize > Size then
    ReadSize:=Integer(Size - APosition);

  if ReadSize <= 0 then
  begin
    FBufferValid:=0;
    Exit;
  end;

  FBufferValid:=FBaseStream.Read(FBuffer[0], ReadSize);
end;

function TSmbBufferedFileStream.Read(var Buffer; Count: LongInt): LongInt;
var
  Target: PByte;
  BufferOffset: Integer;
  Available: Integer;
  CopyCount: Integer;
begin
  Result:=0;

  if Count <= 0 then
    Exit;

  if FPosition >= Size then
    Exit;

  Target:=@Buffer;

  while Result < Count do
  begin
    if NOT BufferContains(FPosition) then
      FillBuffer(FPosition);

    if FBufferValid <= 0 then
      Break;

    BufferOffset:=Integer(FPosition - FBufferStart);
    Available:=FBufferValid - BufferOffset;
    CopyCount:=Count - Result;

    if CopyCount > Available then
      CopyCount:=Available;

    if CopyCount <= 0 then
      Break;

    Move(FBuffer[BufferOffset], Target[Result], CopyCount);
    Inc(Result, CopyCount);
    Inc(FPosition, CopyCount);
  end;
end;

function TSmbBufferedFileStream.Write(const Buffer; Count: LongInt): LongInt;
begin
  Result:=0;
  raise ESmbReadOnlyStream.Create('SMB buffered stream is read-only');
end;

function TSmbBufferedFileStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  case Origin of
    soBeginning:
      FPosition:=Offset;

    soCurrent:
      Inc(FPosition, Offset);

    soEnd:
      FPosition:=Size + Offset;
  end;

  if FPosition < 0 then
    FPosition:=0;

  if FPosition > Size then
    FPosition:=Size;

  Result:=FPosition;
end;

end.
