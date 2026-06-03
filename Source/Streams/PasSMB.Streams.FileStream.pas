unit PasSMB.Streams.FileStream;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  Classes,
  SysUtils,
  PasSMB.Client,
  PasSMB.Exceptions,
  PasSMB.Types;

type
  TSmbFileStream = class(TStream)
  private
    FClient: TSmbClient;
    FFileId: TSmbFileId;
    FPosition: Int64;
    FSize: Int64;
    FOwnsHandle: Boolean;
  protected
    function GetSize: Int64; override;
  public
    constructor Create(AClient: TSmbClient; const APath: string); overload;
    constructor Create(AClient: TSmbClient; const AFileId: TSmbFileId; ASize: Int64; AOwnsHandle: Boolean); overload;
    destructor Destroy; override;

    function Read(var Buffer; Count: LongInt): LongInt; override;
    function Write(const Buffer; Count: LongInt): LongInt; override;
    function Seek(const Offset: Int64; Origin: TSeekOrigin): Int64; override;

    property FileId: TSmbFileId read FFileId;
  end;

implementation

constructor TSmbFileStream.Create(AClient: TSmbClient; const APath: string);
var
  Info: TSmbFileInfo;
begin
  inherited Create;

  if NOT Assigned(AClient) then
    raise ESmbProtocolError.Create('SMB file stream requires a client');

  FClient:=AClient;
  FFileId:=FClient.OpenFileForRead(APath);
  Info:=FClient.QueryFileInfo(FFileId);
  FSize:=Info.Size;
  FPosition:=0;
  FOwnsHandle:=True;
end;

constructor TSmbFileStream.Create(AClient: TSmbClient; const AFileId: TSmbFileId; ASize: Int64; AOwnsHandle: Boolean);
begin
  inherited Create;

  if NOT Assigned(AClient) then
    raise ESmbProtocolError.Create('SMB file stream requires a client');

  FClient:=AClient;
  FFileId:=AFileId;
  FSize:=ASize;
  FPosition:=0;
  FOwnsHandle:=AOwnsHandle;
end;

destructor TSmbFileStream.Destroy;
begin
  if FOwnsHandle AND Assigned(FClient) then
    FClient.CloseFile(FFileId);

  inherited Destroy;
end;

function TSmbFileStream.GetSize: Int64;
begin
  Result:=FSize;
end;

function TSmbFileStream.Read(var Buffer; Count: LongInt): LongInt;
var
  Data: TBytes;
  TotalRead: Integer;
  ToRead: Integer;
  CopyCount: Integer;
  Target: PByte;
begin
  Result:=0;

  if Count <= 0 then
    Exit;

  if FPosition >= FSize then
    Exit;

  TotalRead:=0;
  Target:=@Buffer;

  while TotalRead < Count do
  begin
    ToRead:=Count - TotalRead;
    if FPosition + ToRead > FSize then
      ToRead:=Integer(FSize - FPosition);

    if ToRead <= 0 then
      Break;

    Data:=FClient.ReadFileRangeBytes(FFileId, UInt64(FPosition), UInt32(ToRead));
    CopyCount:=Length(Data);

    if CopyCount <= 0 then
      Break;

    Move(Data[0], Target[TotalRead], CopyCount);
    Inc(TotalRead, CopyCount);
    Inc(FPosition, CopyCount);

    if CopyCount < ToRead then
      Break;
  end;

  Result:=TotalRead;
end;

function TSmbFileStream.Write(const Buffer; Count: LongInt): LongInt;
begin
  Result:=0;
  raise ESmbReadOnlyStream.Create('SMB stream is read-only');
end;

function TSmbFileStream.Seek(const Offset: Int64; Origin: TSeekOrigin): Int64;
begin
  case Origin of
    soBeginning:
      FPosition:=Offset;

    soCurrent:
      Inc(FPosition, Offset);

    soEnd:
      FPosition:=FSize + Offset;
  end;

  if FPosition < 0 then
    FPosition:=0;

  Result:=FPosition;
end;

end.
