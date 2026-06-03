unit PasSMB.Transport;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Exceptions;

type
  ISmbTransport = interface
    ['{30C487B9-3C38-4BAE-A710-F80B77D86E79}']
    procedure Connect(const AHost: string; APort: UInt16);
    procedure Disconnect;
    procedure SendPacket(const AData: TBytes);
    function ReceivePacket: TBytes;
    function Connected: Boolean;
  end;

{$IFNDEF FPC}
  TIndySmbTransport = class(TInterfacedObject, ISmbTransport)
  private
    FClient: TObject;
    FTimeoutMs: Integer;
  public
    constructor Create(ATimeoutMs: Integer = 30000);
    destructor Destroy; override;

    procedure Connect(const AHost: string; APort: UInt16);
    procedure Disconnect;
    procedure SendPacket(const AData: TBytes);
    function ReceivePacket: TBytes;
    function Connected: Boolean;
  end;
{$ENDIF}

function SmbEncodeDirectTcpPrefix(APacketLength: Integer): TBytes;
function SmbDecodeDirectTcpPrefix(const APrefix: TBytes): Integer;

implementation

{$IFNDEF FPC}
uses
  IdGlobal,
  IdTCPClient;
{$ENDIF}

const
  SMB_DIRECT_TCP_MAX_LENGTH = $00FFFFFF;

function SmbEncodeDirectTcpPrefix(APacketLength: Integer): TBytes;
begin
  Result:=nil;

  if APacketLength < 0 then
    raise ESmbTransportError.Create('SMB direct TCP packet length is negative');

  if APacketLength > SMB_DIRECT_TCP_MAX_LENGTH then
    raise ESmbTransportError.Create('SMB direct TCP packet is too large');

  SetLength(Result, 4);
  Result[0]:=0;
  Result[1]:=Byte((APacketLength SHR 16) AND $FF);
  Result[2]:=Byte((APacketLength SHR 8) AND $FF);
  Result[3]:=Byte(APacketLength AND $FF);
end;

function SmbDecodeDirectTcpPrefix(const APrefix: TBytes): Integer;
begin
  Result:=0;

  if Length(APrefix) <> 4 then
    raise ESmbTransportError.Create('SMB direct TCP prefix must be 4 bytes');

  if APrefix[0] <> 0 then
    raise ESmbTransportError.Create('SMB direct TCP reserved prefix byte is non-zero');

  Result:=(Integer(APrefix[1]) SHL 16) OR (Integer(APrefix[2]) SHL 8) OR Integer(APrefix[3]);
end;

{$IFNDEF FPC}
constructor TIndySmbTransport.Create(ATimeoutMs: Integer);
begin
  inherited Create;

  FClient:=TIdTCPClient.Create(nil);
  FTimeoutMs:=ATimeoutMs;

  TIdTCPClient(FClient).ConnectTimeout:=FTimeoutMs;
  TIdTCPClient(FClient).ReadTimeout:=FTimeoutMs;
end;

destructor TIndySmbTransport.Destroy;
begin
  Disconnect;
  FClient.Free;

  inherited Destroy;
end;

procedure TIndySmbTransport.Connect(const AHost: string; APort: UInt16);
begin
  try
    TIdTCPClient(FClient).Host:=AHost;
    TIdTCPClient(FClient).Port:=APort;
    TIdTCPClient(FClient).Connect;
  except
    on E: Exception do
      raise ESmbTransportError.Create('SMB TCP connect failed: ' + E.Message);
  end;
end;

procedure TIndySmbTransport.Disconnect;
begin
  if Assigned(FClient) AND TIdTCPClient(FClient).Connected then
    TIdTCPClient(FClient).Disconnect;
end;

procedure TIndySmbTransport.SendPacket(const AData: TBytes);
var
  Prefix: TBytes;
  OutBytes: TIdBytes;
  I: Integer;
begin
  Prefix:=SmbEncodeDirectTcpPrefix(Length(AData));
  SetLength(OutBytes, Length(Prefix) + Length(AData));

  for I:=0 to Length(Prefix) - 1 do
    OutBytes[I]:=Prefix[I];

  for I:=0 to Length(AData) - 1 do
    OutBytes[Length(Prefix) + I]:=AData[I];

  try
    TIdTCPClient(FClient).IOHandler.Write(OutBytes);
  except
    on E: Exception do
      raise ESmbTransportError.Create('SMB TCP send failed: ' + E.Message);
  end;
end;

function TIndySmbTransport.ReceivePacket: TBytes;
var
  PrefixBytes: TIdBytes;
  PacketBytes: TIdBytes;
  Prefix: TBytes;
  PacketLength: Integer;
  I: Integer;
begin
  Result:=nil;

  try
    TIdTCPClient(FClient).IOHandler.ReadBytes(PrefixBytes, 4, False);
    SetLength(Prefix, 4);

    for I:=0 to 3 do
      Prefix[I]:=PrefixBytes[I];

    PacketLength:=SmbDecodeDirectTcpPrefix(Prefix);
    TIdTCPClient(FClient).IOHandler.ReadBytes(PacketBytes, PacketLength, False);

    SetLength(Result, PacketLength);
    for I:=0 to PacketLength - 1 do
      Result[I]:=PacketBytes[I];
  except
    on E: Exception do
      raise ESmbTransportError.Create('SMB TCP receive failed: ' + E.Message);
  end;
end;

function TIndySmbTransport.Connected: Boolean;
begin
  Result:=False;

  if Assigned(FClient) then
    Result:=TIdTCPClient(FClient).Connected;
end;
{$ENDIF}

end.
