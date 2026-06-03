unit PasSMB.Exceptions;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils;

type
  ESmbError = class(Exception);

  ESmbStatusError = class(ESmbError)
  private
    FStatus: UInt32;
  public
    constructor Create(AStatus: UInt32; const AMessage: string);

    property Status: UInt32 read FStatus;
  end;

  ESmbAuthError = class(ESmbStatusError);
  ESmbProtocolError = class(ESmbError);
  ESmbTransportError = class(ESmbError);
  ESmbReadOnlyStream = class(ESmbError);
  ESmbBufferError = class(ESmbError);

implementation

uses
  PasSMB.Status;

constructor ESmbStatusError.Create(AStatus: UInt32; const AMessage: string);
begin
  if AMessage = '' then
    inherited Create(SmbStatusText(AStatus))
  else
  if AMessage = SmbStatusName(AStatus) then
    inherited Create(SmbStatusText(AStatus))
  else
  if Pos('$', AMessage) = 0 then
    inherited Create(Format('%s ($%.8x): %s', [SmbStatusName(AStatus), AStatus, AMessage]))
  else
    inherited Create(AMessage);

  FStatus:=AStatus;
end;

end.
