unit PasSMB.Path;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Exceptions;

function NormalizeSmbPath(const APath: string): string;
function BuildSmbSharePath(const AHost, AShareName: string): string;

implementation

function NormalizeSmbPath(const APath: string): string;
begin
  Result:=StringReplace(APath, '/', '\', [rfReplaceAll]);

  if Result = '' then
    Result:='\';

  if Copy(Result, 1, 2) = '\\' then
    raise ESmbProtocolError.Create('Share-relative SMB path must not be a UNC path');

  if Copy(Result, 1, 1) <> '\' then
    Result:='\' + Result;
end;

function BuildSmbSharePath(const AHost, AShareName: string): string;
var
  ShareName: string;
begin
  ShareName:=StringReplace(AShareName, '/', '\', [rfReplaceAll]);

  while (ShareName <> '') AND (Copy(ShareName, 1, 1) = '\') do
    Delete(ShareName, 1, 1);

  while (ShareName <> '') AND (Copy(ShareName, Length(ShareName), 1) = '\') do
    Delete(ShareName, Length(ShareName), 1);

  if AHost = '' then
    raise ESmbProtocolError.Create('SMB share path host is empty');

  if ShareName = '' then
    raise ESmbProtocolError.Create('SMB share name is empty');

  Result:='\\' + AHost + '\' + ShareName;
end;

end.
