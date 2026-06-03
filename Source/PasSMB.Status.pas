unit PasSMB.Status;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils;

const
  STATUS_SUCCESS = UInt32($00000000);
  STATUS_MORE_PROCESSING_REQUIRED = UInt32($C0000016);
  STATUS_PENDING = UInt32($00000103);
  STATUS_ACCESS_DENIED = UInt32($C0000022);
  STATUS_LOGON_FAILURE = UInt32($C000006D);
  STATUS_OBJECT_NAME_NOT_FOUND = UInt32($C0000034);
  STATUS_OBJECT_PATH_NOT_FOUND = UInt32($C000003A);
  STATUS_SHARING_VIOLATION = UInt32($C0000043);
  STATUS_INVALID_PARAMETER = UInt32($C000000D);
  STATUS_NOT_SUPPORTED = UInt32($C00000BB);
  STATUS_NETWORK_NAME_DELETED = UInt32($C00000C9);
  STATUS_USER_SESSION_DELETED = UInt32($C0000203);
  STATUS_END_OF_FILE = UInt32($C0000011);
  STATUS_NO_MORE_FILES = UInt32($80000006);

function SmbStatusName(AStatus: UInt32): string;
function SmbStatusDescription(AStatus: UInt32): string;
function SmbStatusText(AStatus: UInt32): string;
function SmbStatusSucceeded(AStatus: UInt32): Boolean;

implementation

function SmbStatusName(AStatus: UInt32): string;
begin
  Result:=Format('NTSTATUS $%.8x', [AStatus]);

  case AStatus of
    STATUS_SUCCESS: Result:='STATUS_SUCCESS';
    STATUS_MORE_PROCESSING_REQUIRED: Result:='STATUS_MORE_PROCESSING_REQUIRED';
    STATUS_PENDING: Result:='STATUS_PENDING';
    STATUS_ACCESS_DENIED: Result:='STATUS_ACCESS_DENIED';
    STATUS_LOGON_FAILURE: Result:='STATUS_LOGON_FAILURE';
    STATUS_OBJECT_NAME_NOT_FOUND: Result:='STATUS_OBJECT_NAME_NOT_FOUND';
    STATUS_OBJECT_PATH_NOT_FOUND: Result:='STATUS_OBJECT_PATH_NOT_FOUND';
    STATUS_SHARING_VIOLATION: Result:='STATUS_SHARING_VIOLATION';
    STATUS_INVALID_PARAMETER: Result:='STATUS_INVALID_PARAMETER';
    STATUS_NOT_SUPPORTED: Result:='STATUS_NOT_SUPPORTED';
    STATUS_NETWORK_NAME_DELETED: Result:='STATUS_NETWORK_NAME_DELETED';
    STATUS_USER_SESSION_DELETED: Result:='STATUS_USER_SESSION_DELETED';
    STATUS_END_OF_FILE: Result:='STATUS_END_OF_FILE';
    STATUS_NO_MORE_FILES: Result:='STATUS_NO_MORE_FILES';
  end;
end;

function SmbStatusDescription(AStatus: UInt32): string;
begin
  Result:='The server returned an SMB status that PasSMB does not recognize yet.';

  case AStatus of
    STATUS_SUCCESS: Result:='The request completed successfully.';
    STATUS_MORE_PROCESSING_REQUIRED: Result:='Authentication is not complete; another session setup exchange is required.';
    STATUS_PENDING: Result:='The server accepted the request but has not completed it yet.';
    STATUS_ACCESS_DENIED: Result:='Access was denied. Check the credentials, share permissions, and filesystem permissions.';
    STATUS_LOGON_FAILURE: Result:='Authentication failed. Check the username, password, and domain/workgroup.';
    STATUS_OBJECT_NAME_NOT_FOUND: Result:='The requested file or directory name does not exist.';
    STATUS_OBJECT_PATH_NOT_FOUND: Result:='Part of the requested path does not exist.';
    STATUS_SHARING_VIOLATION: Result:='The requested object is open in a mode that conflicts with this read.';
    STATUS_INVALID_PARAMETER: Result:='The server rejected a request parameter. This can indicate an unsupported SMB dialect, cipher, flag, or request layout.';
    STATUS_NOT_SUPPORTED: Result:='The server does not support the requested SMB feature or operation.';
    STATUS_NETWORK_NAME_DELETED: Result:='The share or tree connection was disconnected by the server.';
    STATUS_USER_SESSION_DELETED: Result:='The SMB session was deleted by the server.';
    STATUS_END_OF_FILE: Result:='The read reached end of file.';
    STATUS_NO_MORE_FILES: Result:='Directory enumeration has no more entries.';
  end;
end;

function SmbStatusText(AStatus: UInt32): string;
begin
  Result:=Format('%s ($%.8x): %s', [SmbStatusName(AStatus), AStatus, SmbStatusDescription(AStatus)]);
end;

function SmbStatusSucceeded(AStatus: UInt32): Boolean;
begin
  Result:=AStatus = STATUS_SUCCESS;
end;

end.
