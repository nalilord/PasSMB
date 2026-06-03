# SMB1/CIFS Compatibility Plan

SMB1/CIFS should be treated as a legacy compatibility layer, not as another SMB2 dialect. The current `TSmbClient.MinProtocol` / `MaxProtocol` API can expose it later, but the wire implementation should stay separate from the SMB2/3 message builders.

## Goals

- Support read-only access for very old NAS devices that cannot negotiate SMB2.
- Preserve the existing high-level media API: connect, login, open share, list directories, open file, read ranges, close.
- Keep SMB2/3 signing, encryption, preauth, credit, and transform-header logic isolated from SMB1.
- Make SMB1 opt-in by protocol range, for example `MinProtocol:=sdSmb100`.

## Non-Goals

- No write, delete, rename, mkdir, printer, pipe, DFS, or browse-master support.
- No NTLMv1 unless explicitly added behind a separate compatibility setting.
- No attempt to share SMB2 packet/header code with SMB1 beyond transport and high-level abstractions.

## Proposed Shape

Add a protocol-family boundary:

```pascal
type
  ISmbSessionClient = interface
    procedure Connect(const AHost: string; APort: UInt16);
    procedure Login(const ADomain, AUsername, APassword: string);
    procedure LoginGuest;
    procedure OpenShare(const AShareName: string);
    function ListDirectory(const APath: string): TSmbDirectoryEntries;
    function OpenFileForRead(const APath: string): TSmbFileId;
    function QueryFileInfo(const AFileId: TSmbFileId): TSmbFileInfo;
    function ReadFileRangeBytes(const AFileId: TSmbFileId; AOffset: UInt64; ACount: UInt32): TBytes;
    procedure CloseFile(const AFileId: TSmbFileId);
  end;
```

The public `TSmbClient` can remain the facade. Internally it chooses:

- SMB2/3 engine when the negotiated protocol is SMB 2.0.2 or newer.
- SMB1 engine when the configured range allows SMB1 and the server does not negotiate SMB2/3.

## SMB1 Commands Needed

Minimum read-only media path:

- Negotiate Protocol
- Session Setup AndX
- Tree Connect AndX
- NT Create AndX or Open AndX
- Query Information / Query Path Information
- Find First2 / Find Next2
- Read AndX
- Close
- Tree Disconnect
- Logoff AndX

## Negotiation Strategy

SMB2/3 direct TCP starts with an SMB2 NEGOTIATE request. SMB1 negotiation uses the legacy SMB header and dialect strings. For mixed compatibility, the facade should try SMB2/3 first unless `MaxProtocol` is SMB1-only. If the server rejects SMB2/3 in a way that clearly indicates legacy-only support, retry once with SMB1 when `MinProtocol` allows it.

The retry should be logged as an info/debug event:

```text
negotiate SMB2/3 failed with legacy-compatible response; retrying SMB1 because protocol range allows it
```

## Security Defaults

- Prefer NTLMv2 session setup.
- Keep NTLMv1 disabled by default.
- Treat guest access as explicit via `LoginGuest`.
- Document that SMB1 has no SMB3-style encryption and substantially weaker security properties.

## Test Plan

- Packet-level tests for SMB1 header encode/decode.
- Synthetic session setup, tree connect, directory listing, and range-read tests.
- Live smoke against a Samba server configured with `server min protocol = NT1`.
- Negative test proving SMB1 is not attempted when `MinProtocol` is SMB 2.1 or higher.
- Facade test proving SMB2/3 remains the default path when both families are available.
