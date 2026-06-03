unit PasSMB.Messages.QueryDirectory;

{$IFDEF FPC}
  {$MODE DELPHIUNICODE}
  {$H+}
{$ENDIF}

interface

uses
  SysUtils,
  PasSMB.Buffer,
  PasSMB.Exceptions,
  PasSMB.Packet,
  PasSMB.Status,
  PasSMB.Types;

const
  FileFullDirectoryInformation = UInt8($02);
  SMB2_RESTART_SCANS = UInt8($01);
  SMB_FILE_ATTRIBUTE_DIRECTORY = UInt32($00000010);

type
  TSmbQueryDirectoryResponse = record
    NoMoreFiles: Boolean;
    Entries: TSmbDirectoryEntries;
  end;

function Smb2BuildQueryDirectoryRequest(
  AMessageId, ASessionId: UInt64;
  ATreeId: UInt32;
  const AFileId: TSmbFileId;
  const APattern: string;
  ARestartScan: Boolean;
  AOutputBufferLength: UInt32
): TBytes;
function Smb2ParseQueryDirectoryResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbQueryDirectoryResponse;

implementation

function SmbFileTimeToDateTime(AFileTime: UInt64): TDateTime;
begin
  Result:=0;

  if AFileTime > 0 then
    Result:=(AFileTime / 864000000000.0) + EncodeDate(1601, 1, 1);
end;

function Smb2BuildQueryDirectoryRequest(
  AMessageId, ASessionId: UInt64;
  ATreeId: UInt32;
  const AFileId: TSmbFileId;
  const APattern: string;
  ARestartScan: Boolean;
  AOutputBufferLength: UInt32
): TBytes;
var
  Writer: TSmbBufferWriter;
  PatternWriter: TSmbBufferWriter;
  Header: TSmb2Header;
  PatternBytes: TBytes;
  Flags: UInt8;
begin
  Result:=nil;
  Flags:=0;

  if ARestartScan then
    Flags:=SMB2_RESTART_SCANS;

  PatternWriter:=TSmbBufferWriter.Create;
  try
    PatternWriter.WriteUtf16LeString(APattern);
    PatternBytes:=PatternWriter.ToBytes;
  finally
    PatternWriter.Free;
  end;

  Writer:=TSmbBufferWriter.Create;
  try
    Header:=Smb2CreateRequestHeader(SMB2_COMMAND_QUERY_DIRECTORY, AMessageId, ASessionId, ATreeId);
    Smb2WriteHeader(Writer, Header);
    Writer.WriteUInt16(33);
    Writer.WriteUInt8(FileFullDirectoryInformation);
    Writer.WriteUInt8(Flags);
    Writer.WriteUInt32(0);
    Writer.WriteUInt64(AFileId.Persistent);
    Writer.WriteUInt64(AFileId.Volatile);
    Writer.WriteUInt16(SMB2_HEADER_SIZE + 32);
    Writer.WriteUInt16(UInt16(Length(PatternBytes)));
    Writer.WriteUInt32(AOutputBufferLength);
    Writer.WriteBytes(PatternBytes);
    Result:=Writer.ToBytes;
  finally
    Writer.Free;
  end;
end;

procedure AppendEntry(var AEntries: TSmbDirectoryEntries; const AEntry: TSmbDirectoryEntry);
var
  Index: Integer;
begin
  Index:=Length(AEntries);
  SetLength(AEntries, Index + 1);
  AEntries[Index]:=AEntry;
end;

function Smb2ParseQueryDirectoryResponse(const AData: TBytes; AExpectedMessageId: UInt64): TSmbQueryDirectoryResponse;
var
  Reader: TSmbBufferReader;
  Header: TSmb2Header;
  StructureSize: UInt16;
  OutputBufferOffset: UInt16;
  OutputBufferLength: UInt32;
  BaseOffset: Integer;
  EntryOffset: Integer;
  NextEntryOffset: UInt32;
  FileNameLength: UInt32;
  Entry: TSmbDirectoryEntry;
begin
  Result.NoMoreFiles:=False;
  Result.Entries:=nil;

  Reader:=TSmbBufferReader.Create(AData);
  try
    Header:=Smb2ReadHeader(Reader);

    if Header.Command <> SMB2_COMMAND_QUERY_DIRECTORY then
      raise ESmbProtocolError.Create('Response command is not SMB2 QUERY_DIRECTORY');

    if Header.MessageId <> AExpectedMessageId then
      raise ESmbProtocolError.Create('SMB2 QUERY_DIRECTORY response message id mismatch');

    if Header.Status = STATUS_NO_MORE_FILES then
    begin
      Result.NoMoreFiles:=True;
      Exit;
    end;

    if Header.Status <> STATUS_SUCCESS then
      raise ESmbStatusError.Create(Header.Status, SmbStatusName(Header.Status));

    StructureSize:=Reader.ReadUInt16;
    if StructureSize <> 9 then
      raise ESmbProtocolError.Create('Invalid SMB2 QUERY_DIRECTORY response structure size');

    OutputBufferOffset:=Reader.ReadUInt16;
    OutputBufferLength:=Reader.ReadUInt32;
    BaseOffset:=OutputBufferOffset;
    EntryOffset:=0;

    while EntryOffset < Integer(OutputBufferLength) do
    begin
      Reader.Seek(BaseOffset + EntryOffset);
      NextEntryOffset:=Reader.ReadUInt32;
      Reader.Skip(4);
      Entry.CreationTime:=SmbFileTimeToDateTime(Reader.ReadUInt64);
      Entry.LastAccessTime:=SmbFileTimeToDateTime(Reader.ReadUInt64);
      Entry.LastWriteTime:=SmbFileTimeToDateTime(Reader.ReadUInt64);
      Entry.ChangeTime:=SmbFileTimeToDateTime(Reader.ReadUInt64);
      Entry.Size:=Int64(Reader.ReadUInt64);
      Reader.Skip(8);
      Entry.Attributes:=Reader.ReadUInt32;
      FileNameLength:=Reader.ReadUInt32;
      Reader.Skip(4);
      Entry.Name:=Reader.ReadUtf16LeString(FileNameLength);

      if Entry.Name <> '.' then
      begin
        if Entry.Name <> '..' then
        begin
          if (Entry.Attributes AND SMB_FILE_ATTRIBUTE_DIRECTORY) <> 0 then
            Entry.EntryType:=sdetDirectory
          else
            Entry.EntryType:=sdetFile;

          AppendEntry(Result.Entries, Entry);
        end;
      end;

      if NextEntryOffset = 0 then
        Break;

      EntryOffset:=EntryOffset + Integer(NextEntryOffset);
    end;
  finally
    Reader.Free;
  end;
end;

end.
