# PasSMB Examples

## 00_LiveSmoke

`00_LiveSmoke/PasSMB.LiveSmoke.dpr` is the manual end-to-end smoke tool. It exercises the public API in the same order an application normally would:

1. connect to TCP/445
2. negotiate an SMB dialect
3. authenticate as guest or with username/password
4. open a share
5. list the root directory
6. open a file, query its size, and read a byte range
7. open the same file through the buffered stream API

Guest share:

```bat
PasSMB.LiveSmoke.exe fileserver.example.local media --guest \Movies\sample.bin
```

Named-user share:

```bat
PasSMB.LiveSmoke.exe fileserver.example.local media WORKGROUP username password \Movies\sample.bin
```

Force a protocol range:

```bat
set PASMB_MIN_PROTOCOL=0302
set PASMB_MAX_PROTOCOL=0302
PasSMB.LiveSmoke.exe fileserver.example.local media WORKGROUP username password \Movies\sample.bin
```

Supported protocol revision values are `0210`, `0300`, `0302`, and `0311`.
