# GoFTP

[![License](https://img.shields.io/github/license/diegoparisi/goftp.svg)](https://github.com/diegoparisi/goftp/blob/main/LICENSE)
[![Client](https://pkg.go.dev/badge/github.com/diegoparisi/goftp/client.svg)](https://pkg.go.dev/github.com/diegoparisi/goftp/client)
[![Server](https://pkg.go.dev/badge/github.com/diegoparisi/goftp/server.svg)](https://pkg.go.dev/github.com/diegoparisi/goftp/server)
[![Version](https://img.shields.io/github/tag/diegoparisi/goftp.svg?color=blue&label=version)](https://github.com/diegoparisi/goftp/releases)

GoFTP is a Go library for transferring files over FTP, FTPS and SFTP. It exposes two independent packages, `client` and `server`. Each uses the Go standard library and private packages in this module. Neither requires CGO, a system SSH client, an external daemon or other Go modules.

## Installation

```bash
go get github.com/diegoparisi/goftp/client@latest
go get github.com/diegoparisi/goftp/server@latest
```

Install only the package your application uses. The module targets Go 1.27.2 or later. Use a current patched toolchain, at least Go 1.27.5 on the 1.27 branch.

## Supported protocols

| Protocol | Client and server constant | Default port | Transport |
| --- | --- | --- | --- |
| FTP | `FTP` | 21 | Plaintext |
| Explicit FTPS | `FTPS` | 21 | Mandatory AUTH TLS before login |
| Implicit FTPS | `FTPSImplicit` | 990 | TLS from connection start |
| SFTP | `SFTP` | 22 | SSH-2, SFTP version 3 |

Select a protocol explicitly. Plain FTP sends credentials and contents in clear text. Use it only on a trusted, isolated network when required by a peer. Both FTPS modes require TLS 1.2 or later on control and data connections. The client verifies the certificate and never falls back to plaintext.

The SSH transport is a new, focused implementation using Go's cryptographic primitives. It has interoperability tests with OpenSSH and has not undergone an independent security audit. Review it before deploying in security-sensitive environments.

## Using the client

### Connection and download

```go
package main

import (
    "context"
    "log"
    "os"

    "github.com/diegoparisi/goftp/client"
)

func main() {
    ctx := context.Background()
    c, err := client.Dial(ctx, client.Config{
        Protocol:      client.SFTP,
        Host:          "files.example.org",
        Username:      "reader",
        Password:      os.Getenv("TRANSFER_PASSWORD"),
        HostKeySHA256: os.Getenv("SSH_HOST_FINGERPRINT"),
    })
    if err != nil {
        log.Fatal(err)
    }
    defer c.Close()

    if err := c.Download(ctx, "/exports/movie.mxf", "movie.mxf"); err != nil {
        log.Print(err)
    }
}
```

Obtain the server's SHA256 fingerprint through a trusted channel. You can set `KnownHosts` to an OpenSSH known_hosts file instead. If both are supplied, both checks must pass. For SSH key authentication set `PrivateKey` to a `crypto.Signer`. It takes precedence over `Password`.

For FTPS, select `client.FTPS` or `client.FTPSImplicit` and omit SSH fields. The default TLS configuration trusts system roots. Set `TLSConfig.RootCAs` for private authorities.

### Operations

| Functions | Methods |
| --- | --- |
| Connection | `Dial`, `Ping`, `Capabilities`, `Close` |
| File information | `Stat`, `Exists`, `List`, `Walk`, `SHA256` |
| Directories and files | `Mkdir`, `MkdirAll`, `Rename`, `Remove`, `RemoveAll` |
| Local file transfers | `Download`, `Upload`, `DownloadDir`, `UploadDir` |
| Streaming | `Read`, `Write`, `Append` |

`Download(ctx, remote, local)` and `Upload(ctx, local, remote)` take the source first. The directory variants follow the same convention. Directory operations transfer the contents into the destination, including empty directories. Each file is published individually. A failed tree transfer can leave completed files in place.

Remote paths use forward slashes and are relative to the remote root. `List` returns entries with `Name`, `Mode`, `Size`, `ModTime` and `IsDir()`. `Walk` visits a path and its children, accepts `fs.SkipDir` for directories and skips traversal of reported symbolic links. `RemoveAll` refuses the root.

`Read(ctx, remote, dst)` streams to an `io.Writer`. `Write(ctx, remote, src)` and `Append(ctx, remote, src)` stream directly from an `io.Reader`. Streaming supports an optional progress function and bandwidth limit. `Offset` selects a remote position for `Read` or `Write`. The caller positions its own stream. Local readers, writers and callbacks must return for cancellation to finish.

### Transfer options

```go
err := c.Upload(ctx, "archive.zip", "/incoming/archive.zip", client.TransferOptions{
    Resume:     true,
    Verify:     true,
    MaxRetries: 2,
    Progress: func(p client.Progress) {
        log.Printf("%s %d/%d bytes, %.1f MB/s", p.Path, p.Transferred,
            p.AverageBytesPerSecond/1e6)
    },
})
```

| Option | Behavior |
| --- | --- |
| `Progress` | Periodic and final byte counts, rates, elapsed time and estimated remaining time |
| `BandwidthLimit` | Bytes per second for this transfer, defaulting to the client setting |
| `Resume` | Continue from a persistent sibling file named with the `.goftp-part` suffix |
| `Verify` | Compare SHA-256 digests before publishing the file |
| `ExpectedSHA256` | Check against an application-supplied hexadecimal SHA-256 digest |
| `MaxRetries` | Retry transient file transfer failures with backoff, from 0 to 10 |
| `Direct` | Upload straight to the requested name for servers with restricted permissions |

By default, file transfers use a unique temporary sibling and check the size before renaming. Replacement semantics depend on the remote server and filesystem. `Direct` bypasses remote staging and the remote size check. It cannot be combined with resume or retries. Use it with care on upload-only accounts.

Resuming from a nonzero offset always checks the resulting SHA-256 digest. If verification fails, the destination is preserved and the resumable partial file remains for inspection. Remove a stale partial file before restarting from scratch. Use a single writer per destination. FTP resume requires REST support. SHA-256 uses the FTP HASH extension when advertised and otherwise reads the remote bytes. Verification can therefore require a second transfer. A digest supplied separately by the application can avoid that second read on downloads.

Progress callbacks run synchronously and may run concurrently for different files. `Total` is -1 when unknown. `Remaining` is negative when unavailable. The final callback reports the byte count, while the returned error determines success.

### Connection settings and errors

A client is safe for concurrent calls. `MaxConnections` defaults to 2. Each FTP operation uses an exclusive session. SFTP pipelines up to `SFTPRequests` requests per file, default 16, maximum 128. Directory transfers use at most `MaxConnections` workers.

`Timeout` defaults to 30 seconds for dialing and idle socket I/O. Use a context deadline to bound the complete operation. Increase the timeout when a remote HASH command takes a long time. `Close` interrupts pending work and closes pooled connections.

FTP uses EPSV with PASV fallback on IPv4. Passive transfers use the control peer's address. Set `ActiveMode` to use EPRT or PORT and `ActiveAddress` to advertise a specific local address. Listings prefer MLSD and fall back to common Unix and DOS LIST formats. FTP capabilities depend on the peer's FEAT response.

Use `errors.Is` with `fs.ErrNotExist`, `fs.ErrPermission`, `client.ErrClosed`, `client.ErrAuthentication`, `client.ErrHostKey`, `client.ErrUnsupported` and `client.ErrIntegrity`. FTP reply 550 can cover several conditions, so classification depends on the reply text. Use `errors.As` with `*client.Error` for protocol status codes when available.

## Using the server

### Serving a directory over SFTP

```go
package main

import (
    "errors"
    "log"
    "os"

    "github.com/diegoparisi/goftp/server"
)

func main() {
    data, err := os.ReadFile("host_key")
    if err != nil {
        log.Fatal(err)
    }
    hostKey, err := server.ParsePrivateKey(data, nil)
    if err != nil {
        log.Fatal(err)
    }

    s, err := server.New(server.Config{
        Protocol: server.SFTP,
        Address:  "127.0.0.1:2022",
        HostKey:  hostKey,
        Root:     "/srv/exports",
        Users: []server.User{{
            Username:    "reader",
            Password:    os.Getenv("TRANSFER_PASSWORD"),
            Permissions: server.ReadOnly,
        }},
    })
    if err != nil {
        log.Fatal(err)
    }
    if err := s.ListenAndServe(); err != nil && !errors.Is(err, server.ErrClosed) {
        log.Fatal(err)
    }
}
```

Use a persistent private host key. `server.Fingerprint(hostKey.Public())` returns its OpenSSH SHA256 fingerprint. Both packages accept Ed25519 and RSA keys of 2048 to 8192 bits. `ParsePrivateKey` understands unencrypted OpenSSH, PKCS#1 RSA and PKCS#8 keys. For passphrase-protected keys use PKCS#8 with PBES2, PBKDF2-HMAC-SHA2 and AES-CBC. Encrypted OpenSSH containers and SSH certificates are outside the current profile.

### FTP and FTPS

For an FTP listener, use `server.FTP`, set the address, root and users, and omit the host key. For FTPS supply a certificate and private key using `tls.LoadX509KeyPair`.

```go
cert, err := tls.LoadX509KeyPair("server.crt", "server.key")
if err != nil {
    return err
}
s, err := server.New(server.Config{
    Protocol:            server.FTPS,
    Address:             "127.0.0.1:2121",
    Root:                "/srv/exports",
    TLSConfig:           &tls.Config{Certificates: []tls.Certificate{cert}},
    PassivePortMin:      50000,
    PassivePortMax:      50100,
    RequireSessionReuse: true,
    Users: []server.User{{
        Username:    "reader",
        Password:    password,
        Permissions: server.ReadOnly,
    }},
})
```

An omitted address binds the selected protocol's default port on IPv4 loopback. Passive ports are assigned by the operating system unless a range is configured. `PassiveIP` overrides the IPv4 PASV advertisement behind NAT. Active mode requires `EnableActiveMode`. The server checks the data peer's IP and rejects active connections to privileged ports. `RequireSessionReuse` binds FTPS data connections to the control session using TLS resumption. Enable it when the clients support it.

### Users and permissions

Choose either `Users` or an `Authenticate` callback. Each user can override the default root. Empty static passwords disable password login. Use `PublicKeys` for SSH public keys, parsed with `server.ParsePublicKey`. Store static secrets outside source code. For an existing identity system, the callback receives `context.Context` and `server.Credentials` and returns a `server.User` or an error. Authorize the requested method and identity. The public key callback receives a verified signature.

| Profile | Permissions |
| --- | --- |
| `ReadOnly` | List and read |
| `UploadOnly` | Create files and directories |
| `ReadWrite` | All supported operations |

Combine `List`, `Read`, `Write`, `Overwrite`, `Append`, `Delete`, `Rename` and `Mkdir` with bitwise OR. Zero grants no operations. For an upload-only destination use `Write` or `Upload` with `Direct` enabled, since ordinary staged uploads also require metadata and rename permissions.

The local driver confines access with `os.Root`, excludes symbolic links and special files and stages incoming writes in the destination directory. Reported failures discard the staging file. Creating a file without overwrite permission or with an exclusive open requires hard link support to publish it without replacing a concurrent local delivery. Check this capability on network shares.

FTP data EOF can also mean an interrupted sender closed the socket cleanly. For critical deliveries, verify an expected size or digest before consuming a file.

`User.Quota` bounds regular-file bytes under the local root. Zero disables the quota. Scanning the tree for quota checks adds I/O, and staging replacements requires temporary free space. Use dedicated roots with appropriate OS permissions. Mounts and hard links inside the root remain subject to the underlying filesystem's rules.

A user can supply a `server.Filesystem` for custom storage. It receives normalized absolute virtual paths and is responsible for confinement, quotas and transactional upload semantics. Its `Begin` method returns an `Upload` with `WriteAt`, `Commit` and `Abort`.

### Lifecycle and monitoring

| Methods | Purpose |
| --- | --- |
| `New`, `ListenAndServe` | Configure and start the default listener |
| `Serve`, `ServeProtocol` | Serve existing TCP listeners, optionally on several protocols at once |
| `Sessions`, `Transfers` | Obtain snapshots of active sessions and transfers |
| `Disconnect` | Stop a session by ID |
| `Shutdown` | Stop accepting connections, drain transfers and wait for cleanup |
| `Close` | Interrupt all sessions immediately |

Call `ServeProtocol` once per listener in separate goroutines. The server owns each listener and shares users, connection limits and events across them. `Shutdown` forces remaining connections closed on context expiry.

By default the server permits 128 connections, 16 per IP and five authentication attempts per session. Repeated authentication failures are rate-limited by IP. Defaults are 30 seconds for authentication and data socket inactivity and five minutes for idle sessions.

Set `OnEvent` to receive connection, authentication, transfer, progress and file change events. Callbacks run on serving goroutines, must return promptly and must be safe for concurrent calls. Both packages accept a `*slog.Logger`.

## Protocol scope

GoFTP targets binary file transfers. The SFTP transport uses Curve25519 with SHA-256, AES-128/256-GCM and Ed25519 or RSA-SHA2 signatures. It accepts a single SFTP subsystem channel per SSH connection. Shells, command execution and forwarding are disabled. The SFTP server supports the file, directory and metadata reads used by the public API, separate read and write handles and the OpenSSH POSIX rename extension. Link creation, permission changes and arbitrary attribute updates are unsupported.

## Layout

```text
goftp/
  client/                  connection pool, transfers and protocol clients
  server/                  listeners, authentication, permissions and storage
  internal/
    ssh/                   SSH transport, signatures, key parsing and channels
    sftp/                  SFTP framing and file attributes
    transfer/              progress and bandwidth control
    wire/                  shared types, paths and binary encoding
  integration/             local interoperability tests and benchmarks
```

## Testing

From `goftp/`, run the local test suite and benchmarks.

```sh
go test -race -coverpkg=github.com/diegoparisi/goftp/... ./...
go vet ./...
CGO_ENABLED=0 go test ./...
go test -run='^$' -bench=. -benchmem ./integration
```

Tests bind ephemeral loopback ports. Optional tests use curl, OpenSSH and OpenSSL when installed. The OpenSSH server test uses a single accepted connection and temporary keys. The large transfer test reads a sparse file larger than 4 GiB once per protocol.

```sh
GOFTP_INTEROP=1 go test -v ./integration
GOFTP_LARGE=1 go test -run='^TestLargeDownload$' -timeout=10m ./integration
go test ./client -run='^$' -fuzz='^FuzzListings$' -fuzztime=30s
```

Additional fuzz targets cover passive replies, paths, SFTP framing and SSH public keys. Loopback benchmarks include allocations from both endpoints and benefit from filesystem caching.
