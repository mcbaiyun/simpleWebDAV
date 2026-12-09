# simpleWebDAV

This project implements a basic login authentication and SSL-enabled WebDAV server. It allows users to serve files via the WebDAV protocol with customizable settings such as allowed file extensions, maximum file size, and SSL configuration.

> **Fork notice**: This repository is a fork of [https://github.com/ryoakirasan/simpleWebDAV](https://github.com/ryoakirasan/simpleWebDAV), maintained by [mcbaiyun](https://github.com/mcbaiyun).
> Thanks to the original developer, **ryoakirasan**, for the open-source contribution. This fork follows the original MIT License, keeps the original copyright and permission notice intact (see `LICENSE`), and adds ETag and Want-Digest support on top of it.

## Features

- **Basic Authentication**: Log in to the WebDAV service using a username and password.
- **SSL Support**: Enable SSL to encrypt data transmission. If SSL is enabled and the corresponding certificate files are not found, the program will generate a self-signed certificate.
- **File Extension Filtering**: Restrict file uploads to specific extensions.
- **Maximum File Size**: Set the maximum size of files that can be uploaded.
- **Automatic Directory Cleanup**: Automatically delete macOS "._*" series files and zero-byte files.
- **ETag (added in this fork, opt-in)**: ETag becomes the MD5 digest of the file content, e.g. `"d21e4b541ce18a0fab9e7b498413bc3a"`, **only when** the request carries `Want-Digest: md5` (or a multi-algorithm list containing `md5`). Otherwise the upstream `hex(mtime nanoseconds)+hex(size)` format is kept, so ordinary clients pay no hashing cost. The MD5 ETag applies to `PROPFIND` `getetag`, `GET`/`HEAD` `ETag`, and conditional requests.
- **Want-Digest (added in this fork)**: Supports the `Want-Digest` request header (RFC 3230 / RFC 9539) and returns a `Digest` response header on `GET` / `HEAD`, including `Range` requests.
- **Console logging (added in this fork)**: Enable with `-log` to print authentication results and file operations (upload, download, delete, move/rename, copy) to the console. Add `-log debug` to also log WebDAV metadata requests such as `PROPFIND`/`OPTIONS`.
- **Filename sanitization (added in this fork)**: Windows-illegal characters (`\ : * ? " < > |`) are stripped from filenames before writing to disk, or replaced with a custom string via `-replacer`. Clients can still access files by their original names (GET/HEAD/PROPFIND/ETag are mapped automatically), while directory listings show the sanitized on-disk names. Enabled by default on Windows and disabled elsewhere; override explicitly with `-sanitize=true/false` on any platform.

## Changes in This Fork

| Change | Description |
|---|---|
| ETag algorithm (opt-in) | Added `digest.go`. A `checksumFS` wraps `webdav.Dir` and returns file info implementing `webdav.ETager`. ETag returns the **MD5 hex digest of file content** only when the request's `Want-Digest` contains `md5`; otherwise it returns `webdav.ErrNotImplemented` so upstream's `hex(mtime nanoseconds)+hex(size)` ETag is used. No hashing cost for ordinary requests. |
| `Want-Digest` support | Added the `withWantDigest` middleware. When `GET`/`HEAD` carries `Want-Digest`, the response includes `Digest: algorithm=hex`. `q` values are honored (higher first, `q=0` ignored); unknown algorithms are ignored. |
| Supported algorithms | `md5`, `sha-1` (aliases `sha1`/`sha`), `sha-256` (`sha256`), `sha-512` (`sha512`), `adler32`, `crc32` (IEEE). Values are lowercase hex, consistent with ETag. |
| Performance / cache | All digests are computed in one pass and cached by file path, size, and modification time in nanoseconds; they are recalculated when the file changes. A large file must be read once on first request. |
| Console logging (added in this fork) | Added the `-log` flag with `-log` / `-log info` / `-log debug` forms. Logging is off by default; `info` records authentication and file operations, while `debug` additionally records metadata requests such as `PROPFIND`/`OPTIONS`/`LOCK`. Messages use the standard `log` format `datetime IP event (status)` and never include passwords. |
| Filename sanitization (added in this fork) | All five `webdav.FileSystem` methods are overridden in `checksumFS` to sanitize each path segment (`\ : * ? " < > |`), removing illegal characters by default or replacing them with `-replacer`. `resolve()` applies the same mapping so MD5 ETag and `Want-Digest` cache keys point at the real file. Directory listings show the sanitized names. Name collisions follow WebDAV's native overwrite semantics with no extra checks. Enabled by default on Windows, disabled elsewhere, and overridable with `-sanitize=true/false` on any platform. |
| Unchanged behavior | Authentication, SSL, upload extension filtering, maximum file size, and directory cleanup behave exactly as upstream. |
| License | The original MIT License and `Copyright (c) 2024 ryoakirasan` notice are preserved verbatim in `LICENSE`. New code in this fork is also MIT-licensed. |

### Examples

```bash
# Plain request: ETag keeps the upstream time+size format
curl -u baiyun:baiyun -I http://127.0.0.1:8080/test/app.apk
# ETag: "18ef862ef2eb6d10b5cc591"

# With Want-Digest: md5: ETag becomes the content MD5 and Digest is returned
curl -u baiyun:baiyun -I -H 'Want-Digest: md5' \
  http://127.0.0.1:8080/test/app.apk
# ETag: "d21e4b541ce18a0fab9e7b498413bc3a"
# Digest: md5=d21e4b541ce18a0fab9e7b498413bc3a

# Multiple algorithms, sorted by q value; ETag switches to MD5 only if md5 is present
curl -u baiyun:baiyun -I -H 'Want-Digest: md5, sha-256;q=1, adler32;q=0.5' \
  http://127.0.0.1:8080/test/app.apk
# Digest: sha-256=8ad9..., md5=d21e..., adler32=00eb37cf
```

## Usage

### Command Line Arguments

- `-address`: Listening address (default: `localhost`).
- `-port`: Listening port (default: `8080`).
- `-username`: Login username. If not provided, a random username and password will be generated and stored in `auth.json`.
- `-password`: Login password.
- `-path`: Directory for file storage (default: `./files`). The directory will be created automatically if it does not exist.
- `-ext`: List of allowed file extensions, comma-separated (e.g., `.pdf,.xlsx`).
- `-maxsize`: Maximum allowed size for uploaded files (e.g., `10M`, `2G`).
- `-ssl`: Enable SSL. If the `cert.pem` and `key.pem` files are not found, a self-signed certificate will be generated.
- `-log`: Console log level. Omit to disable; `-log` or `-log info` records authentication and file operations; `-log debug` additionally records metadata requests such as `PROPFIND`/`OPTIONS`/`LOCK`.
- `-sanitize`: Filename sanitization switch. Defaults to `true` on Windows and `false` elsewhere; use `-sanitize=true` to force-enable on other systems or `-sanitize=false` to disable on Windows.
- `-replacer`: Replacement string for illegal characters, empty by default (characters are removed). E.g. `-replacer=_` stores `a:b` as `a_b`. The replacer itself cannot contain illegal characters or `/`.
- `-help` or `-h`: Display help information.

### Example

```bash
go run main.go -address=localhost -port=8080 -username=admin -password=secret -path=./files -ext=.pdf,.xlsx -maxsize=10M -ssl
```

### Logging Example

```bash
go run main.go -log debug -port=8080 -username=admin -password=secret
```

Console output looks like:

```
2026/12/09 19:39:47 127.0.0.1 authentication succeeded
2026/12/09 19:39:47 127.0.0.1 downloaded /hello.txt (404)
2026/12/09 19:39:47 127.0.0.1 uploaded /upload.txt (201)
2026/12/09 19:39:47 127.0.0.1 deleted /upload.txt (204)
2026/12/09 19:39:47 127.0.0.1 PROPFIND / (207)
```

Metadata requests such as `PROPFIND` are printed only with `-log debug`; they are omitted with `-log` or `-log info`.

### Filename Sanitization Example

Illegal characters are removed by default (automatic on Windows; add `-sanitize=true` elsewhere):

```bash
# Uploading "asd".jpg stores it on disk as asd.jpg
curl -u baiyun:baiyun -T '"asd".jpg' http://127.0.0.1:8080/

# The client can still read/file-info it by the original name
curl -u baiyun:baiyun http://127.0.0.1:8080/%22asd%22.jpg
curl -u baiyun:baiyun -I -H 'Want-Digest: md5' http://127.0.0.1:8080/%22asd%22.jpg
```

With a custom replacement:

```bash
go run main.go -replacer=_
# a:b*c.jpg is stored as a_b_c.jpg
```

## Installation

1. Ensure Go is installed on your system.
2. Clone this repository:

   ```bash
   git clone https://github.com/yourusername/webdav-server.git
   cd webdav-server
   ```

3. Run the program:

   ```bash
   go run main.go
   ```

4. If you need to compile into a binary executable, refer to the Makefile.

## Accessing the Server

After starting the server, you can access it directly by entering the server's IP address or domain name plus the port number in a browser or WebDAV client. No specific suffix address is required.

### Windows Connection Issues

Windows only supports HTTPS WebDAV connections with trusted SSL certificates and does not support self-signed SSL certificates or HTTP connections. To connect to the WebDAV server via HTTP and basic authentication, follow these steps:

1. **Modify Windows Registry**:
   - Create a batch file containing the following content and run it as an administrator:

     ```batch
     @echo off 
     reg add HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient\Parameters /v BasicAuthLevel /t REG_DWORD /d 2 /f
     reg add HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\WebClient\Parameters /v FileSizeLimitInBytes /t REG_DWORD /d 0xffffffff /f
     %1 mshta vbscript:CreateObject("Shell.Application").ShellExecute("cmd.exe","/c %~s0 ::","","runas",1)(window.close)&&exit
     cd /d "%~dp0"
     net stop WebClient
     net start WebClient
     exit
     ```

2. **Map Network Drive**:
   - In "My Computer", select "Map Network Drive".
   - Choose "Connect using different credentials".
   - Enter the WebDAV server URL (e.g., `http://WEBDAV-SERVER/`).
   - Provide the username and password when prompted.

Alternatively, you can add it using the following command in CMD:

```batch
net use * http://WEBDAV-SERVER/ /user:USERNAME /persistent:YES PASSWORD
```

### File Upload Issues

Some files may not be uploaded because the `isForbiddenFile()` function in the `main.go` file filters file extensions. This function filters out extensions related to remote execution, malware, or viruses. If you need to modify the list of forbidden extensions, you can edit the `isForbiddenFile()` function accordingly.

#### Filters file extensions

```
// html
"html", "htm", "shtml", "xhtml", "xht", "xhtm",
// PHP
"php", "php5", "pht", "phtml", "shtml", "pwml", "phtm",
// JSP
"jspx", "jsp", "jspf", "jspa", "jsw", "jsv", "jtml",
// ASP
"asa", "asax", "cer", "cdx", "aspx", "ascx", "ashx", "asmx", "asp", "asp80", "asp81", "asp82", "asp83", "asp84", "asp85", "asp86", "asp87", "asp88", "asp89", "asp90",
// other
"vbs", "asis", "sh", "bash", "csh", "ksh", "zsh", "reg", "cgi", "exe", "msi", "wsf", "hta", "cpl", "drv", "sys", "dll", "com", "bat", "pl", "cfc", "cfm", "ini",
```

## Security Considerations

- **Self-Signed Certificates**: When SSL is enabled and certificate files are not found, the program generates a self-signed certificate. This is suitable for testing but not recommended for production environments.
- **Basic Authentication**: Basic authentication is used for simplicity. For production environments, it is recommended to use more secure authentication methods.

## Contributing

Contributions are welcome! Feel free to submit pull requests or open issues.

## License

This project is licensed under the MIT License. The original copyright notice `Copyright (c) 2024 ryoakirasan` and the full license text are preserved unchanged in the `LICENSE` file. Code added in this fork is also provided under the MIT License.
