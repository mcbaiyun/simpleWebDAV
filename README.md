# simpleWebDAV

本项目实现了基本登录认证和SSL支持的WebDAV服务器.允许用户通过WebDAV协议提供文件服务,并具有可定制的设置,如允许的文件扩展名、最大文件大小和SSL配置.

> **Fork 声明**：本项目 fork 自 [https://github.com/ryoakirasan/simpleWebDAV](https://github.com/ryoakirasan/simpleWebDAV)，由 [mcbaiyun](https://github.com/mcbaiyun) 维护。
> 感谢原开发者 **ryoakirasan** 的开源贡献。本 fork 遵循原项目的 MIT 许可证，完整保留原始版权与许可声明（见 `LICENSE`），并在此前提下增加了 ETag 与 Want-Digest 支持。

## 功能

- **基本认证**: 使用用户名和密码登录WebDAV服务.
- **SSL支持**: 启用SSL以加密数据传输.如果启用了SSL且未找到对应证书文件,程序将生成自签名证书.
- **文件扩展名过滤**: 限制文件上传到特定的扩展名.
- **最大文件大小**: 设置可以上传的文件的最大大小.
- **自动目录清理**: 自动删除macOS的"._*系列文件"数据和零字节文件.
- **ETag（本 fork 新增，按需启用）**: 仅当请求携带 `Want-Digest: md5`（或包含 `md5` 的多算法列表）时，ETag 才使用文件内容的 MD5 哈希，取值形如 `"d21e4b541ce18a0fab9e7b498413bc3a"`；其他情况保持上游默认的 `hex(mtime纳秒)+hex(size)`。MD5 ETag 同时作用于 `PROPFIND` 的 `getetag`、`GET`/`HEAD` 的 `ETag` 响应头与条件请求判断。
- **Want-Digest（本 fork 新增）**: 支持 RFC 3230 / RFC 9539 的 `Want-Digest` 请求头，在 `GET` / `HEAD`（含 `Range` 请求）响应中返回 `Digest` 头。
- **控制台日志（本 fork 新增）**: 通过 `-log` 按需开启,在控制台输出认证成功/失败、上传、下载、删除、移动/改名、复制等操作日志;使用 `-log debug` 可额外记录 `PROPFIND`/`OPTIONS` 等 WebDAV 元数据请求。
- **文件名清洗（本 fork 新增）**: 自动把文件名中的 Windows 非法字符 `\ : * ? " < > |` 处理掉再落盘,默认直接删除,可用 `-replacer` 指定替换符。客户端仍可用原始文件名访问(GET/HEAD/PROPFIND/ETag 均自动映射),目录列表显示清洗后的真实名。Windows 上默认开启,其他系统默认关闭,均可用 `-sanitize=true/false` 显式覆盖。

## 本 fork 的改动

| 改动 | 说明 |
|---|---|
| ETag 算法（按需） | 新增 `digest.go`，用 `checksumFS` 包装 `webdav.Dir`，并返回实现 `webdav.ETager` 的文件信息对象。仅当请求的 `Want-Digest` 中包含 `md5` 时，`ETag` 才返回文件内容的 **MD5 十六进制值**；未带该头时通过 `webdav.ErrNotImplemented` 回退到上游的 `hex(mtime纳秒)+hex(size)`。因此不会给普通客户端增加哈希计算开销。 |
| `Want-Digest` 支持 | 新增 `withWantDigest` 中间件。客户端在 `GET`/`HEAD` 请求中携带 `Want-Digest` 时，响应中返回 `Digest: 算法=十六进制值` 头。支持 `q` 值优先级，`q=0` 被忽略，未知算法被忽略。 |
| 支持的摘要算法 | `md5`、`sha-1`（别名 `sha1`/`sha`）、`sha-256`（别名 `sha256`）、`sha-512`（别名 `sha512`）、`adler32`、`crc32`（IEEE）。输出值统一为小写十六进制，与 ETag 风格一致。 |
| 性能与缓存 | 摘要在一次文件遍历中同时算出，并按「文件路径 + 大小 + 修改时间纳秒」缓存；文件内容变化后自动重算。大文件首次请求需要完整读取一次。 |
| 控制台日志（本 fork 新增） | 新增 `-log` 参数,支持 `-log`、`-log info`、`-log debug` 三种写法。默认关闭;`info` 记录认证与文件操作,`debug` 额外记录 `PROPFIND`/`OPTIONS`/`LOCK` 等元数据请求。日志沿用标准 `log` 格式 `日期时间 IP 事件 (状态码)`,且不记录密码。 |
| 文件名清洗（本 fork 新增） | 在 `checksumFS` 层覆盖 `webdav.FileSystem` 的全部方法,对路径每段中的 `\ : * ? " < > |` 做替换(默认删除,可用 `-replacer` 指定替换符)。`resolve()` 同步清洗,确保 MD5 ETag 与 `Want-Digest` 缓存键指向真实文件;目录列表显示清洗后的真实名。文件名冲突不做额外检测,沿用 WebDAV 原有覆盖语义。Windows 默认开启,其他系统默认关闭,均可用 `-sanitize=true/false` 显式覆盖。 |
| 未改动的部分 | 认证、SSL、上传扩展名过滤、最大文件大小限制、目录清理等原有行为保持不变。 |
| 许可证 | 原 MIT 许可证与 `Copyright (c) 2024 ryoakirasan` 声明原样保留在 `LICENSE` 中；本 fork 的修改同样遵循 MIT 许可证。 |

### 示例

```bash
# 普通请求：ETag 保持上游默认的时间+大小格式
curl -u baiyun:baiyun -I http://127.0.0.1:8080/test/app.apk
# ETag: "18ef862ef2eb6d10b5cc591"

# 带上 Want-Digest: md5：ETag 变为内容 MD5，同时返回 Digest 头
curl -u baiyun:baiyun -I -H 'Want-Digest: md5' \
  http://127.0.0.1:8080/test/app.apk
# ETag: "d21e4b541ce18a0fab9e7b498413bc3a"
# Digest: md5=d21e4b541ce18a0fab9e7b498413bc3a

# 多算法：按 q 值排序返回；ETag 只在包含 md5 时才切换为 MD5
curl -u baiyun:baiyun -I -H 'Want-Digest: md5, sha-256;q=1, adler32;q=0.5' \
  http://127.0.0.1:8080/test/app.apk
# Digest: sha-256=8ad9..., md5=d21e..., adler32=00eb37cf
```

## 使用方法

### 命令行参数

- `-address`: 监听地址 (默认: `localhost`).
- `-port`: 监听端口 (默认: `8080`).
- `-username`: 登录用户名.如果未提供,将生成一个随机的用户名和密码并存储在`auth.json`中.
- `-password`: 登录密码.
- `-path`: 文件存储的目录 (默认: `./files`).如果目录不存在,将自动创建.
- `-ext`: 允许的文件扩展名列表,逗号分隔 (例如: `.pdf,.xlsx`).
- `-maxsize`: 上传文件的最大允许大小 (例如: `10M`, `2G`).
- `-ssl`: 启用SSL.如果未找到`cert.pem`和`key.pem`文件,将生成自签名证书.
- `-log`: 控制台日志级别.不传则关闭; `-log` 或 `-log info` 记录认证与文件操作; `-log debug` 额外记录 `PROPFIND`/`OPTIONS`/`LOCK` 等元数据请求.
- `-sanitize`: 文件名清洗开关.Windows 上默认 `true`,其他系统默认 `false`;可用 `-sanitize=true` 在非 Windows 上强制开启,或用 `-sanitize=false` 在 Windows 上关闭.
- `-replacer`: 非法字符的替换符,默认为空(直接删除);例如 `-replacer=_` 会把 `a:b` 存为 `a_b`.替换符本身不能包含非法字符或 `/`.
- `-help` 或 `-h`: 显示帮助信息.

### 示例

```bash
go run main.go -address=localhost -port=8080 -username=admin -password=secret -path=./files -ext=.pdf,.xlsx -maxsize=10M -ssl
```

### 日志示例

```bash
go run main.go -log debug -port=8080 -username=admin -password=secret
```

开启后控制台输出形如:

```
2026/12/09 19:39:47 127.0.0.1 认证成功
2026/12/09 19:39:47 127.0.0.1 下载了 /hello.txt (404)
2026/12/09 19:39:47 127.0.0.1 上传了 /upload.txt (201)
2026/12/09 19:39:47 127.0.0.1 删除了 /upload.txt (204)
2026/12/09 19:39:47 127.0.0.1 PROPFIND / (207)
```

其中 `PROPFIND` 等元数据请求仅在 `-log debug` 下输出;使用 `-log` 或 `-log info` 时不会出现。

### 文件名清洗示例

默认删除非法字符(Windows 上自动开启,其他系统加 `-sanitize=true`):

```bash
# 上传 "asd".jpg,实际落盘为 asd.jpg
curl -u baiyun:baiyun -T '"asd".jpg' http://127.0.0.1:8080/

# 客户端仍可用原始名字读取、获取信息
curl -u baiyun:baiyun http://127.0.0.1:8080/%22asd%22.jpg
curl -u baiyun:baiyun -I -H 'Want-Digest: md5' http://127.0.0.1:8080/%22asd%22.jpg
```

指定替换符:

```bash
go run main.go -replacer=_
# a:b*c.jpg 会存为 a_b_c.jpg
```

## 安装

1. 确保你的系统上已安装Go.
2. 克隆此仓库:

   ```bash
   git clone https://github.com/yourusername/webdav-server.git
   cd webdav-server
   ```

3. 运行程序:

   ```bash
   go run main.go
   ```

4. 如果需要编译成二进制运行程序,参考Makefile

## 访问服务器

启动服务器后,可以通过在浏览器或WebDAV客户端中输入服务器的IP地址或域名加上端口号直接访问.不需要特定的后缀地址.

### Windows连接问题

Windows默认只支持可信的SSL证书进行HTTPS WebDAV连接,不支持自签名SSL证书与HTTP连接.要通过HTTP和基本认证连接到WebDAV服务器,请按照以下步骤操作：

1. **修改Windows注册表**:
   - 创建一个包含以下内容的bat文件,并以管理员身份运行：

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

2. **映射网络驱动器**:
   - 在“我的电脑”中,选择“映射网络驱动器”.
   - 选择“使用其他凭据连接”.
   - 输入WebDAV服务器URL（例如：`http://WEBDAV-SERVER/`）.
   - 在提示时提供用户名和密码.

也可以在CMD中使用以下命令添加：

```batch
net use * http://WEBDAV-SERVER/ /user:USERNAME /persistent:YES PASSWORD
```

### 文件上传问题

某些文件可能无法上传,因为`main.go`文件中的`isForbiddenFile()`函数对文件扩展名进行了过滤.该函数过滤了一些与远程执行、恶意软件或病毒相关的文件扩展名.如果需要修改禁止的扩展名列表,可以相应地编辑`isForbiddenFile()`函数.

#### 默认限制的文件后缀

```
// html后缀
"html", "htm", "shtml", "xhtml", "xht", "xhtm",
// PHP相关后缀
"php", "php5", "pht", "phtml", "shtml", "pwml", "phtm",
// JSP相关后缀
"jspx", "jsp", "jspf", "jspa", "jsw", "jsv", "jtml",
// ASP相关后缀
"asa", "asax", "cer", "cdx", "aspx", "ascx", "ashx", "asmx", "asp", "asp80", "asp81", "asp82", "asp83", "asp84", "asp85", "asp86", "asp87", "asp88", "asp89", "asp90",
// 其他危险后缀
"vbs", "asis", "sh", "bash", "csh", "ksh", "zsh", "reg", "cgi", "exe", "msi", "wsf", "hta", "cpl", "drv", "sys", "dll", "com", "bat", "pl", "cfc", "cfm", "ini",
```

## 安全考虑

- **自签名证书**: 当启用SSL且未找到证书文件时,程序会生成自签名证书.这适用于测试,但不推荐用于生产环境.
- **基本认证**: 基本认证用于简单性.对于生产环境,建议使用更安全的认证方法.

## 贡献

欢迎贡献！请随时提交拉取请求或打开问题.

## 许可证

本项目采用MIT许可证。原始版权声明 `Copyright (c) 2024 ryoakirasan` 与完整许可文本保留在 `LICENSE` 文件中，未作修改；本 fork 的新增代码同样在 MIT 许可证下提供。

