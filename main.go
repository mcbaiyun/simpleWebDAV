package main

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"golang.org/x/net/webdav"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// 日志开关：logDebug 为真时 logEnabled 也为真
var (
	logEnabled bool
	logDebug   bool
)

// normalizeLogArgs 让 -log、-log info、-log debug 三种写法都能被 flag 正确解析。
// Go 的 flag 包会把独立出现的 -log 视为布尔参数，无法再接收后面的级别，
// 因此先统一规范化为 -log=<级别>。
func normalizeLogArgs(args []string) []string {
	normalized := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == "-log" || args[i] == "--log" {
			if i+1 < len(args) && !strings.HasPrefix(args[i+1], "-") {
				normalized = append(normalized, args[i]+"="+args[i+1])
				i++
			} else {
				normalized = append(normalized, args[i]+"=info")
			}
			continue
		}
		normalized = append(normalized, args[i])
	}
	return normalized
}

func logEvent(format string, args ...interface{}) {
	if logEnabled {
		log.Printf(format, args...)
	}
}

func logDebugEvent(format string, args ...interface{}) {
	if logDebug {
		log.Printf(format, args...)
	}
}

// clientIP 从 RemoteAddr 中取出纯 IP,避免带上端口号
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// isMetadataRequest 判断是否为 WebDAV 元数据/保活类请求
func isMetadataRequest(method string) bool {
	switch method {
	case "PROPFIND", "PROPPATCH", "OPTIONS", "LOCK", "UNLOCK", "HEAD":
		return true
	}
	return false
}

// requestPath 从 Destination 等绝对 URL 请求头中提取路径
func requestPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	return u.Path
}

// describeOperation 将 WebDAV 操作翻译成中文描述
func describeOperation(r *http.Request) string {
	path := r.URL.Path
	switch r.Method {
	case "GET":
		return fmt.Sprintf("下载了 %s", path)
	case "PUT":
		return fmt.Sprintf("上传了 %s", path)
	case "DELETE":
		return fmt.Sprintf("删除了 %s", path)
	case "MOVE":
		if dest := r.Header.Get("Destination"); dest != "" {
			return fmt.Sprintf("移动/改名了 %s 到 %s", path, requestPath(dest))
		}
		return fmt.Sprintf("移动/改名了 %s", path)
	case "COPY":
		if dest := r.Header.Get("Destination"); dest != "" {
			return fmt.Sprintf("复制了 %s 到 %s", path, requestPath(dest))
		}
		return fmt.Sprintf("复制了 %s", path)
	case "MKCOL":
		return fmt.Sprintf("创建了目录 %s", path)
	default:
		return fmt.Sprintf("%s %s", r.Method, path)
	}
}

// statusRecorder 记录响应状态码,同时保持 Flusher 能力
type statusRecorder struct {
	http.ResponseWriter
	status  int
	written bool
}

func (s *statusRecorder) WriteHeader(code int) {
	if !s.written {
		s.status = code
		s.written = true
	}
	s.ResponseWriter.WriteHeader(code)
}

func (s *statusRecorder) Write(b []byte) (int, error) {
	if !s.written {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(b)
}

func (s *statusRecorder) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// Unwrap 让 http.ResponseController 能访问到底层 ResponseWriter
func (s *statusRecorder) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

func main() {
	var address, port, username, password, path, maxSize, extensions, logLevel, replacer string
	var ssl, sanitize, help bool
	flag.StringVar(&address, "address", "localhost", "监听地址")
	flag.StringVar(&port, "port", "8080", "端口监听")
	flag.StringVar(&username, "username", "", "认证用户名")
	flag.StringVar(&password, "password", "", "认证密码")
	flag.StringVar(&path, "path", "./files", "WebDAV文件存储路径,留空将会自动生成files目录作为路径")
	flag.StringVar(&extensions, "ext", "", "允许的文件扩展名,逗号分隔,例如：\".pdf,.xlsx\"")
	flag.StringVar(&maxSize, "maxsize", "", "允许上传的最大文件大小,例如：10M,2G")
	flag.StringVar(&logLevel, "log", "", "输出控制台日志: -log 或 -log info 记录认证与文件操作, -log debug 额外记录 PROPFIND/OPTIONS 等元数据请求")
	flag.BoolVar(&sanitize, "sanitize", runtime.GOOS == "windows", "自动清除文件名中的非法字符: Windows 上默认开启,其他系统默认关闭;可用 -sanitize=true/false 显式覆盖")
	flag.StringVar(&replacer, "replacer", "", "替换 Windows 非法字符的字符串,默认为空(直接删除),例如: -replacer=_")
	flag.BoolVar(&ssl, "ssl", false, "启用SSL,如果目录下存在同名的cert.pem和key.pem会自动引用,如果没有会生成自签证书")
	flag.BoolVar(&help, "help", false, "显示帮助信息")
	flag.BoolVar(&help, "h", false, "显示帮助信息")

	flag.CommandLine.Parse(normalizeLogArgs(os.Args[1:]))
	// 检查是否传入了 --help 或 -h 参数
	if help {
		flag.Usage()
		return
	}

	// 解析日志级别
	switch logLevel {
	case "":
		logEnabled, logDebug = false, false
	case "info":
		logEnabled, logDebug = true, false
	case "debug":
		logEnabled, logDebug = true, true
	default:
		fmt.Printf("未知的日志级别: %s,可选值为 info 或 debug\n", logLevel)
		return
	}

	// 替换符本身不能含非法字符或路径分隔符,否则清洗会破坏路径结构
	if replacer != "" && strings.ContainsAny(replacer, windowsIllegalChars+"/") {
		fmt.Printf("替换符不能包含 Windows 非法字符或路径分隔符: %s\n", replacer)
		return
	}
	// 如果密码为空,则生成一个随机密码写入到特定文件中
	// username、password如果没有赋值，在本地生成一个auth.json文件，里面是一个对象，有username和password
	if username == "" || password == "" {
		authFilePath := filepath.Join("auth.json")
		if _, err := os.Stat(authFilePath); os.IsNotExist(err) {
			fmt.Println("用户名或密码为空,生成随机密码并写入到auth.json文件中")
			// 生成随机密码
			password = generateRandomPassword(10)
			authData := map[string]string{
				"username": "user",
				"password": password,
			}
			authJSON, err := json.MarshalIndent(authData, "", "  ")
			if err != nil {
				log.Fatalf("无法生成JSON: %v", err)
			}
			err = os.WriteFile(authFilePath, authJSON, 0644)
			if err != nil {
				log.Fatalf("无法写入auth.json文件: %v", err)
			}
		} else {
			// 读取auth.json文件
			authJSON, err := os.ReadFile(authFilePath)
			if err != nil {
				log.Fatalf("无法读取auth.json文件: %v", err)
			}
			var authData map[string]string
			err = json.Unmarshal(authJSON, &authData)
			if err != nil {
				log.Fatalf("无法解析auth.json文件: %v", err)
			}
			fmt.Println("auth.json存在,读取auth.json中登录用户名与密码")
			username = authData["username"]
			password = authData["password"]
		}
	}
	// 组合地址和端口
	listenAddress := fmt.Sprintf("%s:%s", address, port)

	// 验证并处理路径
	absPath, err := validateAndNormalizePath(path)
	if err != nil {
		fmt.Printf("路径验证异常: %s\n", err)
		return
	}

	// 创建WebDAV处理器
	// 本fork: 用 checksumFS 包装 webdav.Dir，使 ETag 返回文件内容的 MD5，
	// 并在 Windows 上按需清洗文件名中的非法字符。
	webdavFS := &checksumFS{
		FileSystem: webdav.Dir(absPath),
		root:       absPath,
		sanitize:   sanitize,
		replacer:   replacer,
	}
	handler := &webdav.Handler{
		FileSystem: webdavFS,
		LockSystem: webdav.NewMemLS(),
	}
	// 本fork: 支持 Want-Digest 请求头，在响应中返回 Digest 头。
	digestHandler := withWantDigest(handler, webdavFS)
	// 解析上传文件大小的限制
	var maxUploadSize int64
	if maxSize != "" {
		maxUploadSize, err = parseMaxSize(maxSize)
		if err != nil {
			fmt.Printf("文件大小体积转换异常: %s\n", err)
			return
		}
	}

	// 解析允许的文件后缀
	allowedExtensions := parseExtensions(extensions)

	// 创建HTTP服务器,并添加基本认证
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)

		// 检查用户名和密码
		user, pass, ok := r.BasicAuth()
		if !ok || user != username || pass != password {
			logEvent("%s 认证失败", ip)
			w.Header().Set("WWW-Authenticate", `Basic realm="Restricted"`)
			http.Error(w, "Unauthorized", http.StatusUnauthorized)
			return
		}
		logEvent("%s 认证成功", ip)

		// 记录请求结果:元数据请求仅在 debug 级别输出
		recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		defer func() {
			if isMetadataRequest(r.Method) {
				logDebugEvent("%s %s %s (%d)", ip, r.Method, r.URL.Path, recorder.status)
			} else {
				logEvent("%s %s (%d)", ip, describeOperation(r), recorder.status)
			}
		}()

		// 检查文件后缀
		if r.Method == "PUT" {
			filename := filepath.Base(r.URL.Path)
			ext := strings.ToLower(filepath.Ext(filename))
			if (len(allowedExtensions) > 0 && !allowedExtensions[ext]) || isForbiddenFile(filename) {
				http.Error(recorder, "未经允许的文件后缀", http.StatusForbidden)
				return
			}
		}
		// 检查用户修改文件后缀是否符合规范
		if r.Method == "MOVE" || r.Method == "COPY" {
			destination := r.Header.Get("Destination")
			if destination != "" {
				ext := strings.ToLower(filepath.Ext(destination))
				if (len(allowedExtensions) > 0 && !allowedExtensions[ext]) || isForbiddenFile(destination) {
					http.Error(recorder, "未经允许的文件后缀", http.StatusForbidden)
					return
				}
			}
		}
		// 限制上传文件大小
		if r.Method == "PUT" && maxUploadSize > 0 {
			// 从请求头中获取预期的实体长度
			// MACOS自带的文件管理系统连接WebDAV服务器时,会自动添加该请求头
			entitySizeStr := r.Header.Get("X-Expected-Entity-Length")
			if entitySizeStr == "" {
				// 如果没有该请求头,则使用Content-Length
				entitySizeStr = r.Header.Get("Content-Length")
			}
			entitySize, _ := strconv.ParseInt(entitySizeStr, 10, 64)
			if entitySize > maxUploadSize {
				http.Error(recorder, "文件超出体积限制", http.StatusRequestEntityTooLarge)
				return
			}
			// 防止对应请求头都没有体积参数
			bodySize, newBody, _ := getFileSize(r.Body)
			if bodySize > maxUploadSize {
				http.Error(recorder, "文件超出体积限制", http.StatusRequestEntityTooLarge)
				newBody = io.NopCloser(nil)
				return
			}
			r.Body = newBody
		}
		// 只针对PUT、COPY、MOVE操作监听文件，避免过多IO操作
		if r.Method == "PUT" || r.Method == "COPY" || r.Method == "MOVE" {
			watchDirectoryRemoveFile(absPath)
		}
		// 处理WebDAV请求
		if r.Body != nil {
			digestHandler.ServeHTTP(recorder, r)
		}
	})

	logLevelName := logLevel
	if logLevelName == "" {
		logLevelName = "关闭"
	}
	logEvent("启动配置: %s, SSL=%t, 文件存储路径=%s, 日志=%s", listenAddress, ssl, absPath, logLevelName)

	// 启动HTTP服务器
	if ssl {
		// 检查是否存在同名证书文件
		certFile := "cert.pem"
		keyFile := "key.pem"
		if _, err := os.Stat(certFile); os.IsNotExist(err) {
			// 生成自签名证书
			cert, key, err := generateSelfSignedCert()
			if err != nil {
				fmt.Printf("生成自签名证书时出错: %s\n", err)
				return
			}

			// 保存证书和密钥到文件
			if err := os.WriteFile(certFile, cert, 0600); err != nil {
				fmt.Printf("写入证书文件时出错: %s\n", err)
				return
			}
			if err := os.WriteFile(keyFile, key, 0600); err != nil {
				fmt.Printf("写入密钥文件时出错: %s\n", err)
				return
			}
		}

		// 配置TLS
		tlsConfig := &tls.Config{
			MinVersion: tls.VersionTLS12, // 最低支持TLS 1.2
			MaxVersion: tls.VersionTLS13, // 最高支持TLS 1.3
			CipherSuites: []uint16{
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			},
		}

		// 启动HTTPS服务器
		server := &http.Server{
			Addr:      listenAddress,
			TLSConfig: tlsConfig,
		}

		fmt.Printf("启动 WebDAV 服务(SSL) %s 文件存储路径: %s\n", listenAddress, absPath)
		if err := server.ListenAndServeTLS(certFile, keyFile); err != nil {
			fmt.Printf("启动 WebDAV 服务(SSL)异常: %s\n", err)
		}
	} else {
		// 启动HTTP服务器
		fmt.Printf("启动 WebDAV 服务 %s 文件存储路径: %s\n", listenAddress, absPath)
		if err := http.ListenAndServe(listenAddress, nil); err != nil {
			fmt.Printf("启动 WebDAV 服务异常: %s\n", err)
		}
	}
}

// 随机密码生成
func generateRandomPassword(length int) string {
	charset := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	var password strings.Builder
	for i := 0; i < length; i++ {
		randomIndex, _ := rand.Int(rand.Reader, big.NewInt(int64(len(charset))))
		password.WriteByte(charset[randomIndex.Int64()])
	}
	return password.String()
}

// 获取body大小
func getFileSize(body io.ReadCloser) (int64, io.ReadCloser, error) {
	// 使用 io.TeeReader 将请求体复制到一个缓冲区中,并计算其大小
	var buf bytes.Buffer
	teeReader := io.TeeReader(body, &buf)
	size, err := io.Copy(&buf, teeReader)
	if err != nil {
		fmt.Println("读取文件体积异常: ", err)
		return 0, nil, err
	}
	return size, io.NopCloser(&buf), nil
}

// 监听目录并删除符合条件的文件,删除macos的脏数据和字节为0的数据
func watchDirectoryRemoveFile(dir string) {
	// 遍历目录并删除符合条件的文件
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if !info.IsDir() {
			// 删除macos的脏数据文件
			if strings.HasPrefix(info.Name(), "._") || info.Size() == 0 {
				err := os.Remove(path)
				if err != nil {
					return err
				}
				logEvent("清理了垃圾文件 %s", path)
			}
			// 删除包含危险后缀的文件
			if isForbiddenFile(info.Name()) {
				err := os.Remove(path)
				if err != nil {
					return err
				}
				logEvent("清理了危险后缀文件 %s", path)
			}
		}
		return nil
	})
	if err != nil {
		logEvent("工作目录异常 %s: %v", dir, err)
	}
}

// parseMaxSize 解析上传文件大小的限制
func parseMaxSize(maxSize string) (int64, error) {
	var size int64
	var unit string

	// 使用正则表达式解析大小和单位
	_, err := fmt.Sscanf(maxSize, "%d%s", &size, &unit)
	if err != nil {
		return 0, fmt.Errorf("错误的最大文件体积: %s", maxSize)
	}

	// 根据单位转换为字节数
	switch strings.ToLower(unit) {
	case "g", "gb":
		size *= 1024 * 1024 * 1024
	case "m", "mb":
		size *= 1024 * 1024
	case "k", "kb":
		size *= 1024
	default:
		return 0, fmt.Errorf("错误的符号: %s", unit)
	}

	return size, nil
}

// 检查文件名是否包含不允许的后缀
func isForbiddenFile(filename string) bool {
	// 定义不允许的后缀列表
	var forbiddenSuffixes = []string{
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
	}
	// 从文件名末尾开始检查
	parts := strings.Split(filename, ".")
	for i := len(parts) - 1; i >= 0; i-- {
		suffix := parts[i]
		for _, forbidden := range forbiddenSuffixes {
			if suffix == forbidden {
				return true
			}
		}
	}
	return false
}

// 解析允许的文件后缀
func parseExtensions(extensions string) map[string]bool {
	extMap := make(map[string]bool)
	if extensions == "" {
		return extMap
	}
	extList := strings.Split(extensions, ",")
	for _, ext := range extList {
		ext = strings.ToLower(strings.TrimSpace(ext))
		extMap[ext] = true
	}
	return extMap
}

// 生成自签名证书
func generateSelfSignedCert() (certPEM, keyPEM []byte, err error) {
	// 生成RSA密钥对
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("RSA key生成异常: %w", err)
	}

	// 创建证书模板
	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName:         "localhost",
			Organization:       []string{"WebDAV"},
			OrganizationalUnit: []string{"Development"},
		},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(time.Hour * 24 * 365 * 10),

		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// 生成自签名证书
	certDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("证书生成异常: %w", err)
	}

	// 编码证书和密钥为PEM格式
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})

	return certPEM, keyPEM, nil
}

// 验证并规范化路径
func validateAndNormalizePath(path string) (string, error) {
	// 获取当前工作目录
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("获取当前文件目录时出错: %w", err)
	}

	// 将相对路径转换为绝对路径
	absPath, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("将目录路径转换为绝对路径时出错: %w", err)
	}
	// 确保路径是当前工作目录的子目录
	if absPath == wd || !strings.HasPrefix(absPath, wd) {
		return "", fmt.Errorf("目录路径必须是当前文件目录的子目录")
	}
	// 检查文件夹是否存在
	if _, err := os.Stat(absPath); os.IsNotExist(err) {
		// 文件夹不存在,创建它
		err := os.Mkdir(absPath, 0755)
		if err != nil {
			return "", err
		}
	}
	return absPath, nil
}
