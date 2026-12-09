package main

import (
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"hash"
	"hash/adler32"
	"hash/crc32"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/net/webdav"
)

// wantMD5Key is used to pass the Want-Digest: md5 signal to ETager via the
// request context. Without this signal ETag keeps the upstream behavior.
type wantMD5Key struct{}

// digestSpec describes one digest algorithm accepted by the Want-Digest
// request header (RFC 3230 / RFC 9539).
type digestSpec struct {
	canonical string
	aliases   []string
	newHash   func() hash.Hash
}

var digestSpecs = []digestSpec{
	{canonical: "md5", aliases: []string{"md5"}, newHash: func() hash.Hash { return md5.New() }},
	{canonical: "sha-1", aliases: []string{"sha-1", "sha1", "sha"}, newHash: func() hash.Hash { return sha1.New() }},
	{canonical: "sha-256", aliases: []string{"sha-256", "sha256"}, newHash: func() hash.Hash { return sha256.New() }},
	{canonical: "sha-512", aliases: []string{"sha-512", "sha512"}, newHash: func() hash.Hash { return sha512.New() }},
	{canonical: "adler32", aliases: []string{"adler32"}, newHash: func() hash.Hash { return adler32.New() }},
	{canonical: "crc32", aliases: []string{"crc32"}, newHash: func() hash.Hash { return crc32.NewIEEE() }},
}

func findDigestSpec(name string) (digestSpec, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, spec := range digestSpecs {
		for _, alias := range spec.aliases {
			if name == alias {
				return spec, true
			}
		}
	}
	return digestSpec{}, false
}

// digestEntry is a cached set of digests for one file.
type digestEntry struct {
	modTimeNS int64
	size      int64
	values    map[string]string
}

var digestCache sync.Map // full file path -> digestEntry

// fileDigests computes every supported digest in a single pass over the file.
// Results are cached and invalidated when size or modification time changes.
func fileDigests(fullPath string) (map[string]string, error) {
	fi, err := os.Stat(fullPath)
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, os.ErrInvalid
	}

	if cached, ok := digestCache.Load(fullPath); ok {
		e := cached.(digestEntry)
		if e.modTimeNS == fi.ModTime().UnixNano() && e.size == fi.Size() {
			return e.values, nil
		}
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	hashes := make([]hash.Hash, len(digestSpecs))
	writers := make([]io.Writer, len(digestSpecs))
	for i, spec := range digestSpecs {
		hashes[i] = spec.newHash()
		writers[i] = hashes[i]
	}
	if _, err := io.Copy(io.MultiWriter(writers...), f); err != nil {
		return nil, err
	}

	values := make(map[string]string, len(digestSpecs))
	for i, spec := range digestSpecs {
		values[spec.canonical] = hex.EncodeToString(hashes[i].Sum(nil))
	}
	digestCache.Store(fullPath, digestEntry{
		modTimeNS: fi.ModTime().UnixNano(),
		size:      fi.Size(),
		values:    values,
	})
	return values, nil
}

// windowsIllegalChars 是 Windows 文件名中不允许出现的字符。
// '/' 是 WebDAV 路径分隔符,不在此列,只处理路径段内的字符。
const windowsIllegalChars = `\:*?"<>|`

// sanitizeWebdavName 把 WebDAV 路径每一段中的 Windows 非法字符替换为 replacer。
// replacer 为空时直接删除这些字符。替换结果不再含非法字符,因此该函数是幂等的。
func sanitizeWebdavName(name, replacer string) string {
	if name == "" {
		return name
	}
	parts := strings.Split(name, "/")
	for i, part := range parts {
		if part == "" || part == "." || part == ".." {
			continue
		}
		var b strings.Builder
		for _, r := range part {
			if strings.ContainsRune(windowsIllegalChars, r) {
				b.WriteString(replacer)
			} else {
				b.WriteRune(r)
			}
		}
		parts[i] = b.String()
	}
	return strings.Join(parts, "/")
}

// checksumFS wraps a webdav.FileSystem and exposes file info objects whose
// ETag() method returns the MD5 digest of the file content.
type checksumFS struct {
	webdav.FileSystem
	root     string
	sanitize bool
	replacer string
}

// clean 按配置清洗 WebDAV 路径。是否在 Windows 上启用由构造方决定。
func (fs *checksumFS) clean(name string) string {
	if fs.sanitize {
		return sanitizeWebdavName(name, fs.replacer)
	}
	return name
}

func (fs *checksumFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	return fs.FileSystem.Mkdir(ctx, fs.clean(name), perm)
}

func (fs *checksumFS) RemoveAll(ctx context.Context, name string) error {
	return fs.FileSystem.RemoveAll(ctx, fs.clean(name))
}

func (fs *checksumFS) Rename(ctx context.Context, oldName, newName string) error {
	return fs.FileSystem.Rename(ctx, fs.clean(oldName), fs.clean(newName))
}

// resolve converts a WebDAV path to a native file path, keeping the result
// inside root. An empty string means the path is not safe to use.
func (fs *checksumFS) resolve(name string) string {
	name = fs.clean(name)
	if name == "" || strings.ContainsRune(name, 0) {
		return ""
	}
	if filepath.Separator != '/' && strings.ContainsRune(name, filepath.Separator) {
		return ""
	}
	cleaned := path.Clean("/" + name)
	rel := strings.TrimPrefix(cleaned, "/")
	full := filepath.Join(fs.root, filepath.FromSlash(rel))
	check, err := filepath.Rel(fs.root, full)
	if err != nil || check == ".." || strings.HasPrefix(check, ".."+string(filepath.Separator)) {
		return ""
	}
	return full
}

func normalizeWebdavName(name string) string {
	if !strings.HasPrefix(name, "/") {
		name = "/" + name
	}
	return path.Clean(name)
}

func (fs *checksumFS) wrapInfo(fi os.FileInfo, name string) os.FileInfo {
	return &checksumFileInfo{FileInfo: fi, fs: fs, name: normalizeWebdavName(name)}
}

func (fs *checksumFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	name = fs.clean(name)
	f, err := fs.FileSystem.OpenFile(ctx, name, flag, perm)
	if err != nil {
		return nil, err
	}
	return &checksumFile{File: f, fs: fs, name: normalizeWebdavName(name)}, nil
}

func (fs *checksumFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	name = fs.clean(name)
	fi, err := fs.FileSystem.Stat(ctx, name)
	if err != nil {
		return nil, err
	}
	return fs.wrapInfo(fi, name), nil
}

// checksumFile decorates File.Stat/Readdir so that callers (including the
// Webdav property finder) see the MD5-aware FileInfo implementation.
type checksumFile struct {
	webdav.File
	fs   *checksumFS
	name string
}

func (f *checksumFile) Stat() (os.FileInfo, error) {
	fi, err := f.File.Stat()
	if err != nil {
		return nil, err
	}
	return f.fs.wrapInfo(fi, f.name), nil
}

func (f *checksumFile) Readdir(count int) ([]os.FileInfo, error) {
	fis, err := f.File.Readdir(count)
	if err != nil {
		return nil, err
	}
	out := make([]os.FileInfo, 0, len(fis))
	for _, fi := range fis {
		out = append(out, f.fs.wrapInfo(fi, path.Join(f.name, fi.Name())))
	}
	return out, nil
}

// checksumFileInfo implements webdav.ETager. It only overrides ETag when the
// request asked for Want-Digest: md5; otherwise it returns ErrNotImplemented
// so the upstream mtime+size ETag is used.
type checksumFileInfo struct {
	os.FileInfo
	fs   *checksumFS
	name string
}

func (fi *checksumFileInfo) ETag(ctx context.Context) (string, error) {
	if fi.IsDir() || ctx.Value(wantMD5Key{}) != true {
		return "", webdav.ErrNotImplemented
	}
	full := fi.fs.resolve(fi.name)
	if full == "" {
		return "", webdav.ErrNotImplemented
	}
	values, err := fileDigests(full)
	if err != nil {
		return "", webdav.ErrNotImplemented
	}
	return `"` + values["md5"] + `"`, nil
}

// wantDigestItem is one parsed Want-Digest entry with its quality value.
type wantDigestItem struct {
	spec  digestSpec
	q     float64
	order int
}

// parseWantDigest parses a Want-Digest header value. Unknown algorithms and
// entries with q=0 are ignored. Results are sorted by descending q.
func parseWantDigest(header string) []wantDigestItem {
	var items []wantDigestItem
	order := 0
	for _, part := range strings.Split(header, ",") {
		fields := strings.Split(part, ";")
		name := strings.TrimSpace(fields[0])
		spec, ok := findDigestSpec(name)
		if !ok {
			continue
		}
		q := 1.0
		for _, param := range fields[1:] {
			param = strings.TrimSpace(param)
			if len(param) < 2 || strings.ToLower(param[:2]) != "q=" {
				continue
			}
			parsed, err := strconv.ParseFloat(param[2:], 64)
			if err != nil || parsed < 0 || parsed > 1 {
				q = 0
				break
			}
			q = parsed
		}
		if q <= 0 {
			continue
		}
		items = append(items, wantDigestItem{spec: spec, q: q, order: order})
		order++
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].q == items[j].q {
			return items[i].order < items[j].order
		}
		return items[i].q > items[j].q
	})
	return items
}

// withWantDigest answers Want-Digest on GET/HEAD by setting a Digest response
// header. The actual digests are computed once per file and cached.
func withWantDigest(next http.Handler, fs *checksumFS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		header := r.Header.Get("Want-Digest")
		if header == "" {
			next.ServeHTTP(w, r)
			return
		}
		items := parseWantDigest(header)
		for _, item := range items {
			if item.spec.canonical == "md5" {
				r = r.WithContext(context.WithValue(r.Context(), wantMD5Key{}, true))
				break
			}
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			if len(items) > 0 {
				full := fs.resolve(r.URL.Path)
				if full != "" {
					if values, err := fileDigests(full); err == nil {
						parts := make([]string, 0, len(items))
						for _, item := range items {
							if value, ok := values[item.spec.canonical]; ok {
								parts = append(parts, item.spec.canonical+"="+value)
							}
						}
						if len(parts) > 0 {
							w.Header().Set("Digest", strings.Join(parts, ", "))
						}
					}
				}
			}
		}
		next.ServeHTTP(w, r)
	})
}

// unused but kept explicit: digest cache entries expire with file metadata;
// this helper is useful for tests and for callers that need a fresh value.
func invalidateDigest(fullPath string) {
	digestCache.Delete(fullPath)
}
