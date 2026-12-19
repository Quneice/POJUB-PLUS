// Package suo5 bundles the SUO5 v2.2.0 HTTP forward proxy server-side scripts
// (JSP/PHP/ASPX, MIT licensed) used by the platform's forward-tunnel adapter.
//
// SUO5 architecture: the server script is uploaded next to an existing webshell
// on the target; the platform runs the suo5 CLI locally with
// `-t <server-script-url> -l 127.0.0.1:<port>` to expose a local SOCKS5 proxy
// that tunnels traffic over HTTP through the target host.
//
// The 12MB CLI binary is intentionally NOT embedded in the repository: it is
// resolved on demand (env override → app dir → dataDir cache → PATH →
// downloaded from the official GitHub release into dataDir/suo5/).
package suo5

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const Version = "2.2.0"

// Embedded SUO5 v2.2.0 server-script hashes (sha256).
const (
	phpAssetSHA256  = "fd324c46f155c49f843429171b7aeabaf93f07474c0f58f937d8d3f2666fe883"
	jspAssetSHA256  = "dce872632388cd739190e1c7ffbb48beb89d8653e44ffa805852a2857699f13f"
	aspxAssetSHA256 = "6e159e3e0ee8d5dc17a26b89c985761e35f0c52c0702027b88d8c5f8135d21af"
	// Official v2.2.0 Windows amd64 CLI hash (verified when downloaded from the
	// default official release URL).
	winClientSHA256 = "e0e83bbcdae5bddc0cf1367207f454b32b6c110ebfa2a46589c18932fdb946ac"

	envSuo5Bin         = "POJUN_SUO5_BIN"
	envSuo5DownloadURL = "POJUN_SUO5_DOWNLOAD_URL"
	envSuo5SHA256      = "POJUN_SUO5_SHA256"
)

//go:embed assets/suo5.jsp assets/suo5.php assets/suo5.aspx assets/LICENSE
var assetFS embed.FS

// Asset returns the SUO5 v2.2.0 server-side script for a language.
func Asset(lang string) (filename string, data []byte, err error) {
	var assetPath, wantHash string
	switch strings.ToLower(strings.TrimSpace(lang)) {
	case "php", "phpcmd", "phpxor", "behinder_php", "phpenc":
		assetPath, filename, wantHash = "assets/suo5.php", "suo5.php", phpAssetSHA256
	case "jsp", "jspjs", "jspenc", "java":
		assetPath, filename, wantHash = "assets/suo5.jsp", "suo5.jsp", jspAssetSHA256
	case "aspx", "asp", "aspnet":
		assetPath, filename, wantHash = "assets/suo5.aspx", "suo5.aspx", aspxAssetSHA256
	default:
		return "", nil, fmt.Errorf("SUO5 服务端脚本不支持语言 %q（支持 php / jsp / aspx）", lang)
	}
	data, err = assetFS.ReadFile(assetPath)
	if err != nil {
		return "", nil, fmt.Errorf("读取内嵌 SUO5 脚本失败: %w", err)
	}
	sum := sha256.Sum256(data)
	if hex.EncodeToString(sum[:]) != wantHash {
		return "", nil, fmt.Errorf("内嵌 SUO5 脚本校验失败（%s）", filename)
	}
	return filename, data, nil
}

// License returns the bundled MIT license text.
func License() ([]byte, error) {
	return assetFS.ReadFile("assets/LICENSE")
}

// ClientBinaryName returns the platform-specific suo5 CLI filename.
func ClientBinaryName() string {
	return ClientBinaryNameFor(runtime.GOOS, runtime.GOARCH)
}

// ClientBinaryNameFor returns the release asset filename for goos/goarch.
func ClientBinaryNameFor(goos, goarch string) string {
	name := "suo5-" + goos + "-" + goarch
	if goos == "windows" {
		name += ".exe"
	}
	return name
}

// ClientBinary resolves an already-installed local suo5 CLI binary:
//  1. POJUN_SUO5_BIN env override (must exist);
//  2. matching binary next to the app executable / suo5/ / build/bin/ / bin/;
//  3. cached download in dataDir/suo5/;
//  4. `suo5` on PATH.
//
// It does not download; see EnsureClientBinary for on-demand download.
func ClientBinary(dataDir string) (string, error) {
	if override := strings.TrimSpace(os.Getenv(envSuo5Bin)); override != "" {
		if st, err := os.Stat(override); err != nil || st.IsDir() {
			return "", fmt.Errorf("%s 指向的 SUO5 客户端不存在或不是文件: %s", envSuo5Bin, override)
		}
		return override, nil
	}
	exeName := ClientBinaryName()
	var candidates []string
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(dir, exeName),
			filepath.Join(dir, "suo5", exeName),
			filepath.Join(dir, "..", "suo5", exeName),
		)
	}
	if cwd, err := os.Getwd(); err == nil {
		candidates = append(candidates,
			filepath.Join(cwd, "build", "bin", exeName),
			filepath.Join(cwd, "build", "bin", "suo5", exeName),
			filepath.Join(cwd, "bin", exeName),
		)
	}
	if dir := strings.TrimSpace(dataDir); dir != "" {
		candidates = append(candidates, filepath.Join(dir, "suo5", exeName))
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	if p, err := exec.LookPath("suo5"); err == nil && p != "" {
		if st, serr := os.Stat(p); serr == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("未找到适用于 %s/%s 的 SUO5 客户端二进制 %s；请设置 %s，放到程序目录/data/suo5，或安装 suo5 到 PATH",
		runtime.GOOS, runtime.GOARCH, exeName, envSuo5Bin)
}

// ClientDownloadURL returns the default download URL for the current platform.
func ClientDownloadURL() string {
	return ClientDownloadURLFor(runtime.GOOS, runtime.GOARCH)
}

// ClientDownloadURLFor returns the official v2.2.0 release asset URL.
func ClientDownloadURLFor(goos, goarch string) string {
	return fmt.Sprintf("https://github.com/zema1/suo5/releases/download/v%s/%s", Version, ClientBinaryNameFor(goos, goarch))
}

// EnsureClientBinary resolves a local suo5 CLI binary and, when missing,
// downloads the official release asset into dataDir/suo5/ on demand (bounded
// size + optional sha256 verification). No binary is embedded in the repo.
func EnsureClientBinary(ctx context.Context, dataDir string) (string, error) {
	if p, err := ClientBinary(dataDir); err == nil {
		return p, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	dir := strings.TrimSpace(dataDir)
	if dir == "" {
		dir = os.TempDir()
	}
	outDir := filepath.Join(dir, "suo5")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", fmt.Errorf("创建 SUO5 客户端缓存目录失败: %w", err)
	}
	target := filepath.Join(outDir, ClientBinaryName())
	if st, err := os.Stat(target); err == nil && !st.IsDir() && st.Size() > 0 {
		return target, nil
	}
	downloadURL, custom := os.LookupEnv(envSuo5DownloadURL)
	downloadURL = strings.TrimSpace(downloadURL)
	if downloadURL == "" {
		downloadURL = ClientDownloadURL()
	} else {
		downloadURL = expandDownloadTemplate(downloadURL)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", fmt.Errorf("SUO5 下载地址无效: %w", err)
	}
	client := &http.Client{Timeout: 120 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("SUO5 客户端不可用且按需下载失败（%s）；可设置 %s 指向本地 suo5 二进制: %w", downloadURL, envSuo5Bin, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("SUO5 客户端按需下载失败: HTTP %d（%s）；可设置 %s 指向本地 suo5 二进制", resp.StatusCode, downloadURL, envSuo5Bin)
	}
	const maxClientSize = 64 << 20
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxClientSize+1))
	if err != nil {
		return "", fmt.Errorf("下载 SUO5 客户端失败: %w", err)
	}
	if len(data) > maxClientSize {
		return "", fmt.Errorf("SUO5 客户端下载超过大小上限（%d 字节）", maxClientSize)
	}
	if len(data) == 0 {
		return "", fmt.Errorf("SUO5 客户端下载内容为空（%s）", downloadURL)
	}
	wantHash := strings.ToLower(strings.TrimSpace(os.Getenv(envSuo5SHA256)))
	if wantHash == "" && !custom && runtime.GOOS == "windows" && runtime.GOARCH == "amd64" {
		wantHash = winClientSHA256
	}
	if wantHash != "" {
		sum := sha256.Sum256(data)
		if hex.EncodeToString(sum[:]) != wantHash {
			return "", fmt.Errorf("SUO5 客户端校验失败（sha256 不匹配）")
		}
	}
	tmp := target + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", fmt.Errorf("写入 SUO5 客户端缓存失败: %w", err)
	}
	_ = os.Remove(target)
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("安装 SUO5 客户端缓存失败: %w", err)
	}
	return target, nil
}

func expandDownloadTemplate(tmpl string) string {
	if !strings.Contains(tmpl, "{") {
		return tmpl
	}
	r := strings.NewReplacer(
		"{version}", Version,
		"{os}", runtime.GOOS,
		"{arch}", runtime.GOARCH,
		"{bin}", ClientBinaryName(),
	)
	return r.Replace(tmpl)
}
