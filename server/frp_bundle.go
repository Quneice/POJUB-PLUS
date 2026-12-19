package server

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// 10：FRP 二进制（frps / frpc）按需获取 —— 不入仓库、不内嵌大文件。
// 顺序：本地缓存 data/frp/<version>/<platform>/ > POJUN_FRP_DIR 预置文件 >
// 按需下载（默认 GitHub 官方 release，失败回退镜像前缀；支持自定义模板）。

const frpDefaultVersionForDownload = "0.69.1"

func frpPlatformFor(goos, goarch string) (string, error) {
	switch goos + "/" + goarch {
	case "linux/amd64", "linux/arm64", "linux/arm", "linux/386",
		"windows/amd64", "windows/386", "windows/arm64",
		"darwin/amd64", "darwin/arm64", "freebsd/amd64":
		return goos + "_" + goarch, nil
	}
	return "", fmt.Errorf("不支持的 FRP 平台 %s/%s（支持 linux/windows/darwin/freebsd 常见架构）", goos, goarch)
}

func frpArchiveExt(goos string) string {
	if goos == "windows" {
		return "zip"
	}
	return "tar.gz"
}

func frpExeName(which, goos string) string {
	if goos == "windows" {
		return which + ".exe"
	}
	return which
}

func expandFRPTemplate(tmpl, version, goos, goarch string) string {
	r := strings.NewReplacer(
		"{version}", version,
		"{os}", goos,
		"{arch}", goarch,
		"{ext}", frpArchiveExt(goos),
	)
	return r.Replace(tmpl)
}

func frpDownloadURLs(version, goos, goarch, tmpl string) []string {
	if strings.TrimSpace(tmpl) != "" {
		return []string{expandFRPTemplate(strings.TrimSpace(tmpl), version, goos, goarch)}
	}
	ext := frpArchiveExt(goos)
	file := fmt.Sprintf("frp_%s_%s_%s.%s", version, goos, goarch, ext)
	official := fmt.Sprintf("https://github.com/fatedier/frp/releases/download/v%s/%s", version, file)
	urls := []string{official}
	for _, prefix := range []string{"https://ghproxy.com/", "https://mirror.ghproxy.com/", "https://gh-proxy.com/"} {
		urls = append(urls, prefix+official)
	}
	return urls
}

// extractFRPBinary pulls the requested executable out of a .tar.gz or .zip
// release archive (matching by base filename).
func extractFRPBinary(archive []byte, goos, exeName string) ([]byte, error) {
	if frpArchiveExt(goos) == "zip" {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, fmt.Errorf("解析 frp zip 失败: %w", err)
		}
		for _, f := range zr.File {
			if f.FileInfo().IsDir() || filepath.Base(strings.ReplaceAll(f.Name, "\\", "/")) != exeName {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			const maxBin = 128 << 20
			data, err := io.ReadAll(io.LimitReader(rc, maxBin+1))
			rc.Close()
			if err != nil {
				return nil, err
			}
			if len(data) > maxBin {
				return nil, fmt.Errorf("frp 归档内 %s 超过大小上限", exeName)
			}
			return data, nil
		}
		return nil, fmt.Errorf("frp zip 归档中未找到 %s", exeName)
	}
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, fmt.Errorf("解析 frp tar.gz 失败: %w", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	const maxBin = 128 << 20
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		if filepath.Base(strings.ReplaceAll(hdr.Name, "\\", "/")) != exeName {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxBin+1))
		if err != nil {
			return nil, err
		}
		if len(data) > maxBin {
			return nil, fmt.Errorf("frp 归档内 %s 超过大小上限", exeName)
		}
		return data, nil
	}
	return nil, fmt.Errorf("frp tar.gz 归档中未找到 %s", exeName)
}

func readIfNonEmptyFile(path string) ([]byte, bool) {
	st, err := os.Stat(path)
	if err != nil || st.IsDir() || st.Size() <= 0 {
		return nil, false
	}
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return nil, false
	}
	return data, true
}

// ensureFRPBinary returns the frps/frpc executable bytes for goos/goarch,
// consulting the local cache, POJUN_FRP_DIR, then downloading on demand.
func (s *Server) ensureFRPBinary(ctx context.Context, version, goos, goarch, which, downloadTmpl string) ([]byte, error) {
	version = strings.TrimSpace(version)
	if version == "" {
		version = frpDefaultVersionForDownload
	}
	platform, err := frpPlatformFor(goos, goarch)
	if err != nil {
		return nil, err
	}
	exeName := frpExeName(which, goos)
	dataDir := ""
	if s != nil {
		dataDir = s.dataDir
	}
	if dataDir == "" {
		dataDir = os.TempDir()
	}
	cacheDir := filepath.Join(dataDir, "frp", version, platform)
	cachePath := filepath.Join(cacheDir, exeName)
	if data, ok := readIfNonEmptyFile(cachePath); ok {
		return data, nil
	}
	// 1) POJUN_FRP_DIR: extracted binary or archive pre-seeded by the operator.
	if dir := strings.TrimSpace(os.Getenv("POJUN_FRP_DIR")); dir != "" {
		for _, p := range []string{
			filepath.Join(dir, platform, exeName),
			filepath.Join(dir, exeName),
			filepath.Join(dir, version, platform, exeName),
		} {
			if data, ok := readIfNonEmptyFile(p); ok {
				return data, nil
			}
		}
		archivePath := filepath.Join(dir, fmt.Sprintf("frp_%s_%s_%s.%s", version, goos, goarch, frpArchiveExt(goos)))
		if archive, ok := readIfNonEmptyFile(archivePath); ok {
			data, xerr := extractFRPBinary(archive, goos, exeName)
			if xerr == nil {
				return data, nil
			}
		}
	}
	// 2) On-demand download (serialized to avoid duplicate downloads).
	if s != nil {
		s.frpBundleMu.Lock()
		defer s.frpBundleMu.Unlock()
		if data, ok := readIfNonEmptyFile(cachePath); ok {
			return data, nil
		}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	var lastErr error
	client := &http.Client{Timeout: 180 * time.Second}
	for _, u := range frpDownloadURLs(version, goos, goarch, downloadTmpl) {
		req, rerr := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if rerr != nil {
			lastErr = rerr
			continue
		}
		resp, derr := client.Do(req)
		if derr != nil {
			lastErr = derr
			continue
		}
		const maxArchive = 160 << 20
		archive, rerr := io.ReadAll(io.LimitReader(resp.Body, maxArchive+1))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		if rerr != nil {
			lastErr = rerr
			continue
		}
		if len(archive) > maxArchive {
			lastErr = fmt.Errorf("归档超过大小上限")
			continue
		}
		data, xerr := extractFRPBinary(archive, goos, exeName)
		if xerr != nil {
			lastErr = xerr
			continue
		}
		if err := os.MkdirAll(cacheDir, 0o755); err == nil {
			tmp := cachePath + ".tmp"
			if werr := os.WriteFile(tmp, data, 0o755); werr == nil {
				_ = os.Remove(cachePath)
				_ = os.Rename(tmp, cachePath)
			}
		}
		return data, nil
	}
	if lastErr == nil {
		lastErr = errors.New("无可用下载地址")
	}
	return nil, fmt.Errorf("获取 frp %s（%s v%s）失败: %v；可设置 POJUN_FRP_DIR 指向预置的 frp 发布包目录", exeName, platform, version, lastErr)
}
