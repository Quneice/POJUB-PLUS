package server

import (
	"embed"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
)

// Stowaway 预编译二进制（admin / agent，多平台）直接内嵌进主服务，项目主机
// 启动 admin 或向导目标机提供 agent 下载时都不依赖外部目录。
//
//go:embed stowaway_files/*
var stowawayAssetFS embed.FS

type stowawayAsset struct {
	Name  string `json:"name"`
	Role  string `json:"role"` // admin | agent
	OS    string `json:"os"`
	Arch  string `json:"arch"`
	Label string `json:"label"`
	Size  int64  `json:"size"`
}

var (
	stowawayAssetsOnce sync.Once
	stowawayAssetsList []stowawayAsset
)

var stowawayArchLabels = map[string]string{
	"linux/amd64":   "Linux x86_64 (amd64)",
	"linux/386":     "Linux x86 (32 位)",
	"linux/arm64":   "Linux arm64 (aarch64)",
	"windows/amd64": "Windows x64 (amd64)",
	"windows/386":   "Windows x86 (32 位)",
	"freebsd/386":   "FreeBSD x86 (32 位)",
	"freebsd/arm":   "FreeBSD arm (32 位)",
}

// stowawayAssetOrder 把常见目标平台排在前面（Linux amd64/Windows amd64），避免误选 arm64。
func stowawayAssetOrder(name string) int {
	switch name {
	case "linux_x64_agent":
		return 0
	case "windows_x64_agent.exe":
		return 1
	case "linux_x86_agent":
		return 2
	case "windows_x86_agent.exe":
		return 3
	case "linux_arm64_agent":
		return 4
	case "freebsd_x86_agent":
		return 5
	case "freebsd_arm_agent":
		return 6
	case "linux_x64_admin":
		return 10
	case "windows_x64_admin.exe":
		return 11
	}
	return 50
}

func parseStowawayAssetName(name string) (stowawayAsset, bool) {
	raw := strings.TrimSuffix(name, ".exe")
	parts := strings.Split(raw, "_")
	if len(parts) != 3 {
		return stowawayAsset{}, false
	}
	goos, archTok, role := parts[0], parts[1], parts[2]
	arch := ""
	switch archTok {
	case "x64":
		arch = "amd64"
	case "x86":
		arch = "386"
	case "arm64":
		arch = "arm64"
	case "arm":
		arch = "arm"
	default:
		return stowawayAsset{}, false
	}
	switch goos {
	case "linux", "windows", "freebsd":
	default:
		return stowawayAsset{}, false
	}
	if role != "admin" && role != "agent" {
		return stowawayAsset{}, false
	}
	label := stowawayArchLabels[goos+"/"+arch]
	if label == "" {
		label = goos + "/" + arch
	}
	if role == "admin" {
		label += " · Admin"
	} else {
		label += " · Agent"
	}
	info, err := fs.Stat(stowawayAssetFS, "stowaway_files/"+name)
	if err != nil || info.IsDir() {
		return stowawayAsset{}, false
	}
	return stowawayAsset{
		Name: name, Role: role, OS: goos, Arch: arch, Label: label, Size: info.Size(),
	}, true
}

func stowawayAssets() []stowawayAsset {
	stowawayAssetsOnce.Do(func() {
		entries, err := stowawayAssetFS.ReadDir("stowaway_files")
		if err != nil {
			return
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			if a, ok := parseStowawayAssetName(e.Name()); ok {
				stowawayAssetsList = append(stowawayAssetsList, a)
			}
		}
		sort.Slice(stowawayAssetsList, func(i, j int) bool {
			// agent 排在前面（前端平台选择使用 agent 列表）；常见平台优先，其余按名称排序。
			if stowawayAssetsList[i].Role != stowawayAssetsList[j].Role {
				return stowawayAssetsList[i].Role == "agent"
			}
			pi, pj := stowawayAssetOrder(stowawayAssetsList[i].Name), stowawayAssetOrder(stowawayAssetsList[j].Name)
			if pi != pj {
				return pi < pj
			}
			return stowawayAssetsList[i].Name < stowawayAssetsList[j].Name
		})
	})
	out := make([]stowawayAsset, len(stowawayAssetsList))
	copy(out, stowawayAssetsList)
	return out
}

func stowawayAssetByName(name string) (stowawayAsset, []byte, error) {
	name = strings.TrimSpace(name)
	if name == "" || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") {
		return stowawayAsset{}, nil, fmt.Errorf("无效的 Stowaway 资产名称")
	}
	for _, a := range stowawayAssets() {
		if a.Name != name {
			continue
		}
		data, err := stowawayAssetFS.ReadFile("stowaway_files/" + a.Name)
		if err != nil {
			return stowawayAsset{}, nil, fmt.Errorf("读取 Stowaway 资产失败: %w", err)
		}
		return a, data, nil
	}
	return stowawayAsset{}, nil, fmt.Errorf("未找到 Stowaway 资产: %s", name)
}

func stowawayHostAdminAsset() (stowawayAsset, bool) {
	wantOS := runtime.GOOS
	arch := runtime.GOARCH
	if wantOS == "windows" && arch == "386" {
		arch = "386"
	}
	for _, a := range stowawayAssets() {
		if a.Role == "admin" && a.OS == wantOS && a.Arch == arch {
			return a, true
		}
	}
	return stowawayAsset{}, false
}

// stowawayExtractAdminBinary 将 admin 程序释放到数据目录（或使用用户指定的路径）。
func stowawayExtractAdminBinary(dataDir, overridePath string) (string, error) {
	if p := strings.TrimSpace(overridePath); p != "" {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", fmt.Errorf("解析 Admin 程序路径失败: %w", err)
		}
		info, err := os.Stat(abs)
		if err != nil || info.IsDir() {
			return "", fmt.Errorf("Admin 程序不存在或不是文件: %s", p)
		}
		return abs, nil
	}
	asset, ok := stowawayHostAdminAsset()
	if !ok {
		return "", fmt.Errorf("内置 Stowaway 未包含 %s/%s 平台的 Admin 程序，请在配置中填写 Admin 程序路径", runtime.GOOS, runtime.GOARCH)
	}
	_, data, err := stowawayAssetByName(asset.Name)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(dataDir) == "" {
		return "", fmt.Errorf("数据目录不可用，无法释放 Stowaway Admin")
	}
	dir := filepath.Join(dataDir, "stowaway", "bin")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("创建 Stowaway 目录失败: %w", err)
	}
	dst := filepath.Join(dir, asset.Name)
	if info, err := os.Stat(dst); err == nil && info.Mode().IsRegular() && info.Size() == int64(len(data)) {
		return dst, nil
	}
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return "", fmt.Errorf("写入 Stowaway Admin 失败: %w", err)
	}
	_ = os.Chmod(tmp, 0o755)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return "", fmt.Errorf("释放 Stowaway Admin 失败: %w", err)
	}
	_ = os.Chmod(dst, 0o755)
	return dst, nil
}
