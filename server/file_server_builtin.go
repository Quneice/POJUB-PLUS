// file_server_builtin.go —— 文件服务器内置文件（本机缓存的 frp 二进制、本机 fscan）
// 列表与导入。Pojun 无 sidecar：frp 取 data/frp/<version>/<platform>/ 的缓存产物，
// fscan 按 POJUN_FSCAN_PATH / 程序同目录 / thirdparty/fscan / PATH 探测。
package server

import (
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
)

type fileServerBuiltinItem struct {
	Name      string `json:"name"`
	Label     string `json:"label"`
	Size      int64  `json:"size"`
	Available bool   `json:"available"`
	Source    string `json:"source"`
	Note      string `json:"note,omitempty"`
	Imported  bool   `json:"imported"`
}

type fileServerBuiltinResponse struct {
	Items []fileServerBuiltinItem `json:"items"`
}

func fileServerPathExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func localFileServerFscanPath() string {
	if p := strings.TrimSpace(os.Getenv("POJUN_FSCAN_PATH")); p != "" && fileServerPathExists(p) {
		return p
	}
	names := []string{"fscan.exe", "fscan"}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, d := range []string{dir, filepath.Join(dir, "thirdparty", "fscan")} {
			for _, n := range names {
				p := filepath.Join(d, n)
				if fileServerPathExists(p) {
					return p
				}
			}
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// fileServerFRPSources finds cached frp binaries under <dataDir>/frp/<version>/<platform>/.
// When several versions exist, the lexicographically latest version per basename wins.
func (s *Server) fileServerFRPSources() map[string]struct {
	path    string
	version string
	plat    string
} {
	out := map[string]struct {
		path    string
		version string
		plat    string
	}{}
	base := ""
	if s != nil {
		base = strings.TrimSpace(s.dataDir)
	}
	if base == "" {
		return out
	}
	root := filepath.Join(base, "frp")
	versions, err := os.ReadDir(root)
	if err != nil {
		return out
	}
	var vnames []string
	for _, v := range versions {
		if v.IsDir() {
			vnames = append(vnames, v.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(vnames)))
	for _, ver := range vnames {
		plats, err := os.ReadDir(filepath.Join(root, ver))
		if err != nil {
			continue
		}
		for _, p := range plats {
			if !p.IsDir() {
				continue
			}
			files, err := os.ReadDir(filepath.Join(root, ver, p.Name()))
			if err != nil {
				continue
			}
			for _, f := range files {
				if f.IsDir() {
					continue
				}
				lower := strings.ToLower(f.Name())
				if !strings.HasPrefix(lower, "frpc") && !strings.HasPrefix(lower, "frps") {
					continue
				}
				if _, exists := out[f.Name()]; exists {
					continue // keep latest version
				}
				abs := filepath.Join(root, ver, p.Name(), f.Name())
				if !fileServerPathExists(abs) {
					continue
				}
				out[f.Name()] = struct {
					path    string
					version string
					plat    string
				}{path: abs, version: ver, plat: p.Name()}
			}
		}
	}
	return out
}

func (s *Server) fileServerBuiltinSources() map[string]string {
	src := map[string]string{}
	for name, info := range s.fileServerFRPSources() {
		src[name] = info.path
	}
	if fscan := localFileServerFscanPath(); fscan != "" {
		src[filepath.Base(fscan)] = fscan
	}
	return src
}

func (s *Server) fileServerBuiltinItems() []fileServerBuiltinItem {
	out := make([]fileServerBuiltinItem, 0, 4)
	root := s.fileServerRoot()
	frp := s.fileServerFRPSources()
	names := make([]string, 0, len(frp))
	for n := range frp {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		info := frp[n]
		var size int64
		if st, err := os.Stat(info.path); err == nil {
			size = st.Size()
		}
		which := "frpc"
		if strings.HasPrefix(strings.ToLower(n), "frps") {
			which = "frps"
		}
		out = append(out, fileServerBuiltinItem{
			Name: n, Label: "FRP " + which + "（v" + info.version + " / " + info.plat + "）",
			Size: size, Available: true, Source: "frp",
			Imported: fileServerPathExists(filepath.Join(root, n)),
		})
	}
	if len(names) == 0 {
		out = append(out, fileServerBuiltinItem{
			Name: "frpc", Label: "FRP（缓存未发现）", Available: false, Source: "frp",
			Note: "未找到 data/frp 下的 frp 缓存；可先触发一次 FRP 反向代理下载/预置，或手动上传 frp 文件",
		})
	}
	if fscan := localFileServerFscanPath(); fscan != "" {
		var size int64
		if st, err := os.Stat(fscan); err == nil {
			size = st.Size()
		}
		base := filepath.Base(fscan)
		out = append(out, fileServerBuiltinItem{
			Name: base, Label: "fscan", Size: size, Available: true, Source: "fscan",
			Imported: fileServerPathExists(filepath.Join(root, base)),
		})
	} else {
		name := "fscan"
		if runtime.GOOS == "windows" {
			name = "fscan.exe"
		}
		out = append(out, fileServerBuiltinItem{
			Name: name, Label: "fscan", Available: false, Source: "fscan",
			Note:     "未找到 fscan 可执行文件（可设置 POJUN_FSCAN_PATH 或放到程序同目录 / thirdparty/fscan）",
			Imported: fileServerPathExists(filepath.Join(root, name)),
		})
	}
	return out
}

func (s *Server) fileServerBuiltinHandler(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, fileServerBuiltinResponse{Items: s.fileServerBuiltinItems()})
}

func (s *Server) fileServerBuiltinImportHandler(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体无效: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\`) {
		writeErr(w, http.StatusBadRequest, "非法文件名")
		return
	}
	srcPath, ok := s.fileServerBuiltinSources()[name]
	if !ok {
		writeErr(w, http.StatusNotFound, "未找到该内置文件来源")
		return
	}
	svc := s.fileServer()
	if err := os.MkdirAll(svc.root, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	abs, ok := svc.resolveFile(name)
	if !ok {
		writeErr(w, http.StatusBadRequest, "非法文件名")
		return
	}
	in, err := os.Open(srcPath)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "读取内置文件失败: "+err.Error())
		return
	}
	defer in.Close()
	tmp, err := os.CreateTemp(svc.root, ".import-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	size, err := io.Copy(tmp, in)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "导入内置文件失败: "+err.Error())
		return
	}
	if err := tmp.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	_ = os.Chmod(tmpPath, 0o644)
	if err := os.Rename(tmpPath, abs); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	cleanup = false
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "name": name, "size": size})
}
