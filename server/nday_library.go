package server

import (
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	ndaylib "github.com/chu0119/pojun/nday"
)

// Nday 库内容管理：上传新文件、编辑已有文档正文、删除文档。
// 所有写操作严格限制在已配置的 Nday 库根目录内（拒绝 .. 绝对路径与软链接），
// 写完后调用 nday.Store.ReindexPaths 只重索引受影响目录，变更立即生效。

const (
	ndayLibraryMaxFileBytes    = 64 << 20
	ndayLibraryMaxRequestBytes = 256 << 20
	ndayDocMaxBodyBytes        = 2 << 20 // 与 nday.maxIndexFileSize 一致
)

// ndayLibraryRoot returns the real (symlink-resolved) library root directory.
func (s *Server) ndayLibraryRoot() (string, error) {
	root := strings.TrimSpace(s.ndayRootPath())
	if root == "" {
		return "", errors.New("未设置 Nday 库根目录")
	}
	fi, err := os.Stat(root)
	if err != nil || !fi.IsDir() {
		return "", fmt.Errorf("Nday 库根目录不存在或不是目录: %s", root)
	}
	real, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("Nday 库根目录不可访问: %v", err)
	}
	return filepath.Clean(real), nil
}

// ndaySafeLibraryPath resolves rel inside realRoot and rejects absolute paths,
// ".." segments and any existing symlink component or target outside the root.
func ndaySafeLibraryPath(realRoot, rel string, allowRoot bool) (string, error) {
	rel = strings.TrimSpace(strings.ReplaceAll(rel, "\\", "/"))
	rel = strings.Trim(rel, "/")
	if rel == "" {
		if !allowRoot {
			return "", errors.New("路径不能为空")
		}
		return realRoot, nil
	}
	if strings.ContainsRune(rel, 0) {
		return "", errors.New("路径包含非法字符")
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == ".." {
			return "", errors.New("路径不能包含 ..")
		}
	}
	cleanRel := path.Clean(rel)
	if cleanRel == "." || cleanRel == ".." || strings.HasPrefix(cleanRel, "../") {
		return "", errors.New("路径无效")
	}
	abs := filepath.Clean(filepath.Join(realRoot, filepath.FromSlash(cleanRel)))
	relToRoot, err := filepath.Rel(realRoot, abs)
	if err != nil || relToRoot == ".." || strings.HasPrefix(relToRoot, ".."+string(filepath.Separator)) || filepath.IsAbs(relToRoot) {
		return "", errors.New("路径超出 Nday 库根目录")
	}
	cur := realRoot
	for _, seg := range strings.Split(cleanRel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		fi, lerr := os.Lstat(cur)
		if lerr != nil {
			break // remaining segments do not exist yet
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", errors.New("不支持通过软链接访问 Nday 库路径")
		}
	}
	if _, lerr := os.Lstat(abs); lerr == nil {
		realAbs, eerr := filepath.EvalSymlinks(abs)
		if eerr != nil {
			return "", fmt.Errorf("目标路径不可访问: %v", eerr)
		}
		rr, rerr := filepath.Rel(realRoot, realAbs)
		if rerr != nil || rr == ".." || strings.HasPrefix(rr, ".."+string(filepath.Separator)) || filepath.IsAbs(rr) {
			return "", errors.New("路径超出 Nday 库根目录")
		}
	}
	return abs, nil
}

func sanitizeNdayUploadName(raw string) string {
	raw = strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	name := path.Base(raw)
	if name == "" || name == "." || name == ".." || name == "/" {
		return ""
	}
	if strings.ContainsRune(name, 0) || strings.ContainsAny(name, `/\`) {
		return ""
	}
	if len([]rune(name)) > 200 {
		return ""
	}
	return name
}

// ndayUploadLibrary handles POST /api/nday/library/upload (multipart: dir + files).
func (s *Server) ndayUploadLibrary(w http.ResponseWriter, r *http.Request) {
	st := s.ndayStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "Nday 索引库未初始化")
		return
	}
	root, err := s.ndayLibraryRoot()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, ndayLibraryMaxRequestBytes)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeErr(w, http.StatusRequestEntityTooLarge, "上传请求超过大小限制（最大 256 MB）")
			return
		}
		writeErr(w, http.StatusBadRequest, "解析上传请求失败: "+err.Error())
		return
	}
	if r.MultipartForm != nil {
		defer func() { _ = r.MultipartForm.RemoveAll() }()
	}
	dirRaw := strings.TrimSpace(r.FormValue("dir"))
	dirAbs, err := ndaySafeLibraryPath(root, dirRaw, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "目标目录无效: "+err.Error())
		return
	}
	cleanDir := strings.Trim(path.Clean(strings.ReplaceAll(dirRaw, "\\", "/")), "/")
	if cleanDir == "." {
		cleanDir = ""
	}
	var headers []*multipart.FileHeader
	for _, list := range r.MultipartForm.File {
		headers = append(headers, list...)
	}
	if len(headers) == 0 {
		writeErr(w, http.StatusBadRequest, "未选择上传文件")
		return
	}
	// Validate every file before writing anything.
	type uploadPlan struct {
		header *multipart.FileHeader
		name   string
		rel    string
		target string
	}
	plans := make([]uploadPlan, 0, len(headers))
	for _, fh := range headers {
		name := sanitizeNdayUploadName(fh.Filename)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "存在非法文件名: "+fh.Filename)
			return
		}
		if fh.Size > ndayLibraryMaxFileBytes {
			writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("文件 %s 超过大小限制（最大 64 MB）", name))
			return
		}
		rel := name
		if cleanDir != "" {
			rel = cleanDir + "/" + name
		}
		target, terr := ndaySafeLibraryPath(root, rel, false)
		if terr != nil {
			writeErr(w, http.StatusBadRequest, "非法目标路径: "+terr.Error())
			return
		}
		if st, serr := os.Lstat(target); serr == nil && st.IsDir() {
			writeErr(w, http.StatusBadRequest, "同名目录已存在: "+rel)
			return
		}
		plans = append(plans, uploadPlan{header: fh, name: name, rel: rel, target: target})
	}
	if err := os.MkdirAll(dirAbs, 0o755); err != nil {
		writeErr(w, http.StatusInternalServerError, "创建目标目录失败: "+err.Error())
		return
	}
	if fi, serr := os.Stat(dirAbs); serr != nil || !fi.IsDir() {
		writeErr(w, http.StatusBadRequest, "目标路径不是目录")
		return
	}
	uploaded := make([]string, 0, len(plans))
	rels := make([]string, 0, len(plans))
	for _, p := range plans {
		src, oerr := p.header.Open()
		if oerr != nil {
			writeErr(w, http.StatusBadRequest, "读取上传文件失败: "+oerr.Error())
			return
		}
		tmp, terr := os.CreateTemp(dirAbs, ".nday-upload-*")
		if terr != nil {
			_ = src.Close()
			writeErr(w, http.StatusInternalServerError, "保存上传文件失败: "+terr.Error())
			return
		}
		tmpPath := tmp.Name()
		n, copyErr := io.Copy(tmp, io.LimitReader(src, ndayLibraryMaxFileBytes+1))
		_ = src.Close()
		closeErr := tmp.Close()
		if copyErr != nil || closeErr != nil || n > ndayLibraryMaxFileBytes {
			_ = os.Remove(tmpPath)
			if n > ndayLibraryMaxFileBytes {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("文件 %s 超过大小限制（最大 64 MB）", p.name))
				return
			}
			writeErr(w, http.StatusInternalServerError, "保存上传文件失败")
			return
		}
		_ = os.Chmod(tmpPath, 0o644)
		if rerr := os.Rename(tmpPath, p.target); rerr != nil {
			_ = os.Remove(tmpPath)
			writeErr(w, http.StatusInternalServerError, "保存上传文件失败: "+rerr.Error())
			return
		}
		uploaded = append(uploaded, p.rel)
		rels = append(rels, p.rel)
	}
	indexed, err := st.ReindexPaths(r.Context(), root, rels)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "文件已上传但更新索引失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "uploaded": uploaded, "indexed": indexed})
}

// ndayEditDocContent handles PUT /api/nday/docs/{id}/content {body}.
func (s *Server) ndayEditDocContent(w http.ResponseWriter, r *http.Request) {
	st := s.ndayStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "Nday 索引库未初始化")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的文档 id")
		return
	}
	var req struct {
		Body string `json:"body"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "无效的请求体")
		return
	}
	if strings.TrimSpace(req.Body) == "" {
		writeErr(w, http.StatusBadRequest, "文档正文不能为空")
		return
	}
	if len(req.Body) > ndayDocMaxBodyBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "文档超过索引大小上限（2 MB）")
		return
	}
	root, err := s.ndayLibraryRoot()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	doc, err := st.GetDoc(id)
	if errors.Is(err, ndaylib.ErrDocNotFound) {
		writeErr(w, http.StatusNotFound, "文档不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取文档失败: "+err.Error())
		return
	}
	target, err := ndaySafeLibraryPath(root, doc.RelPath, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "文档路径无效: "+err.Error())
		return
	}
	fi, err := os.Lstat(target)
	if err != nil || fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		writeErr(w, http.StatusNotFound, "文档源文件不存在或不是普通文件")
		return
	}
	mode := fi.Mode().Perm()
	if mode == 0 {
		mode = 0o644
	}
	dir := filepath.Dir(target)
	tmp, err := os.CreateTemp(dir, ".nday-edit-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "保存文档失败: "+err.Error())
		return
	}
	tmpPath := tmp.Name()
	_, werr := io.WriteString(tmp, req.Body)
	closeErr := tmp.Close()
	if werr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		writeErr(w, http.StatusInternalServerError, "保存文档失败")
		return
	}
	_ = os.Chmod(tmpPath, mode)
	if err := os.Rename(tmpPath, target); err != nil {
		_ = os.Remove(tmpPath)
		writeErr(w, http.StatusInternalServerError, "保存文档失败: "+err.Error())
		return
	}
	indexed, err := st.ReindexPaths(r.Context(), root, []string{doc.RelPath})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "文档已保存但更新索引失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "indexed": indexed})
}

// ndayDeleteDoc handles DELETE /api/nday/docs/{id}.
func (s *Server) ndayDeleteDoc(w http.ResponseWriter, r *http.Request) {
	st := s.ndayStore()
	if st == nil {
		writeErr(w, http.StatusServiceUnavailable, "Nday 索引库未初始化")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "无效的文档 id")
		return
	}
	root, err := s.ndayLibraryRoot()
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	doc, err := st.GetDoc(id)
	if errors.Is(err, ndaylib.ErrDocNotFound) {
		writeErr(w, http.StatusNotFound, "文档不存在")
		return
	}
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "读取文档失败: "+err.Error())
		return
	}
	target, err := ndaySafeLibraryPath(root, doc.RelPath, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "文档路径无效: "+err.Error())
		return
	}
	if fi, lerr := os.Lstat(target); lerr == nil {
		if fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			writeErr(w, http.StatusBadRequest, "目标不是普通文件")
			return
		}
		if rerr := os.Remove(target); rerr != nil {
			writeErr(w, http.StatusInternalServerError, "删除文件失败: "+rerr.Error())
			return
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		writeErr(w, http.StatusInternalServerError, "检查源文件失败: "+lerr.Error())
		return
	}
	indexed, err := st.ReindexPaths(r.Context(), root, []string{doc.RelPath})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "文件已删除但更新索引失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": doc.RelPath, "indexed": indexed})
}
