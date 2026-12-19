package server

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	ndaylib "github.com/chu0119/pojun/nday"
)

// 13：Nday 本地漏洞复现库只读索引 + AI POC 生成 + 受控运行。
// 索引/POC 元数据存主 PostgreSQL；生成的 POC 代码文件落 data/nday/pocs/。

// ndayBuildState is the JSON-visible index build progress.
type ndayBuildState struct {
	Running    bool   `json:"running"`
	Phase      string `json:"phase,omitempty"`
	Total      int    `json:"total"`
	Done       int    `json:"done"`
	Current    string `json:"current,omitempty"`
	Error      string `json:"error,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
}

type ndayStatusResponse struct {
	Root string `json:"root"`
	// DefaultRoot is only populated while no root has ever been saved, so the
	// GUI can offer a detected library without overriding a deliberate reset.
	DefaultRoot string         `json:"default_root,omitempty"`
	Docs        int            `json:"docs"`
	Pocs        int            `json:"pocs"`
	Build       ndayBuildState `json:"build"`
	Error       string         `json:"error,omitempty"`

	NucleiPath    string `json:"nuclei_path,omitempty"`
	NucleiFound   bool   `json:"nuclei_found"`
	NucleiVersion string `json:"nuclei_version,omitempty"`
}

// initNday reads the saved root and starts a background sync when it exists.
// The store is opened lazily: most server paths never touch Nday, so an
// installation with no Nday library does no extra work.
func (s *Server) initNday() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	root, ok, err := s.m.pg.GetSetting("nday.root")
	if err != nil || !ok || strings.TrimSpace(root) == "" {
		return
	}
	root = strings.TrimSpace(root)
	if fi, err := os.Stat(root); err != nil || !fi.IsDir() {
		log.Printf("[nday] 已保存的根目录不可用: %s", root)
		return
	}
	s.ndayMu.Lock()
	s.ndayRoot = root
	s.ndayMu.Unlock()
	if s.ensureNday() != nil {
		s.startNdayBuild(root)
	}
}

// ensureNday opens the Nday store on first use (wrapping the main PG pool).
// A failed open is remembered so Nday is disabled without retrying every request.
func (s *Server) ensureNday() *ndaylib.Store {
	s.ndayMu.Lock()
	defer s.ndayMu.Unlock()
	if s.nday != nil {
		return s.nday
	}
	if s.ndayInitErr != "" {
		return nil
	}
	if s.m == nil || s.m.pg == nil || s.m.pg.DB == nil {
		s.ndayInitErr = "数据库不可用"
		return nil
	}
	st, err := ndaylib.OpenWithDB(s.m.pg.DB, filepath.Join(s.dataDir, "nday", "pocs"))
	if err != nil {
		s.ndayInitErr = err.Error()
		log.Printf("[nday] 索引库不可用: %v", err)
		return nil
	}
	s.nday = st
	return st
}

// ndayStore returns the lazily-opened store (nil when unavailable).
func (s *Server) ndayStore() *ndaylib.Store {
	if s == nil {
		return nil
	}
	return s.ensureNday()
}

// startNdayBuild launches one background sync. Returns false when already
// running or the store is unavailable. Tracked via goBackground so Shutdown
// joins it before data dirs are removed.
func (s *Server) startNdayBuild(root string) bool {
	s.ndayMu.Lock()
	st := s.nday
	if st == nil || s.ndayBuild.Running {
		s.ndayMu.Unlock()
		return false
	}
	s.ndayRoot = root
	s.ndayBuild = ndayBuildState{
		Running: true, Phase: "starting", StartedAt: time.Now().Format(time.RFC3339),
	}
	s.ndayMu.Unlock()

	ctx := s.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	s.goBackground(func() {
		err := st.Sync(ctx, root, func(p ndaylib.Progress) {
			s.ndayMu.Lock()
			s.ndayBuild.Phase = p.Phase
			s.ndayBuild.Total = p.Total
			s.ndayBuild.Done = p.Done
			s.ndayBuild.Current = p.Current
			if p.Err != "" {
				s.ndayBuild.Error = p.Err
			}
			s.ndayMu.Unlock()
		})
		s.ndayMu.Lock()
		s.ndayBuild.Running = false
		s.ndayBuild.FinishedAt = time.Now().Format(time.RFC3339)
		if err != nil {
			s.ndayBuild.Error = err.Error()
			log.Printf("[nday] 索引构建失败: %v", err)
		} else {
			log.Printf("[nday] 索引构建完成: %s (%d files)", root, s.ndayBuild.Done)
		}
		s.ndayMu.Unlock()
	})
	return true
}

func (s *Server) ndayStatusSnapshot() ndayStatusResponse {
	s.ndayMu.Lock()
	root := s.ndayRoot
	build := s.ndayBuild
	s.ndayMu.Unlock()
	resp := ndayStatusResponse{Root: root, Build: build}
	resp.NucleiPath, resp.NucleiVersion = s.nucleiInfo()
	resp.NucleiFound = resp.NucleiPath != ""
	if s.m != nil && s.m.pg != nil {
		if _, ok, err := s.m.pg.GetSetting("nday.root"); err == nil && !ok {
			resp.DefaultRoot = ndaylib.DefaultRoot()
		}
	}
	st := s.ensureNday()
	if st == nil {
		s.ndayMu.Lock()
		resp.Error = s.ndayInitErr
		s.ndayMu.Unlock()
		if resp.Error == "" {
			resp.Error = "Nday 索引库未初始化"
		}
		return resp
	}
	docs, pocs, err := st.Stats()
	if err != nil {
		resp.Error = err.Error()
		return resp
	}
	resp.Docs, resp.Pocs = docs, pocs
	return resp
}

func (s *Server) ndayRootPath() string {
	s.ndayMu.Lock()
	defer s.ndayMu.Unlock()
	return s.ndayRoot
}

// nucleiInfo resolves and caches the configured/detected nuclei binary. Version
// probing spawns the binary, so it runs once per settings change.
func (s *Server) nucleiInfo() (path, version string) {
	saved := ""
	if s.m != nil && s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting("nday.nuclei"); err == nil && ok {
			saved = v
		}
	}
	s.ndayMu.Lock()
	defer s.ndayMu.Unlock()
	if s.ndayNucleiChecked && s.ndayNucleiSaved == saved {
		return s.ndayNucleiPath, s.ndayNucleiVersion
	}
	path = ndaylib.ResolveNucleiPath(saved)
	version = ""
	if path != "" {
		version = ndaylib.NucleiVersion(path)
	}
	s.ndayNucleiSaved = saved
	s.ndayNucleiPath = path
	s.ndayNucleiVersion = version
	s.ndayNucleiChecked = true
	return path, version
}

func (s *Server) invalidateNucleiCache() {
	s.ndayMu.Lock()
	s.ndayNucleiChecked = false
	s.ndayMu.Unlock()
}
