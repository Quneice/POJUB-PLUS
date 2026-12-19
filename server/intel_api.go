// intel_api.go —— 敏感信息中心 REST API（11）。
package server

import (
	"log"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intel"
)

func queryInt64(q map[string][]string, key string) int64 {
	vals := q[key]
	if len(vals) == 0 {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(vals[0]), 10, 64)
	return n
}

func queryIntDefault(q map[string][]string, key string, def int) int {
	vals := q[key]
	if len(vals) == 0 {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(vals[0]))
	if err != nil {
		return def
	}
	return n
}

func (s *Server) listIntelItems(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	q := r.URL.Query()
	f := db.AssetOpsFilter{
		CompanyID: queryInt64(q, "company_id"),
		TaskID:    queryInt64(q, "task_id"),
		AssetID:   queryInt64(q, "asset_id"),
		Status:    strings.TrimSpace(q.Get("status")),
		Query:     strings.TrimSpace(q.Get("q")),
		Limit:     queryIntDefault(q, "limit", 50),
		Offset:    queryIntDefault(q, "offset", 0),
	}
	if typ := strings.TrimSpace(q.Get("intel_type")); typ != "" && typ != "all" {
		if intel.ValidType(typ) {
			f.IntelType = intel.NormalizeType(typ)
		} else if db.ValidIntelType(typ) {
			f.IntelType = db.NormalizeIntelType(typ)
		} else {
			f.IntelType = typ // 未知类型保持原样 → 空结果，而不是落到 other
		}
	}
	items, err := as.ListAssetOpsRows("intel_items", f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts, err := as.IntelTypeCounts(f)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	total := 0
	if f.IntelType != "" {
		total = counts[f.IntelType]
	} else {
		for _, n := range counts {
			total += n
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"counts": counts,
	})
}

func (s *Server) patchIntelItem(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, http.StatusBadRequest, "非法情报 id")
		return
	}
	var req struct {
		Status string `json:"status"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if err := as.UpdateAssetIntelItemStatus(id, req.Status); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) getIntelScanState(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"enabled":           s.intelScanEnabled(),
		"cursor":            s.intelScanCursor(),
		"traffic_available": s.m != nil && s.m.Traffic() != nil,
	})
}

func (s *Server) putIntelScanState(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if req.Enabled == nil {
		writeErr(w, http.StatusBadRequest, "至少提供一个字段")
		return
	}
	value := "false"
	if *req.Enabled {
		value = "true"
	}
	if err := s.m.pg.SetSetting(settingIntelScanEnabled, value); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"enabled": s.intelScanEnabled(),
	})
}

func (s *Server) rescanIntel(w http.ResponseWriter, r *http.Request) {
	// 与正在运行的扫描互斥：等它写完游标后再归零，避免回扫请求被覆盖。
	s.intelScanMu.Lock()
	err := s.setIntelScanCursor(0)
	s.intelScanMu.Unlock()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	go func() {
		if err := s.intelScanOnce(); err != nil {
			log.Printf("[intel-scan] 手动回扫失败: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true})
}
