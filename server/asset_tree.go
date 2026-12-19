package server

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// GET /api/assets/tree?type=&dsl=&company_id=&include_descendants=
// 资产库树形视图（15a）：返回带祖先/结构后代、存活状态、来源与摘要的扁平行
// 列表，由前端按 key/parent 组装折叠树。company_id + include_descendants 与列表
// 接口同语义（转成 company_subtree_id DSL）。
func (s *Server) assetTree(w http.ResponseWriter, r *http.Request) {
	as := s.assetStore()
	if as == nil {
		writeErr(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	q := r.URL.Query()
	dsl := strings.TrimSpace(q.Get("dsl"))
	typ := strings.TrimSpace(q.Get("type"))
	if dsl == "" {
		if cid, _ := strconv.ParseInt(q.Get("company_id"), 10, 64); cid > 0 {
			if raw := strings.TrimSpace(q.Get("include_descendants")); raw != "" {
				inc, perr := strconv.ParseBool(raw)
				if perr != nil {
					writeErr(w, http.StatusBadRequest, "include_descendants 需要布尔值")
					return
				}
				if inc {
					dsl = fmt.Sprintf("company_subtree_id=%d", cid)
				} else {
					dsl = fmt.Sprintf("company_id=%d", cid)
				}
			} else {
				dsl = fmt.Sprintf("company_id=%d", cid)
			}
		}
	}
	if dsl != "" {
		if err := db.ValidateDSL(dsl); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	tree, err := s.m.pg.BuildAssetTree(dsl, typ)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, tree)
}
