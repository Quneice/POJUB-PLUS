package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/webshell"
)

// webshell 台账（S2 下放自内部版 v0.10 + 两个 fix(webshell) 修复）：探活 / 编辑 /
// 资产关联。所有变更保持既有规则：绑定单一任务、必须已授权、模板加密进保险库、
// 每次执行写 webshell_audit。探活口径：HTTP 2xx/3xx 且响应含随机探活标记才算存活
// （200 落到 404 页或输出被改写不再是假存活）；WebShell 会话（postex 对话）依赖
// 内部版专家体系，不在本次下放范围。

// updateWebshell handles PUT /api/webshells/{id}. Task binding is immutable;
// legacy template rows re-encrypt the request template into a fresh vault item
// while session rows update non-secret auth metadata + the encrypted secret.
func (s *Server) updateWebshell(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, http.StatusServiceUnavailable, "凭据保险库未初始化")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, _, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "记录不存在")
		return
	}
	if !x.Authorized {
		writeErr(w, http.StatusForbidden, "该记录未标记为已授权，不能修改")
		return
	}
	var req webshellUpdateReq
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	updated, err := s.applyWebshellUpdate(r.Context(), x, req)
	if err != nil {
		var ue *webshellUpdateErr
		if errors.As(err, &ue) {
			if ue.Payload != nil {
				writeJSON(w, ue.Status, ue.Payload)
				return
			}
			writeErr(w, ue.Status, ue.Error())
			return
		}
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "webshell": updated})
}

func probeCommandToken() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "pojun_probe_" + hex.EncodeToString(b)
}

// probeOne runs a scope check + probe and records the outcome. Legacy template
// rows use a unique echo token; session rows use webshell.ProbeAuth (auto kind /
// encoder resolution persisted to probe_json + auth_json).
func (s *Server) probeOne(ctx context.Context, x *webshellRow, credID int64) (map[string]any, error) {
	if err := s.webshellScopeCheck(x.TaskID, x.URL); err != nil {
		if _, uerr := s.m.pg.Exec(`UPDATE webshells SET last_checked_at=now(), last_error=$2, last_status=0, status='dead' WHERE id=$1`,
			x.ID, err.Error()); uerr != nil {
			return nil, uerr
		}
		return map[string]any{
			"id": x.ID, "alive": false, "status": 0, "error": err.Error(),
			"checked_at": time.Now().Format(time.RFC3339),
		}, nil
	}
	if webshellIsSessionRow(x) {
		res, perr := s.webshellProbeRow(ctx, x)
		out := map[string]any{"id": x.ID, "alive": perr == nil, "checked_at": time.Now().Format(time.RFC3339), "probe": res}
		if perr != nil {
			out["error"] = perr.Error()
			out["status"] = 0
			if pe, ok := webshell.IsProbeError(perr); ok {
				out["probe_kind"] = pe.Kind
				out["snippet"] = pe.Snippet
			}
		} else {
			out["status"] = 200
			out["shell_kind"] = res.ShellKind
			out["lang"] = res.Lang
			out["platform"] = res.Platform
		}
		return out, nil
	}
	token := probeCommandToken()
	cmd := "echo " + token
	status, body, err := s.execWebshellCommand(ctx, x, credID, cmd, "probe")
	alive := err == nil && status >= 200 && status < 400 && strings.Contains(body, token)
	errText := ""
	if err != nil {
		errText = err.Error()
	} else if !alive {
		errText = fmt.Sprintf("HTTP %d，响应中未找到探活标记", status)
	}
	if _, uerr := s.m.pg.Exec(`UPDATE webshells SET last_checked_at=now(), last_error=$2, last_status=$3 WHERE id=$1`,
		x.ID, errText, status); uerr != nil {
		return nil, uerr
	}
	return map[string]any{
		"id": x.ID, "alive": alive, "status": status, "error": errText,
		"checked_at": time.Now().Format(time.RFC3339),
	}, nil
}

func (s *Server) probeWebshell(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, credID, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "记录不存在")
		return
	}
	if !x.Authorized {
		writeErr(w, http.StatusForbidden, "该记录未标记为已授权")
		return
	}
	out, err := s.probeOne(r.Context(), x, credID)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// probeAllWebshells probes every authorized shell with bounded concurrency (4).
// One slow/dead target cannot block the rest; each result is returned independently.
func (s *Server) probeAllWebshells(w http.ResponseWriter, r *http.Request) {
	rows, err := s.m.pg.Query(`SELECT ` + webshellCols + ` FROM webshells WHERE authorized ORDER BY id DESC LIMIT 200`)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	var list []*webshellRow
	var creds []int64
	for rows.Next() {
		x, err := scanWebshellRow(rows)
		if err != nil {
			rows.Close()
			writeInternalError(w, "api", err)
			return
		}
		cp := x
		list = append(list, &cp)
		creds = append(creds, x.credID)
	}
	rows.Close()

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	results := make([]map[string]any, len(list))
	for i := range list {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
			defer cancel()
			res, err := s.probeOne(ctx, list[i], creds[i])
			if err != nil {
				res = map[string]any{"id": list[i].ID, "alive": false, "error": err.Error()}
			}
			results[i] = res
		}(i)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"items": results})
}

// registerWebshellAsset links an EXISTING task asset to the shell. It never
// invents assets: the id must already belong to the shell's task.
func (s *Server) registerWebshellAsset(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, _, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "记录不存在")
		return
	}
	var req struct {
		AssetID int64 `json:"asset_id"`
	}
	if err := decode(r, &req); err != nil || req.AssetID <= 0 {
		writeErr(w, http.StatusBadRequest, "asset_id 必填")
		return
	}
	assets := s.m.Assets()
	if assets == nil {
		writeErr(w, http.StatusServiceUnavailable, "资产库未就绪")
		return
	}
	got, err := assets.GetByIDs([]int64{req.AssetID})
	if err != nil || len(got) == 0 {
		writeErr(w, http.StatusNotFound, "资产不存在")
		return
	}
	belongs := false
	for _, tid := range got[0].TaskIDs {
		if tid == x.TaskID {
			belongs = true
			break
		}
	}
	if !belongs {
		writeErr(w, http.StatusConflict, "该资产不属于 WebShell 绑定的任务")
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE webshells SET asset_id=$2, updated_at=now() WHERE id=$1`, x.ID, req.AssetID); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "asset_id": req.AssetID})
}
