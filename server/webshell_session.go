package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/vault"
	"github.com/chu0119/pojun/webshell"
)

// 9：Webshell 立足点多协议会话服务层。
// 所有执行/探活/文件操作前都过 webshellScopeCheck（与 agent targetScopeError
// 同一套 fail-closed 语义：查询失败或越界都拒绝并写 scope_violations）。

var wsLocker = webshell.NewSessionLocker()

func wsSessionLocker() *webshell.SessionLocker { return wsLocker }

const (
	webshellFileopMaxBody    = 16 << 20 // 单次请求体上限 16MB
	webshellFileopMaxBytes   = 8 << 20  // 单次写入解码后的内容上限 8MB（大文件前端 512KB 分片）
	webshellFileopChunkBytes = webshell.MaxFileChunk
	webshellHistoryMaxOutput = 64 << 10
)

func webshellHistoryOutput(s string) string {
	if len(s) <= webshellHistoryMaxOutput {
		return s
	}
	return s[:webshellHistoryMaxOutput] + "\n...[已截断]"
}

func webshellIsSupportedKind(kind string) bool {
	switch webshell.NormalizeType(kind) {
	case webshell.KindPHP, webshell.KindPHPCmd, webshell.KindPHPXor, webshell.KindBehinderPHP,
		webshell.KindASPX, webshell.KindJSPJS, webshell.KindPHPEnc, webshell.KindJSPEnc,
		webshell.KindSuo5, webshell.KindAuto:
		return true
	}
	return false
}

func webshellRowAlive(x *webshellRow) bool {
	if x == nil {
		return false
	}
	if webshellIsSessionRow(x) {
		return strings.EqualFold(x.Status, "alive")
	}
	return x.LastStatus >= 200 && x.LastStatus < 400 && x.LastError == ""
}

// webshellScopeCheck validates the URL syntax and enforces the task's approved
// scope before any outbound webshell request (fail-closed, records
// scope_violations). Tasks without explicit scope rows keep legacy compatibility.
func (s *Server) webshellScopeCheck(taskID int64, rawURL string) error {
	rawURL = strings.TrimSpace(rawURL)
	if strings.ContainsAny(rawURL, " \t\r\n") {
		return errors.New("URL 不能包含空白字符")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("URL 必须是 http(s) 地址")
	}
	if taskID <= 0 || s == nil || s.m == nil || s.m.Assets() == nil {
		return nil
	}
	host := u.Hostname()
	as := s.m.Assets()
	allowed, hasScope, serr := as.ScopeAllowsHost(taskID, host)
	if serr != nil {
		as.RecordScopeViolationBestEffort(taskID, db.ScopeViolationHTTP, host, 0, "webshell scope 读取失败，请求未发出")
		return fmt.Errorf("[scope_blocked] 无法校验目标 %s 是否在授权范围内（%v）：请求未发出。范围读取失败按范围外处理，请稍后重试，不要绕过。", host, serr)
	}
	if !hasScope || allowed {
		return nil
	}
	as.RecordScopeViolationBestEffort(taskID, db.ScopeViolationHTTP, host, 0, "Webshell URL 不在本任务已批准范围，请求未发出")
	return fmt.Errorf("[scope_blocked] 目标 %s 不在本任务 scope 内：请求未发出。若确属目标，请先由运营者把该主机加入本任务范围，再重试。", host)
}

// webshellProbeErrorPayload renders a probe error into the REST/tool payload.
func webshellProbeErrorPayload(err error) map[string]any {
	if pe, ok := webshell.IsProbeError(err); ok {
		return map[string]any{
			"error": err.Error(), "probe_kind": pe.Kind, "http_status": pe.HTTPStatus,
			"detail": pe.Detail, "snippet": pe.Snippet,
		}
	}
	return map[string]any{"error": err.Error()}
}

// webshellCreateReq is the shared create payload for REST create and
// register_session / upload_webshell tools.
type webshellCreateReq struct {
	TaskID    int64             `json:"task_id"`
	AssetID   int64             `json:"asset_id"`
	Name      string            `json:"name"`
	URL       string            `json:"url"`
	ShellType string            `json:"shell_type"`
	Lang      string            `json:"lang"`
	Secret    string            `json:"secret"`
	Param     string            `json:"param"`
	Encoder   string            `json:"encoder"`
	Headers   map[string]string `json:"headers"`
	Platform  string            `json:"platform"`
	SkipProbe bool              `json:"skip_probe"`
	CreatedBy string            `json:"created_by"`
	// legacy metadata fields (REST create carries them through)
	Kind      string `json:"kind"`
	Host      string `json:"host"`
	OS        string `json:"os"`
	Privilege string `json:"privilege"`
	Path      string `json:"path"`
	Note      string `json:"note"`
	FindingID int64  `json:"finding_id"`
}

func buildWebshellAuth(r webshellCreateReq) webshell.AuthConfig {
	cfg := webshell.AuthConfig{
		Param:    strings.TrimSpace(r.Param),
		Encoder:  strings.ToLower(strings.TrimSpace(r.Encoder)),
		Headers:  r.Headers,
		Platform: strings.TrimSpace(r.Platform),
	}
	if cfg.Encoder == "" {
		cfg.Encoder = "auto"
	}
	return cfg
}

func webshellParseAuth(x *webshellRow) webshell.AuthConfig {
	var cfg webshell.AuthConfig
	if x != nil && strings.TrimSpace(x.AuthJSON) != "" {
		_ = json.Unmarshal([]byte(x.AuthJSON), &cfg)
	}
	if cfg.Encoder == "" {
		cfg.Encoder = "auto"
	}
	return cfg
}

func (s *Server) webshellSecretForRow(ctx context.Context, x *webshellRow) (string, error) {
	if x == nil || x.credID <= 0 {
		return "", nil
	}
	if s.vault == nil {
		return "", errors.New("凭据保险库未初始化")
	}
	it, err := s.vault.Get(ctx, x.credID, -1)
	if err != nil || it == nil {
		return "", errors.New("读取会话密钥失败（查询凭据保险库）")
	}
	return it.Secret, nil
}

func (s *Server) webshellClientForRow(ctx context.Context, x *webshellRow) (webshell.Client, error) {
	if x == nil {
		return nil, errors.New("会话不存在")
	}
	if webshell.NormalizeType(x.ShellType) == webshell.KindSuo5 {
		return nil, webshell.ErrSuo5ProxyOnly
	}
	secret, err := s.webshellSecretForRow(ctx, x)
	if err != nil {
		return nil, err
	}
	cfg := webshellParseAuth(x)
	if strings.TrimSpace(cfg.Platform) == "" {
		cfg.Platform = strings.TrimSpace(x.Platform)
	}
	return webshell.NewClientConfig(x.ShellType, x.URL, cfg, secret, s.webshellHTTPClient(30*time.Second))
}

func (s *Server) webshellProbeEndpoint(ctx context.Context, rawURL, kind string, cfg webshell.AuthConfig, secret string) (webshell.ProbeResult, webshell.AuthConfig, error) {
	if webshell.NormalizeType(kind) == webshell.KindSuo5 {
		res, err := s.probeSuo5Endpoint(ctx, rawURL, cfg)
		return res, cfg, err
	}
	return webshell.ProbeAuth(ctx, rawURL, kind, cfg, secret, s.webshellHTTPClient(35*time.Second))
}

// webshellRegister probes (unless skip_probe) and inserts a session-mode row.
// The connection secret is stored encrypted in the vault; auth_json only keeps
// non-secret connection metadata.
func (s *Server) webshellRegister(ctx context.Context, req webshellCreateReq, authorized bool) (*webshellRow, webshell.ProbeResult, error) {
	var res webshell.ProbeResult
	if s.m == nil || s.m.pg == nil {
		return nil, res, errors.New("数据库不可用")
	}
	if s.vault == nil {
		return nil, res, errors.New("凭据保险库未初始化")
	}
	req.URL = strings.TrimSpace(req.URL)
	if req.URL == "" {
		return nil, res, errors.New("url 不能为空")
	}
	kind := webshell.NormalizeType(req.ShellType)
	if kind == "" {
		kind = webshell.KindAuto
	}
	if !webshellIsSupportedKind(kind) {
		return nil, res, errors.New("不支持的 shell_type: " + req.ShellType)
	}
	if err := s.webshellScopeCheck(req.TaskID, req.URL); err != nil {
		return nil, res, err
	}
	if strings.TrimSpace(req.Name) == "" {
		req.Name = req.URL
	}
	cfg := buildWebshellAuth(req)
	secret := strings.TrimSpace(req.Secret)
	probeJSON := "{}"
	status := "unknown"
	lang := strings.TrimSpace(req.Lang)
	platform := strings.TrimSpace(req.Platform)
	lastStatus := 0
	probed := false
	if !req.SkipProbe {
		pctx, cancel := context.WithTimeout(ctx, 25*time.Second)
		var perr error
		res, cfg, perr = s.webshellProbeEndpoint(pctx, req.URL, kind, cfg, secret)
		cancel()
		if perr != nil {
			return nil, res, perr
		}
		probed = true
		kind = res.ShellKind
		if res.Encoder != "" {
			cfg.ResolvedEncoder = res.Encoder
			if cfg.Encoder == "" || cfg.Encoder == "auto" {
				cfg.Encoder = res.Encoder
			}
		}
		if lang == "" {
			lang = res.Lang
		}
		if res.Platform != "" {
			platform = res.Platform
		}
		status = "alive"
		lastStatus = 200
		if b, jerr := json.Marshal(res); jerr == nil {
			probeJSON = string(b)
		}
	}
	if lang == "" {
		lang = webshell.LangFor(kind)
	}
	if lang == "" {
		lang = "php"
	}
	effective := webshell.EffectiveSecret(kind, secret)
	credID := int64(0)
	if effective != "" {
		meta, _ := json.Marshal(map[string]any{"purpose": "webshell_session", "url": req.URL, "shell_type": kind})
		cid, verr := s.vault.Save(ctx, vault.SaveInput{
			TaskID: req.TaskID, AssetID: req.AssetID, Kind: "key", Username: "webshell", Secret: effective, Meta: meta,
		}, "admin")
		if verr != nil {
			return nil, res, fmt.Errorf("保存会话密钥失败: %w", verr)
		}
		credID = cid
	}
	authJSON, _ := json.Marshal(cfg)
	host := strings.TrimSpace(req.Host)
	if host == "" {
		if u, perr := url.Parse(req.URL); perr == nil {
			host = u.Hostname()
		}
	}
	kindCol := strings.TrimSpace(req.Kind)
	if kindCol == "" {
		kindCol = lang
	}
	source := strings.TrimSpace(req.CreatedBy)
	if source == "" {
		source = "manual"
	}
	var id int64
	err := s.m.pg.QueryRow(`
INSERT INTO webshells(task_id,asset_id,name,url,method,credential_id,body_template,encoding,authorized,
    kind,host,os,privilege,path,note,finding_id,source,updated_at,
    shell_type,lang,auth_json,status,platform,probe_json,last_checked_at,last_error,last_status,last_beat)
VALUES($1,$2,$3,$4,'POST',$5,'','raw',$6,$7,$8,$9,$10,$11,$12,$13,$14,now(),
    $15,$16,$17,$18,$19,$20,
    CASE WHEN $21 THEN now() ELSE NULL END,'',$22,
    CASE WHEN $21 THEN now() ELSE NULL END)
RETURNING id`,
		req.TaskID, req.AssetID, strings.TrimSpace(req.Name), req.URL, credID, authorized,
		kindCol, host, strings.TrimSpace(req.OS), strings.TrimSpace(req.Privilege),
		strings.TrimSpace(req.Path), strings.TrimSpace(req.Note), req.FindingID, source,
		kind, lang, string(authJSON), status, platform, probeJSON, probed, lastStatus,
	).Scan(&id)
	if err != nil {
		if credID > 0 && s.vault != nil {
			_ = s.vault.Delete(context.Background(), credID, "admin")
		}
		return nil, res, err
	}
	row, _, gerr := s.webshellByID(id)
	if gerr != nil {
		return nil, res, gerr
	}
	return row, res, nil
}

// webshellProbeRow probes a session-mode row and persists the resolved kind,
// encoder, language/platform, status and probe snapshot.
func (s *Server) webshellProbeRow(ctx context.Context, x *webshellRow) (webshell.ProbeResult, error) {
	var res webshell.ProbeResult
	if x == nil || s.m == nil || s.m.pg == nil {
		return res, errors.New("数据库不可用")
	}
	secret, err := s.webshellSecretForRow(ctx, x)
	if err != nil {
		return res, err
	}
	cfg := webshellParseAuth(x)
	if strings.TrimSpace(cfg.Platform) == "" {
		cfg.Platform = strings.TrimSpace(x.Platform)
	}
	pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	res, resolvedCfg, perr := s.webshellProbeEndpoint(pctx, x.URL, x.ShellType, cfg, secret)
	cancel()
	if perr != nil {
		payload, _ := json.Marshal(webshellProbeErrorPayload(perr))
		_, _ = s.m.pg.Exec(`UPDATE webshells SET last_checked_at=now(), last_error=$2, last_status=0, status='dead', probe_json=$3 WHERE id=$1`,
			x.ID, perr.Error(), string(payload))
		return res, perr
	}
	kind := webshell.NormalizeType(x.ShellType)
	if kind == "" || kind == webshell.KindAuto {
		kind = res.ShellKind
	}
	if resolvedCfg.Encoder == "" || resolvedCfg.Encoder == "auto" {
		if res.Encoder != "" {
			resolvedCfg.Encoder = res.Encoder
		}
	}
	if res.Encoder != "" {
		resolvedCfg.ResolvedEncoder = res.Encoder
	}
	authJSON, _ := json.Marshal(resolvedCfg)
	probeJSON, _ := json.Marshal(res)
	lang := x.Lang
	if res.Lang != "" {
		lang = res.Lang
	}
	if lang == "" {
		lang = webshell.LangFor(kind)
	}
	platform := x.Platform
	if res.Platform != "" {
		platform = res.Platform
	}
	if _, uerr := s.m.pg.Exec(`
UPDATE webshells SET shell_type=$2, lang=$3, auth_json=$4, probe_json=$5, status='alive',
    platform=$6, last_checked_at=now(), last_error='', last_status=200, last_beat=now()
WHERE id=$1`, x.ID, kind, lang, string(authJSON), string(probeJSON), platform); uerr != nil {
		return res, uerr
	}
	if fresh, _, gerr := s.webshellByID(x.ID); gerr == nil && fresh != nil {
		*x = *fresh
	}
	return res, nil
}

func (s *Server) recordWebshellAudit(webshellID, taskID int64, actor, command, output string, ok bool, ms int64, status int) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	if _, err := s.m.pg.Exec(`INSERT INTO webshell_audit(webshell_id,task_id,actor,command,status,output,ms,ok)
VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
		webshellID, taskID, actor, command, status, webshellHistoryOutput(output), ms, ok); err != nil {
		log.Printf("[webshell] #%d 审计写入失败: %v", webshellID, err)
	}
}

func (s *Server) touchWebshellAfterUse(id int64, status int) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	_, _ = s.m.pg.Exec(`UPDATE webshells SET last_used_at=now(), last_status=$2,
status=CASE WHEN COALESCE(shell_type,'')<>'' AND $2 BETWEEN 200 AND 399 THEN 'alive' ELSE status END,
last_beat=CASE WHEN COALESCE(shell_type,'')<>'' AND $2 BETWEEN 200 AND 399 THEN now() ELSE last_beat END
WHERE id=$1`, id, status)
}

// ── 更新（REST PUT 与 update_session 工具共用）────────────────────────────────

type webshellUpdateErr struct {
	Status  int
	Message string
	Payload map[string]any
}

func (e *webshellUpdateErr) Error() string {
	if e == nil {
		return ""
	}
	if e.Message != "" {
		return e.Message
	}
	if msg, ok := e.Payload["error"].(string); ok {
		return msg
	}
	return fmt.Sprintf("webshell update failed (HTTP %d)", e.Status)
}

type webshellUpdateReq struct {
	TaskID       *int64            `json:"task_id"`
	AssetID      *int64            `json:"asset_id"`
	Name         *string           `json:"name"`
	URL          *string           `json:"url"`
	Method       *string           `json:"method"`
	BodyTemplate *string           `json:"body_template"`
	Encoding     *string           `json:"encoding"`
	Kind         *string           `json:"kind"`
	Host         *string           `json:"host"`
	OS           *string           `json:"os"`
	Privilege    *string           `json:"privilege"`
	Path         *string           `json:"path"`
	Note         *string           `json:"note"`
	ShellType    *string           `json:"shell_type"`
	Lang         *string           `json:"lang"`
	Secret       *string           `json:"secret"`
	Param        *string           `json:"param"`
	Encoder      *string           `json:"encoder"`
	Headers      map[string]string `json:"headers"`
	Platform     *string           `json:"platform"`
	Probe        bool              `json:"probe"`
	SkipProbe    bool              `json:"skip_probe"`
}

func wsStrPtr(s string) *string { return &s }

func (s *Server) webshellEnsureAssetBelongs(taskID, assetID int64) error {
	if assetID <= 0 || s.m == nil || s.m.Assets() == nil {
		return nil
	}
	got, err := s.m.Assets().GetByIDs([]int64{assetID})
	if err != nil || len(got) == 0 {
		return fmt.Errorf("资产 #%d 不存在", assetID)
	}
	if taskID > 0 {
		for _, tid := range got[0].TaskIDs {
			if tid == taskID {
				return nil
			}
		}
		return fmt.Errorf("资产 #%d 不属于 WebShell 绑定的任务", assetID)
	}
	return nil
}

// applyWebshellUpdate applies a partial update to either a legacy template row
// or a session row (including mode conversion). Connection changes trigger a
// re-probe unless probe is explicitly skipped.
func (s *Server) applyWebshellUpdate(ctx context.Context, x *webshellRow, req webshellUpdateReq) (*webshellRow, error) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, errors.New("数据库不可用")
	}
	if x == nil {
		return nil, &webshellUpdateErr{Status: 404, Message: "记录不存在"}
	}
	if ctx == nil {
		ctx = context.Background()
	}
	wasSession := webshellIsSessionRow(x)
	wantTemplate := req.ShellType != nil && (strings.ToLower(strings.TrimSpace(*req.ShellType)) == "" || strings.ToLower(strings.TrimSpace(*req.ShellType)) == "template")
	// 模式转换 / 会话更新 / 模板更新分流
	if wasSession && wantTemplate {
		return s.webshellUpdateToTemplate(ctx, x, req)
	}
	if !wasSession && req.ShellType != nil && !wantTemplate {
		return s.webshellUpdateToSession(ctx, x, req)
	}
	if wasSession {
		return s.webshellUpdateSession(ctx, x, req)
	}
	return s.webshellUpdateTemplate(ctx, x, req)
}

func (s *Server) webshellUpdateTemplate(ctx context.Context, x *webshellRow, req webshellUpdateReq) (*webshellRow, error) {
	name, targetURL, method, enc := x.Name, x.URL, x.Method, x.Encoding
	kind, host, osName, priv, path, note := x.Kind, x.Host, x.OS, x.Privilege, x.Path, x.Note
	assetID := x.AssetID
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if req.URL != nil {
		targetURL = strings.TrimSpace(*req.URL)
		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			return nil, &webshellUpdateErr{Status: 400, Message: "url 必须是 http(s) 绝对地址"}
		}
	}
	if req.Method != nil {
		method = strings.ToUpper(strings.TrimSpace(*req.Method))
	}
	if method != "POST" && method != "GET" {
		return nil, &webshellUpdateErr{Status: 400, Message: "method 只支持 POST/GET"}
	}
	if req.Encoding != nil {
		enc = strings.ToLower(strings.TrimSpace(*req.Encoding))
	}
	if enc != "base64" {
		enc = "raw"
	}
	if req.Kind != nil {
		kind = strings.TrimSpace(*req.Kind)
	}
	if req.Host != nil {
		host = strings.TrimSpace(*req.Host)
	}
	if req.OS != nil {
		osName = strings.TrimSpace(*req.OS)
	}
	if req.Privilege != nil {
		priv = strings.TrimSpace(*req.Privilege)
	}
	if req.Path != nil {
		path = strings.TrimSpace(*req.Path)
	}
	if req.Note != nil {
		note = strings.TrimSpace(*req.Note)
	}
	if req.AssetID != nil && *req.AssetID >= 0 {
		if *req.AssetID > 0 {
			if err := s.webshellEnsureAssetBelongs(x.TaskID, *req.AssetID); err != nil {
				return nil, &webshellUpdateErr{Status: 409, Message: err.Error()}
			}
		}
		assetID = *req.AssetID
	}
	if host == "" {
		if u, err := url.Parse(targetURL); err == nil {
			host = u.Hostname()
		}
	}
	if err := s.webshellScopeCheck(x.TaskID, targetURL); err != nil {
		return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
	}
	oldCred := x.credID
	if req.BodyTemplate == nil && enc != x.Encoding && oldCred > 0 {
		return nil, &webshellUpdateErr{Status: 400, Message: "切换编码必须同时提供新的请求体模板"}
	}
	if req.BodyTemplate == nil && oldCred == 0 {
		if err := validateWebshellTemplate(targetURL, "", enc); err != nil {
			return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
		}
	}
	newCred := oldCred
	if req.BodyTemplate != nil {
		tpl := strings.TrimSpace(*req.BodyTemplate)
		if err := validateWebshellTemplate(targetURL, tpl, enc); err != nil {
			return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
		}
		if tpl == "" {
			newCred = 0
		} else {
			if s.vault == nil {
				return nil, &webshellUpdateErr{Status: 503, Message: "凭据保险库未初始化"}
			}
			meta, _ := json.Marshal(map[string]any{"purpose": "webshell", "url": targetURL})
			cid, err := s.vault.Save(ctx, vault.SaveInput{
				TaskID: x.TaskID, AssetID: assetID, Kind: "key", Username: "webshell", Secret: tpl, Meta: meta,
			}, "admin")
			if err != nil {
				return nil, &webshellUpdateErr{Status: 500, Message: "保存请求模板失败: " + err.Error()}
			}
			newCred = cid
		}
	}
	_, err := s.m.pg.Exec(`UPDATE webshells SET name=$2,url=$3,method=$4,encoding=$5,kind=$6,host=$7,os=$8,
privilege=$9,path=$10,note=$11,credential_id=$12,asset_id=$13,updated_at=now(),last_error='' WHERE id=$1`,
		x.ID, name, targetURL, method, enc, kind, host, osName, priv, path, note, newCred, assetID)
	if err != nil {
		if newCred != oldCred && newCred > 0 && s.vault != nil {
			_ = s.vault.Delete(ctx, newCred, "admin")
		}
		return nil, &webshellUpdateErr{Status: 500, Message: err.Error()}
	}
	if newCred != oldCred && oldCred > 0 && s.vault != nil {
		_ = s.vault.Delete(ctx, oldCred, "admin")
	}
	fresh, _, gerr := s.webshellByID(x.ID)
	if gerr != nil {
		return nil, &webshellUpdateErr{Status: 500, Message: gerr.Error()}
	}
	return fresh, nil
}

func (s *Server) webshellUpdateSession(ctx context.Context, x *webshellRow, req webshellUpdateReq) (*webshellRow, error) {
	name, targetURL, shellType, lang := x.Name, x.URL, x.ShellType, x.Lang
	kind, host, osName, priv, path, note, platform := x.Kind, x.Host, x.OS, x.Privilege, x.Path, x.Note, x.Platform
	assetID := x.AssetID
	changedConn := false
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if req.URL != nil {
		u := strings.TrimSpace(*req.URL)
		if u == "" {
			return nil, &webshellUpdateErr{Status: 400, Message: "url 不能为空"}
		}
		if u != x.URL {
			targetURL = u
			changedConn = true
		}
	}
	if req.ShellType != nil {
		k := webshell.NormalizeType(*req.ShellType)
		if !webshellIsSupportedKind(k) {
			return nil, &webshellUpdateErr{Status: 400, Message: "不支持的 shell_type: " + *req.ShellType}
		}
		if k != webshell.NormalizeType(x.ShellType) {
			shellType = k
			changedConn = true
		}
	}
	if req.Lang != nil {
		lang = strings.TrimSpace(*req.Lang)
	}
	if req.Kind != nil {
		kind = strings.TrimSpace(*req.Kind)
	}
	if req.Host != nil {
		host = strings.TrimSpace(*req.Host)
	}
	if req.OS != nil {
		osName = strings.TrimSpace(*req.OS)
	}
	if req.Privilege != nil {
		priv = strings.TrimSpace(*req.Privilege)
	}
	if req.Path != nil {
		path = strings.TrimSpace(*req.Path)
	}
	if req.Note != nil {
		note = strings.TrimSpace(*req.Note)
	}
	if req.Platform != nil {
		platform = strings.TrimSpace(*req.Platform)
	}
	if req.AssetID != nil && *req.AssetID >= 0 {
		if *req.AssetID > 0 {
			if err := s.webshellEnsureAssetBelongs(x.TaskID, *req.AssetID); err != nil {
				return nil, &webshellUpdateErr{Status: 409, Message: err.Error()}
			}
		}
		assetID = *req.AssetID
	}
	if host == "" && targetURL != x.URL {
		if u, err := url.Parse(targetURL); err == nil {
			host = u.Hostname()
		}
	}
	cfg := webshellParseAuth(x)
	authChanged := false
	if req.Param != nil {
		p := strings.TrimSpace(*req.Param)
		if p != cfg.Param {
			cfg.Param = p
			authChanged = true
		}
	}
	if req.Encoder != nil {
		enc := strings.ToLower(strings.TrimSpace(*req.Encoder))
		if enc == "" {
			enc = "auto"
		}
		if enc != cfg.Encoder {
			cfg.Encoder = enc
			authChanged = true
		}
	}
	if len(req.Headers) > 0 {
		if cfg.Headers == nil {
			cfg.Headers = map[string]string{}
		}
		for k, v := range req.Headers {
			k = strings.TrimSpace(k)
			if k == "" {
				continue
			}
			if cfg.Headers[k] != v {
				cfg.Headers[k] = v
				authChanged = true
			}
		}
	}
	if err := s.webshellScopeCheck(x.TaskID, targetURL); err != nil {
		return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
	}
	secretChanged := false
	newSecret := ""
	if req.Secret != nil && *req.Secret != "" {
		secretChanged = true
		newSecret = *req.Secret
		changedConn = true
	}
	oldCred := x.credID
	newCred := oldCred
	status, langOut, platformOut, probeJSON, resolvedKind := x.Status, lang, platform, x.ProbeJSON, shellType
	if (changedConn || authChanged || req.Probe) && !req.SkipProbe {
		probeSecret, serr := s.webshellSecretForRow(ctx, x)
		if serr != nil && !secretChanged {
			return nil, &webshellUpdateErr{Status: 400, Message: serr.Error()}
		}
		if secretChanged {
			probeSecret = newSecret
		}
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		res, resolvedCfg, perr := s.webshellProbeEndpoint(pctx, targetURL, shellType, cfg, probeSecret)
		cancel()
		if perr != nil {
			return nil, &webshellUpdateErr{Status: 400, Payload: webshellProbeErrorPayload(perr)}
		}
		resolvedKind = res.ShellKind
		cfg = resolvedCfg
		if res.Encoder != "" {
			cfg.ResolvedEncoder = res.Encoder
			if cfg.Encoder == "" || cfg.Encoder == "auto" {
				cfg.Encoder = res.Encoder
			}
		}
		if res.Lang != "" {
			langOut = res.Lang
		}
		if res.Platform != "" {
			platformOut = res.Platform
		}
		status = "alive"
		if b, jerr := json.Marshal(res); jerr == nil {
			probeJSON = string(b)
		}
	}
	if secretChanged || resolvedKind != x.ShellType {
		effective := webshell.EffectiveSecret(resolvedKind, func() string {
			if secretChanged {
				return newSecret
			}
			old, _ := s.webshellSecretForRow(ctx, x)
			return old
		}())
		if s.vault == nil {
			return nil, &webshellUpdateErr{Status: 503, Message: "凭据保险库未初始化"}
		}
		if effective != "" {
			meta, _ := json.Marshal(map[string]any{"purpose": "webshell_session", "url": targetURL, "shell_type": resolvedKind})
			cid, verr := s.vault.Save(ctx, vault.SaveInput{
				TaskID: x.TaskID, AssetID: assetID, Kind: "key", Username: "webshell", Secret: effective, Meta: meta,
			}, "admin")
			if verr != nil {
				return nil, &webshellUpdateErr{Status: 500, Message: "保存会话密钥失败: " + verr.Error()}
			}
			newCred = cid
		}
	}
	authJSON, _ := json.Marshal(cfg)
	probedOK := (changedConn || authChanged || req.Probe) && !req.SkipProbe
	var err error
	if probedOK {
		_, err = s.m.pg.Exec(`UPDATE webshells SET name=$2,url=$3,shell_type=$4,lang=$5,kind=$6,host=$7,os=$8,privilege=$9,path=$10,note=$11,
asset_id=$12,credential_id=$13,auth_json=$14,platform=$15,status=$16,probe_json=$17,last_checked_at=now(),last_error='',last_status=200,last_beat=now(),updated_at=now() WHERE id=$1`,
			x.ID, name, targetURL, resolvedKind, langOut, kind, host, osName, priv, path, note, assetID, newCred,
			string(authJSON), platformOut, status, probeJSON)
	} else {
		_, err = s.m.pg.Exec(`UPDATE webshells SET name=$2,url=$3,shell_type=$4,lang=$5,kind=$6,host=$7,os=$8,privilege=$9,path=$10,note=$11,
asset_id=$12,credential_id=$13,auth_json=$14,platform=$15,status=$16,probe_json=$17,updated_at=now() WHERE id=$1`,
			x.ID, name, targetURL, resolvedKind, langOut, kind, host, osName, priv, path, note, assetID, newCred,
			string(authJSON), platformOut, status, probeJSON)
	}
	if err != nil {
		if newCred != oldCred && newCred > 0 && s.vault != nil {
			_ = s.vault.Delete(ctx, newCred, "admin")
		}
		return nil, &webshellUpdateErr{Status: 500, Message: err.Error()}
	}
	if newCred != oldCred && oldCred > 0 && s.vault != nil {
		_ = s.vault.Delete(ctx, oldCred, "admin")
	}
	fresh, _, gerr := s.webshellByID(x.ID)
	if gerr != nil {
		return nil, &webshellUpdateErr{Status: 500, Message: gerr.Error()}
	}
	return fresh, nil
}

// webshellUpdateToSession converts a legacy template row into a session row.
func (s *Server) webshellUpdateToSession(ctx context.Context, x *webshellRow, req webshellUpdateReq) (*webshellRow, error) {
	kind := webshell.NormalizeType(*req.ShellType)
	if !webshellIsSupportedKind(kind) {
		return nil, &webshellUpdateErr{Status: 400, Message: "不支持的 shell_type: " + *req.ShellType}
	}
	targetURL := x.URL
	if req.URL != nil {
		targetURL = strings.TrimSpace(*req.URL)
	}
	if err := s.webshellScopeCheck(x.TaskID, targetURL); err != nil {
		return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
	}
	name := x.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	cfg := buildWebshellAuth(webshellCreateReq{
		Param: ptrVal(req.Param), Encoder: ptrVal(req.Encoder), Headers: req.Headers, Platform: ptrVal(req.Platform),
	})
	secret := ptrVal(req.Secret)
	status, lang, platform, probeJSON, lastStatus := "unknown", ptrVal(req.Lang), ptrVal(req.Platform), "{}", 0
	probed := false
	if !req.SkipProbe {
		pctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		res, resolvedCfg, perr := s.webshellProbeEndpoint(pctx, targetURL, kind, cfg, secret)
		cancel()
		if perr != nil {
			return nil, &webshellUpdateErr{Status: 400, Payload: webshellProbeErrorPayload(perr)}
		}
		probed = true
		kind = res.ShellKind
		cfg = resolvedCfg
		if res.Encoder != "" {
			cfg.ResolvedEncoder = res.Encoder
			if cfg.Encoder == "" || cfg.Encoder == "auto" {
				cfg.Encoder = res.Encoder
			}
		}
		if res.Lang != "" {
			lang = res.Lang
		}
		if res.Platform != "" {
			platform = res.Platform
		}
		status = "alive"
		lastStatus = 200
		if b, jerr := json.Marshal(res); jerr == nil {
			probeJSON = string(b)
		}
	}
	if lang == "" {
		lang = webshell.LangFor(kind)
	}
	if lang == "" {
		lang = "php"
	}
	if s.vault == nil {
		return nil, &webshellUpdateErr{Status: 503, Message: "凭据保险库未初始化"}
	}
	effective := webshell.EffectiveSecret(kind, secret)
	newCred := int64(0)
	if effective != "" {
		meta, _ := json.Marshal(map[string]any{"purpose": "webshell_session", "url": targetURL, "shell_type": kind})
		cid, verr := s.vault.Save(ctx, vault.SaveInput{
			TaskID: x.TaskID, AssetID: x.AssetID, Kind: "key", Username: "webshell", Secret: effective, Meta: meta,
		}, "admin")
		if verr != nil {
			return nil, &webshellUpdateErr{Status: 500, Message: "保存会话密钥失败: " + verr.Error()}
		}
		newCred = cid
	}
	authJSON, _ := json.Marshal(cfg)
	host := x.Host
	if u, perr := url.Parse(targetURL); perr == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	oldCred := x.credID
	_, err := s.m.pg.Exec(`UPDATE webshells SET name=$2,url=$3,shell_type=$4,lang=$5,kind=$6,host=$7,
credential_id=$8,auth_json=$9,status=$10,platform=$11,probe_json=$12,last_checked_at=CASE WHEN $13 THEN now() ELSE NULL END,
last_error='',last_status=$14,last_beat=CASE WHEN $13 THEN now() ELSE NULL END,body_template='',updated_at=now() WHERE id=$1`,
		x.ID, name, targetURL, kind, lang, func() string {
			if k := strings.TrimSpace(x.Kind); k != "" {
				return k
			}
			return lang
		}(), host, newCred, string(authJSON), status, platform, probeJSON, probed, lastStatus)
	if err != nil {
		if newCred > 0 && s.vault != nil {
			_ = s.vault.Delete(ctx, newCred, "admin")
		}
		return nil, &webshellUpdateErr{Status: 500, Message: err.Error()}
	}
	if oldCred > 0 && oldCred != newCred && s.vault != nil {
		_ = s.vault.Delete(ctx, oldCred, "admin")
	}
	fresh, _, gerr := s.webshellByID(x.ID)
	if gerr != nil {
		return nil, &webshellUpdateErr{Status: 500, Message: gerr.Error()}
	}
	return fresh, nil
}

// webshellUpdateToTemplate converts a session row back into a legacy template row.
func (s *Server) webshellUpdateToTemplate(ctx context.Context, x *webshellRow, req webshellUpdateReq) (*webshellRow, error) {
	targetURL := x.URL
	if req.URL != nil {
		targetURL = strings.TrimSpace(*req.URL)
	}
	if err := s.webshellScopeCheck(x.TaskID, targetURL); err != nil {
		return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
	}
	method := "POST"
	if req.Method != nil {
		method = strings.ToUpper(strings.TrimSpace(*req.Method))
	}
	if method != "POST" && method != "GET" {
		return nil, &webshellUpdateErr{Status: 400, Message: "method 只支持 POST/GET"}
	}
	enc := "raw"
	if req.Encoding != nil {
		enc = strings.ToLower(strings.TrimSpace(*req.Encoding))
		if enc != "base64" {
			enc = "raw"
		}
	}
	if req.BodyTemplate == nil {
		return nil, &webshellUpdateErr{Status: 400, Message: "切换回模板模式必须提供 body_template"}
	}
	tpl := strings.TrimSpace(*req.BodyTemplate)
	if err := validateWebshellTemplate(targetURL, tpl, enc); err != nil {
		return nil, &webshellUpdateErr{Status: 400, Message: err.Error()}
	}
	if s.vault == nil {
		return nil, &webshellUpdateErr{Status: 503, Message: "凭据保险库未初始化"}
	}
	newCred := int64(0)
	if tpl != "" {
		meta, _ := json.Marshal(map[string]any{"purpose": "webshell", "url": targetURL})
		cid, verr := s.vault.Save(ctx, vault.SaveInput{
			TaskID: x.TaskID, AssetID: x.AssetID, Kind: "key", Username: "webshell", Secret: tpl, Meta: meta,
		}, "admin")
		if verr != nil {
			return nil, &webshellUpdateErr{Status: 500, Message: "保存请求模板失败: " + verr.Error()}
		}
		newCred = cid
	}
	name := x.Name
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	oldCred := x.credID
	_, err := s.m.pg.Exec(`UPDATE webshells SET name=$2,url=$3,method=$4,encoding=$5,credential_id=$6,
shell_type='',lang='',auth_json='{}',status='unknown',platform='',probe_json='{}',last_checked_at=NULL,last_error='',last_status=NULL,last_beat=NULL,updated_at=now() WHERE id=$1`,
		x.ID, name, targetURL, method, enc, newCred)
	if err != nil {
		if newCred > 0 && s.vault != nil {
			_ = s.vault.Delete(ctx, newCred, "admin")
		}
		return nil, &webshellUpdateErr{Status: 500, Message: err.Error()}
	}
	if oldCred > 0 && oldCred != newCred && s.vault != nil {
		_ = s.vault.Delete(ctx, oldCred, "admin")
	}
	fresh, _, gerr := s.webshellByID(x.ID)
	if gerr != nil {
		return nil, &webshellUpdateErr{Status: 500, Message: gerr.Error()}
	}
	return fresh, nil
}

func ptrVal(p *string) string {
	if p == nil {
		return ""
	}
	return strings.TrimSpace(*p)
}

// ── REST 处理：类型目录 / 单条 / 历史 / 生成 ─────────────────────────────────

func (s *Server) webshellTypes(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"types": webshell.ShellCatalog()})
}

func (s *Server) webshellGet(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, _, err := s.webshellByID(id)
	if err != nil || x == nil {
		writeErr(w, http.StatusNotFound, "记录不存在")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"webshell": x})
}

func (s *Server) webshellHistory(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, _, err := s.webshellByID(id)
	if err != nil || x == nil {
		writeErr(w, http.StatusNotFound, "记录不存在")
		return
	}
	limit := 100
	if v := strings.TrimSpace(r.URL.Query().Get("limit")); v != "" {
		if n, convErr := strconv.Atoi(v); convErr == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	rows, qerr := s.m.pg.Query(`SELECT id,actor,command,COALESCE(output,''),COALESCE(ms,0),COALESCE(ok,true),COALESCE(status,0),at
FROM webshell_audit WHERE webshell_id=$1 ORDER BY id DESC LIMIT $2`, id, limit)
	if qerr != nil {
		writeInternalError(w, "api", qerr)
		return
	}
	defer rows.Close()
	items := []map[string]any{}
	for rows.Next() {
		var aid, ms int64
		var actor, command, output string
		var ok bool
		var status int
		var at time.Time
		if err := rows.Scan(&aid, &actor, &command, &output, &ms, &ok, &status, &at); err != nil {
			continue
		}
		items = append(items, map[string]any{
			"id": aid, "session_id": id, "actor": actor, "command": command, "output": output,
			"ms": ms, "ok": ok, "status": status, "created_at": at.Format(time.RFC3339),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items, "total": len(items)})
}

func (s *Server) webshellGenerate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Lang      string `json:"lang"`
		Obfuscate bool   `json:"obfuscate"`
		Filename  string `json:"filename"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求格式错误")
		return
	}
	lang := strings.ToLower(strings.TrimSpace(req.Lang))
	if lang != "php" && lang != "jsp" {
		writeErr(w, http.StatusBadRequest, "lang 只支持 php / jsp")
		return
	}
	gen, err := webshell.Generate(lang, webshell.GenerateOptions{Obfuscate: req.Obfuscate, Filename: req.Filename})
	if err != nil {
		writeErr(w, http.StatusBadRequest, "生成失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"data": gen})
}
