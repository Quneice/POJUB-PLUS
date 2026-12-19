// intel_scan.go —— 敏感信息自动采集（11：敏感信息中心）。
// 通道：
//  1. 流量扫描：增量读取 traffic 库的 exchanges，扫请求/响应头体（按 Content-Encoding
//     解压，噪音主机过滤）；
//  2. Agent 工具输出：scanToolOutputIntel 由 agent 的 untrustedTool 钩子回调，按任务
//     归属写入；
//  3. AI 主动记录：record_asset_intel 工具（见 agent/tools_asset_ops.go）。
//
// 命中统一写 asset_intel_items（有公司归属时按公司去重，否则全局去重）。
package server

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intel"
	"github.com/chu0119/pojun/traffic"
)

const (
	settingIntelScanEnabled = "intel_scan_enabled"
	settingIntelScanCursor  = "intel_scan_cursor"

	intelScanInterval = 10 * time.Second
	intelScanBatch    = 50
	intelScanMaxBody  = 1 << 20 // 1MB
	intelScanMaxHead  = 64 << 10
	intelScanMaxText  = 2 << 20 // 单条 exchange 合并扫描文本上限
)

// noiseIntelHostSuffixes 是系统/包管理/遥测类主机。仅当主机没有登记为公司
// 资产时跳过，避免把浏览器与系统后台流量当目标情报。
var noiseIntelHostSuffixes = []string{
	"registry.npmjs.org", "registry.npmmirror.com", "pypi.org", "files.pythonhosted.org",
	"proxy.golang.org", "sum.golang.org", "crates.io", "repo1.maven.org",
	"api.ipify.org", "ifconfig.me", "ipinfo.io", "icanhazip.com", "sentry.io",
	"google-analytics.com", "googletagmanager.com", "doubleclick.net", "gstatic.com",
	"microsoft.com", "bing.com", "msn.com", "windowsupdate.com", "mozilla.org",
	"mozilla.net", "cloudflare-dns.com",
}

func isNoiseIntelHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" {
		return false
	}
	for _, suffix := range noiseIntelHostSuffixes {
		if host == suffix || strings.HasSuffix(host, "."+suffix) {
			return true
		}
	}
	return false
}

// startIntelScanLoop runs the incremental traffic scan loop; started once on
// server startup (tracked by s.bg so Shutdown joins it).
func (s *Server) startIntelScanLoop() {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.goBackground(func() {
		ticker := time.NewTicker(intelScanInterval)
		defer ticker.Stop()
		if s.intelScanEnabled() {
			if err := s.intelScanOnce(); err != nil {
				log.Printf("[intel-scan] 首轮扫描失败: %v", err)
			}
		}
		for {
			var done <-chan struct{}
			if s.ctx != nil {
				done = s.ctx.Done()
			}
			select {
			case <-done:
				return
			case <-ticker.C:
				if !s.intelScanEnabled() {
					continue
				}
				if err := s.intelScanOnce(); err != nil {
					log.Printf("[intel-scan] 扫描失败(下一拍重试): %v", err)
				}
			}
		}
	})
}

func (s *Server) intelScanEnabled() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return false
	}
	v, ok, err := s.m.pg.GetSetting(settingIntelScanEnabled)
	if err != nil {
		return false
	}
	if !ok {
		return true // 默认开启
	}
	return !strings.EqualFold(v, "false")
}

func (s *Server) intelScanCursor() int64 {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	v, _, err := s.m.pg.GetSetting(settingIntelScanCursor)
	if err != nil {
		return 0
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if n < 0 {
		return 0
	}
	return n
}

func (s *Server) setIntelScanCursor(n int64) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg.SetSetting(settingIntelScanCursor, strconv.FormatInt(n, 10))
}

type intelExchange struct {
	rowID   int64
	id      string
	url     string
	reqLen  int
	respLen int
	ts      int64
}

// intelScanOnce scans a batch of new traffic exchanges. Errors are returned for
// logging only and never affect tasks.
func (s *Server) intelScanOnce() error {
	if s == nil || s.m == nil || s.m.pg == nil || !s.intelScanEnabled() {
		return nil
	}
	tr := s.m.Traffic()
	as := s.assetStore()
	if tr == nil || as == nil {
		return nil
	}
	s.intelScanMu.Lock()
	defer s.intelScanMu.Unlock()

	cursor := s.intelScanCursor()
	initialCursor := cursor
	var maxRowID int64
	if err := tr.DB().QueryRow(`SELECT COALESCE(MAX(rowid),0) FROM exchanges`).Scan(&maxRowID); err != nil {
		return err
	}
	if maxRowID < cursor {
		cursor = 0 // 流量表被清空/重建，从头开始
	}
	rows, err := tr.DB().Query(`SELECT rowid,id,COALESCE(url,''),COALESCE(req_len,0),COALESCE(resp_len,0),COALESCE(ts,0) FROM exchanges
WHERE rowid > ? ORDER BY rowid LIMIT ?`, cursor, intelScanBatch)
	if err != nil {
		return err
	}
	var batch []intelExchange
	for rows.Next() {
		var e intelExchange
		if err := rows.Scan(&e.rowID, &e.id, &e.url, &e.reqLen, &e.respLen, &e.ts); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return err
	}
	rows.Close()

	resolver := newIntelHostResolver(as)
	for _, e := range batch {
		cursor = e.rowID
		if e.url == "" || (e.reqLen <= 0 && e.respLen <= 0) {
			continue
		}
		attr := resolver.resolve(e.url)
		if attr.companyID == 0 && attr.assetID == 0 && isNoiseIntelHost(hostOfURL(e.url)) {
			continue
		}
		text := s.intelExchangeText(tr, e.id)
		if text == "" || looksBinary(text) {
			continue
		}
		findings := intel.Scan(text)
		if len(findings) == 0 {
			continue
		}
		collectedAt := time.Unix(e.ts, 0).UTC().Format(time.RFC3339)
		for _, f := range findings {
			f.SourceURL = e.url
			if err := s.recordIntelFinding(as, "traffic_scan", "", collectedAt, f, attr); err != nil {
				// 游标尚未持久化：本批下一拍重试，人工状态已被去重逻辑保护。
				return err
			}
		}
	}
	if cursor == initialCursor {
		return nil // 无新流量，不产生设置写放大
	}
	return s.setIntelScanCursor(cursor)
}

// intelExchangeText reads one exchange's request/response heads and bodies and
// merges them into scan text. Bodies spilled to blob storage are streamed up to
// 1MB; legacy on-disk exchanges fall back to Traffic.Get.
func (s *Server) intelExchangeText(tr *traffic.Traffic, id string) string {
	var reqHead, respHead string
	var reqBody, respBody []byte
	var reqBlob, respBlob sql.NullString
	err := tr.DB().QueryRow(`SELECT COALESCE(req_head,''),COALESCE(req_body,x''),req_blob,COALESCE(resp_head,''),COALESCE(resp_body,x''),resp_blob FROM exchange_bodies WHERE id=?`, id).
		Scan(&reqHead, &reqBody, &reqBlob, &respHead, &respBody, &respBlob)
	if err == nil {
		return assembleIntelExchangeText(reqHead, reqBody, reqBlob, respHead, respBody, respBlob, func(hash string) ([]byte, bool) {
			data, _, berr := tr.BlobRange(hash, 0, int64(intelScanMaxBody))
			return data, berr == nil
		})
	}
	req, resp, gerr := tr.Get(id)
	if gerr != nil {
		return ""
	}
	return truncateIntelText(req+"\n"+resp, intelScanMaxText)
}

func assembleIntelExchangeText(reqHead string, reqBody []byte, reqBlob sql.NullString, respHead string, respBody []byte, respBlob sql.NullString, readBlob func(string) ([]byte, bool)) string {
	var b strings.Builder
	appendPart := func(s string) {
		if strings.TrimSpace(s) == "" || looksBinary(s) {
			return
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString(s)
	}
	appendPart(truncateIntelText(reqHead, intelScanMaxHead))
	if rb := readIntelPartBody(reqHead, reqBody, reqBlob, readBlob); len(rb) > 0 && !looksBinaryBytes(rb) {
		appendPart(truncateIntelText(string(rb), intelScanMaxBody))
	}
	appendPart(truncateIntelText(respHead, intelScanMaxHead))
	if sb := readIntelPartBody(respHead, respBody, respBlob, readBlob); len(sb) > 0 && !looksBinaryBytes(sb) {
		appendPart(truncateIntelText(string(sb), intelScanMaxBody))
	}
	return truncateIntelText(b.String(), intelScanMaxText)
}

func readIntelPartBody(head string, inline []byte, blob sql.NullString, readBlob func(string) ([]byte, bool)) []byte {
	if blob.Valid && blob.String != "" {
		if data, ok := readBlob(blob.String); ok {
			return decodeIntelBody(head, data)
		}
	}
	if len(inline) == 0 {
		return nil
	}
	return decodeIntelBody(head, inline)
}

func truncateIntelText(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// splitHTTPResponse splits recorded raw HTTP text into head and body.
func splitHTTPResponse(raw string) (head, body string) {
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		return raw[:i], raw[i+4:]
	}
	if i := strings.Index(raw, "\n\n"); i >= 0 {
		return raw[:i], raw[i+2:]
	}
	return "", raw
}

func httpResponseBody(raw string) string {
	_, body := splitHTTPResponse(raw)
	return body
}

// decodeIntelBody decompresses body bytes according to Content-Encoding
// (gzip/deflate/br/zstd; stacked encodings supported).
func decodeIntelBody(head string, body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	enc := responseContentEncoding(head)
	if enc == "" || enc == "identity" {
		return body
	}
	out := body
	parts := strings.Split(enc, ",")
	for i := len(parts) - 1; i >= 0; i-- {
		e := strings.TrimSpace(strings.ToLower(parts[i]))
		var r io.Reader
		switch e {
		case "gzip":
			zr, err := gzip.NewReader(bytes.NewReader(out))
			if err != nil {
				return body
			}
			defer zr.Close() //nolint:errcheck
			r = zr
		case "deflate":
			zr := flate.NewReader(bytes.NewReader(out))
			defer zr.Close() //nolint:errcheck
			r = zr
		case "br":
			r = brotli.NewReader(bytes.NewReader(out))
		case "zstd":
			zr, err := zstd.NewReader(bytes.NewReader(out))
			if err != nil {
				return body
			}
			defer zr.Close()
			r = zr
		case "", "identity":
			continue
		default:
			return body
		}
		data, err := io.ReadAll(io.LimitReader(r, intelScanMaxBody))
		if err != nil {
			return body
		}
		out = data
	}
	return out
}

func responseContentEncoding(head string) string {
	for _, line := range strings.Split(head, "\n") {
		colon := strings.IndexByte(line, ':')
		if colon <= 0 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(line[:colon]), "Content-Encoding") {
			return strings.ToLower(strings.TrimSpace(line[colon+1:]))
		}
	}
	return ""
}

func looksBinary(body string) bool {
	for i := 0; i < len(body) && i < 1024; i++ {
		if body[i] == 0 {
			return true
		}
	}
	return false
}

func looksBinaryBytes(body []byte) bool {
	for i := 0; i < len(body) && i < 1024; i++ {
		if body[i] == 0 {
			return true
		}
	}
	return false
}

func hostOfURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// intelHostAttribution is one host→(company, asset) reverse lookup result.
type intelHostAttribution struct {
	companyID int64
	assetID   int64
}

type intelHostResolver struct {
	as    *db.AssetStore
	cache map[string]intelHostAttribution
}

func newIntelHostResolver(as *db.AssetStore) *intelHostResolver {
	return &intelHostResolver{as: as, cache: map[string]intelHostAttribution{}}
}

func (r *intelHostResolver) resolve(sourceURL string) intelHostAttribution {
	if r == nil || r.as == nil {
		return intelHostAttribution{}
	}
	host := hostOfURL(sourceURL)
	if v, ok := r.cache[host]; ok {
		return v
	}
	c, a := r.as.ResolveHost(host)
	v := intelHostAttribution{companyID: c, assetID: a}
	r.cache[host] = v
	return v
}

// recordIntelFinding writes one auto-extracted finding. Attributed hosts use
// company-scoped dedup; unattributed hits go to global intel.
func (s *Server) recordIntelFinding(as *db.AssetStore, source, jobID, collectedAt string, f intel.Finding, attr intelHostAttribution) error {
	if as == nil {
		return nil
	}
	attrs, _ := json.Marshal(map[string]any{
		"context":        f.Context,
		"job_id":         jobID,
		"auto_extracted": true,
	})
	in := db.AssetIntelItemInput{
		CompanyID:      attr.companyID,
		IntelType:      f.Type,
		Title:          intelTypeLabel(f.Type) + " · " + maskIntelValue(f.Value),
		Value:          f.Value,
		Attributes:     string(attrs),
		Source:         source,
		SourceURL:      f.SourceURL,
		Confidence:     0.9,
		Sensitivity:    intel.Sensitivity(f.Type),
		RelatedAssetID: attr.assetID,
		Status:         "suspected",
		CollectedAt:    collectedAt,
	}
	if in.CompanyID > 0 {
		_, err := as.RecordAssetIntelItem(in)
		return err
	}
	_, err := as.RecordGlobalIntelItem(in)
	return err
}

func maskIntelValue(v string) string {
	r := []rune(strings.TrimSpace(v))
	if len(r) <= 6 {
		return "***"
	}
	if len(r) <= 10 {
		return string(r[:2]) + "***"
	}
	return string(r[:4]) + "***" + string(r[len(r)-2:])
}

func intelTypeLabel(typ string) string {
	switch typ {
	case intel.TypeAPIKey:
		return "API Key"
	case intel.TypeCloudKey:
		return "云凭据"
	case intel.TypeDBURI:
		return "数据库连接串"
	case intel.TypeAccount:
		return "账号"
	case intel.TypePhone:
		return "手机号"
	case intel.TypeEmail:
		return "邮箱"
	case intel.TypeIDCard:
		return "身份证"
	case intel.TypeBankCard:
		return "银行卡"
	case intel.TypeUserRecord:
		return "用户数据"
	case intel.TypePerson:
		return "人员信息"
	case intel.TypeCompany:
		return "公司名称"
	case intel.TypeSensitive:
		return "敏感数据"
	case intel.TypeCredential:
		return "凭据"
	case intel.TypeLead:
		return "线索"
	default:
		return "其他"
	}
}

var httpURLRe = regexp.MustCompile(`https?://[^\s"'<>]+`)

func firstHTTPURL(text string) string {
	m := httpURLRe.FindString(text)
	if m == "" {
		return ""
	}
	return strings.TrimRight(m, ".,;)]}")
}

// scanToolOutputIntel scans ordinary tool outputs (Bash / http_request /
// session_exec / MCP tools) and writes findings under the current task. Taskless
// chats are skipped to avoid unattributed global noise.
func (s *Server) scanToolOutputIntel(ctx context.Context, toolName, text string) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	as := s.assetStore()
	if as == nil {
		return
	}
	taskID := agent.RunInfoFrom(ctx).TaskID
	if taskID <= 0 {
		return
	}
	if strings.TrimSpace(text) == "" || looksBinary(text) {
		return
	}
	findings := intel.Scan(text)
	if len(findings) == 0 {
		return
	}
	if len(findings) > 30 {
		findings = findings[:30]
	}
	sourceURL := firstHTTPURL(text)
	attr := newIntelHostResolver(as).resolve(sourceURL)
	now := time.Now().UTC().Format(time.RFC3339)
	for _, f := range findings {
		f.Type = intel.NormalizeType(f.Type)
		if f.SourceURL == "" {
			f.SourceURL = sourceURL
		}
		attrs, _ := json.Marshal(map[string]any{
			"context":        f.Context,
			"tool_name":      toolName,
			"auto_extracted": true,
		})
		if _, err := as.RecordAssetIntelItem(db.AssetIntelItemInput{
			CompanyID:      attr.companyID,
			TaskID:         taskID,
			IntelType:      f.Type,
			Title:          intelTypeLabel(f.Type) + " · " + maskIntelValue(f.Value),
			Value:          f.Value,
			Attributes:     string(attrs),
			Source:         "tool_output",
			SourceURL:      f.SourceURL,
			Confidence:     0.85,
			Sensitivity:    intel.Sensitivity(f.Type),
			RelatedAssetID: attr.assetID,
			Status:         "suspected",
			CollectedAt:    now,
		}); err != nil {
			log.Printf("[intel-scan] tool output 写入失败: %v", err)
		}
	}
}
