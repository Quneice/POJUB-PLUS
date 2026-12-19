package server

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/assetimport"
	"github.com/chu0119/pojun/db"
)

// =====================================================================
// 资产导入端点（15c）：查询/解析 → 预览 → 确认入库 → 批次回滚。
// 红线：预览不落库；单批 cap 10 万；JSON 端点 body cap 32MB（解析端点独立
// 160MB）；入库分块事务（500 条/块）；导入不触发任务/扫描。
// 导入写入前过资产拦截规则 + 任务已批准范围校验（带 task_id 时）。
// =====================================================================

const assetImportBodyLimit = 32 << 20
const assetImportMaxBatch = 100000
const assetImportTxChunk = 500

var (
	assetImportPreviewCap     = 100000
	assetImportMaxParse       = int64(100 << 20)
	assetImportParseBodyLimit = int64(160 << 20)
	// 按页拉取全部结果时相邻两页的间隔：给引擎 API 留出限流余量（FOFA/Shodan
	// 都有每秒请求数限制）。测试可置 0。
	assetImportPageDelay = 150 * time.Millisecond
)

// enginePageSearch 是一次引擎分页查询的抽象（方便 fetch_all 分页逻辑单测）。
type enginePageSearch func(ctx context.Context, page, size int) (assetimport.SearchResult, error)

// fetchEngineAllPages 自动翻页拉取引擎的全部命中结果，直到：
//   - 已拉取条数达到引擎报告的总数（total）；
//   - 某页返回空记录（或 total 未知且返回了不满一页）；
//   - 达到单次预览上限 assetImportPreviewCap（此时 truncated=true）。
//
// 不再有固定的单页条数上限：size 由调用方给（缺失时 100）；拉取中途失败返回
// 已拉取的记录 + 带页码的错误，方便前端提示用户缩小分页或稍后重试。
func fetchEngineAllPages(ctx context.Context, size int, delay time.Duration, search enginePageSearch) ([]assetimport.EngineRecord, int64, bool, error) {
	if size <= 0 {
		size = 100
	}
	if size > assetImportPreviewCap {
		size = assetImportPreviewCap
	}
	var (
		all       []assetimport.EngineRecord
		total     int64
		truncated bool
	)
	for page := 1; page <= 100000; page++ {
		if page > 1 && delay > 0 {
			select {
			case <-ctx.Done():
				return all, total, truncated, ctx.Err()
			case <-time.After(delay):
			}
		}
		res, err := search(ctx, page, size)
		if err != nil {
			if page == 1 {
				return nil, 0, false, err
			}
			return all, total, truncated, fmt.Errorf("第 %d 页拉取失败（已拉取 %d 条）: %w", page, len(all), err)
		}
		total = res.Total
		all = append(all, res.Records...)
		if len(all) >= assetImportPreviewCap {
			if len(all) > assetImportPreviewCap {
				all = all[:assetImportPreviewCap]
			}
			if total == 0 || int64(len(all)) < total {
				truncated = true
			}
			break
		}
		if len(res.Records) == 0 {
			break
		}
		if total > 0 {
			if int64(len(all)) >= total {
				break
			}
		} else if len(res.Records) < size {
			// 引擎未报告 total：短页即末页。
			break
		}
	}
	return all, total, truncated, nil
}

func (s *Server) assetImportStore() *db.AssetStore {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	return s.m.pg.Assets()
}

// importEngineSearch POST /api/asset-imports/engines/{engine}/search
// body {query?, simple_target?, page, size, fetch_all, proxy?} → {total, records, truncated}
// fetch_all=true 时自动翻页拉取引擎的全部命中结果（直到 total / 空页 / 预览上限），
// 不再受单页条数上限约束；size 缺省 100，可透传引擎支持的单页条数（如 FOFA 最大 10000）。
func (s *Server) importEngineSearch(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	engine := r.PathValue("engine")
	adapter, ok := assetimport.Get(engine)
	if !ok {
		writeErr(w, 404, "未知引擎: "+engine)
		return
	}
	var body struct {
		Query        string `json:"query"`
		SimpleTarget string `json:"simple_target"`
		Page         int    `json:"page"`
		Size         int    `json:"size"`
		FetchAll     bool   `json:"fetch_all"`
		Proxy        string `json:"proxy"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, assetImportBodyLimit)).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	query := strings.TrimSpace(body.Query)
	if t := strings.TrimSpace(body.SimpleTarget); t != "" {
		q, err := assetimport.SimpleQuery(engine, t)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		query = q
	}
	page := body.Page
	if page < 1 {
		page = 1
	}
	size := body.Size
	if size < 1 {
		size = 100
	}
	if size > assetImportPreviewCap {
		size = assetImportPreviewCap
	}
	cred, err := engineCredentials(pg, engine)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if cred.Empty() {
		writeErr(w, 400, fmt.Sprintf("%s 尚未配置凭据(设置页填写后重试)", engine))
		return
	}
	client, err := s.searchEngineClient(body.Proxy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	base := s.engineBase(engine)
	searchPage := func(ctx context.Context, p, sz int) (assetimport.SearchResult, error) {
		return adapter.Search(ctx, base, cred, query, p, sz, client)
	}
	var (
		res       assetimport.SearchResult
		truncated bool
	)
	if body.FetchAll {
		records, total, trunc, ferr := fetchEngineAllPages(r.Context(), size, assetImportPageDelay, searchPage)
		if ferr != nil {
			writeErr(w, http.StatusBadGateway, ferr.Error())
			return
		}
		res = assetimport.SearchResult{Total: total, Records: records}
		truncated = trunc
	} else {
		res, err = searchPage(r.Context(), page, size)
		if err != nil {
			writeErr(w, http.StatusBadGateway, err.Error())
			return
		}
		if len(res.Records) > assetImportPreviewCap {
			res.Records = res.Records[:assetImportPreviewCap]
			truncated = true
		}
	}
	s.markPreexisting(res.Records)
	writeJSON(w, 200, map[string]any{
		"total": res.Total, "records": res.Records, "truncated": truncated,
	})
}

// markPreexisting 就地为预览记录打「库内已存在」标记（URL/域名/IP/服务唯一键）。
func (s *Server) markPreexisting(records []assetimport.EngineRecord) {
	as := s.assetImportStore()
	if as == nil || len(records) == 0 {
		return
	}
	var urls, domains, ips []string
	for _, r := range records {
		if r.URL != "" {
			urls = append(urls, normalizeURLKey(r.URL))
		}
		if r.Domain != "" {
			domains = append(domains, strings.ToLower(r.Domain))
		}
		if r.IP != "" {
			ips = append(ips, r.IP)
		}
	}
	urlSet, _ := as.ExistingURLs(urls)
	domSet, _ := as.ExistingDomains(domains)
	ipSet, _ := as.ExistingIPs(ips)
	var svcKeys [][4]string
	for _, r := range records {
		if isHTTPRecord(&r) || r.Port == 0 {
			continue
		}
		svcKeys = append(svcKeys, [4]string{strings.ToLower(r.Domain), r.IP, strconv.Itoa(r.Port), serviceNameOf(&r)})
	}
	svcSet, _ := as.ExistingServiceKeys(svcKeys)
	for i := range records {
		r := &records[i]
		if r.URL != "" && urlSet[normalizeURLKey(r.URL)] {
			r.Preexisting = true
			continue
		}
		if r.Domain != "" && domSet[strings.ToLower(r.Domain)] {
			r.Preexisting = true
			continue
		}
		if r.IP != "" && ipSet[r.IP] {
			r.Preexisting = true
			continue
		}
		if !isHTTPRecord(r) && r.Port > 0 && svcSet[[4]string{strings.ToLower(r.Domain), r.IP, strconv.Itoa(r.Port), serviceNameOf(r)}] {
			r.Preexisting = true
		}
	}
}

func isHTTPRecord(r *assetimport.EngineRecord) bool {
	if r.Protocol == "http" || r.Protocol == "https" {
		return true
	}
	return r.StatusCode > 0 || (r.Server != "" && r.URL != "") || (r.Title != "" && r.URL != "")
}

func serviceNameOf(r *assetimport.EngineRecord) string {
	if r.Protocol != "" {
		return r.Protocol
	}
	return "tcp"
}

// normalizeURLKey 与 UpsertHTTPService 的 normalizeURL 同规则（小写 scheme/host，
// 根路径去尾斜杠），保证预览标记与入库唯一键一致。
func normalizeURLKey(raw string) string {
	if raw == "" {
		return ""
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ":80/")
	s = strings.TrimSuffix(s, ":443/")
	s = strings.TrimSuffix(s, "/")
	return s
}

// importFileParse POST /api/asset-imports/file/parse
// multipart(file=…) 或 JSON {engine_format?, container?, content_base64}。
func (s *Server) importFileParse(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var data []byte
	var engineFormat, container string
	r.Body = http.MaxBytesReader(w, r.Body, assetImportParseBodyLimit)
	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		var tooLarge *http.MaxBytesError
		if err := r.ParseMultipartForm(assetImportMaxParse); err != nil {
			if errors.As(err, &tooLarge) {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("请求正文过大(上限 %dMB)", assetImportParseBodyLimit>>20))
				return
			}
			writeErr(w, 400, "multipart 解析失败: "+err.Error())
			return
		}
		file, _, err := r.FormFile("file")
		if err != nil {
			writeErr(w, 400, "缺少 file 字段")
			return
		}
		defer file.Close()
		data, err = io.ReadAll(io.LimitReader(file, assetImportMaxParse+1))
		if err != nil {
			writeErr(w, 400, "文件读取失败: "+err.Error())
			return
		}
		engineFormat = strings.TrimSpace(r.FormValue("engine_format"))
		container = strings.TrimSpace(r.FormValue("container"))
	} else {
		var body struct {
			EngineFormat  string `json:"engine_format"`
			Container     string `json:"container"`
			ContentBase64 string `json:"content_base64"`
		}
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, assetImportParseBodyLimit)).Decode(&body); err != nil {
			var tooLarge *http.MaxBytesError
			if isMaxBytes(err, &tooLarge) {
				writeErr(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("请求正文过大(上限 %dMB)", assetImportParseBodyLimit>>20))
				return
			}
			writeErr(w, 400, "invalid JSON: "+err.Error())
			return
		}
		engineFormat, container = strings.TrimSpace(body.EngineFormat), strings.TrimSpace(body.Container)
		var err error
		data, err = base64.StdEncoding.DecodeString(body.ContentBase64)
		if err != nil {
			writeErr(w, 400, "content_base64 解码失败: "+err.Error())
			return
		}
	}
	if int64(len(data)) > assetImportMaxParse {
		writeErr(w, 400, fmt.Sprintf("文件超过 %dMB 上限", assetImportMaxParse>>20))
		return
	}

	var (
		records   []assetimport.EngineRecord
		format    assetimport.DetectedFormat
		truncated bool
		err       error
	)
	if engineFormat != "" && container != "" {
		format = assetimport.DetectedFormat{Engine: engineFormat, Container: container}
		records, truncated, err = assetimport.ParseFileAs(data, format)
	} else {
		records, format, truncated, err = assetimport.ParseFile(data)
	}
	if err != nil {
		writeJSON(w, 400, map[string]any{"error": err.Error()})
		return
	}
	if len(records) > assetImportPreviewCap {
		records = records[:assetImportPreviewCap]
		truncated = true
	}
	s.markPreexisting(records)
	writeJSON(w, 200, map[string]any{
		"records":         records,
		"detected_format": format,
		"truncated":       truncated,
		"warnings":        []string{},
	})
}

// recordImportCandidates 提取一条记录用于拦截/范围校验的坐标。
func recordImportCandidates(rec *assetimport.EngineRecord) (domains, ips, urls []string) {
	if rec.Domain != "" {
		domains = append(domains, strings.ToLower(strings.TrimSpace(rec.Domain)))
	}
	if rec.RootDomain != "" && rec.RootDomain != rec.Domain {
		domains = append(domains, strings.ToLower(strings.TrimSpace(rec.RootDomain)))
	}
	if rec.IP != "" {
		ips = append(ips, rec.IP)
	}
	if rec.URL != "" {
		urls = append(urls, rec.URL)
	}
	return
}

// importCommit POST /api/asset-imports/import — 预览确认后的批量入库。
func (s *Server) importCommit(w http.ResponseWriter, r *http.Request) {
	pg := s.m.pg
	if pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	as := s.assetImportStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var body struct {
		Records []assetimport.EngineRecord `json:"records"`
		Source  struct {
			Type     string `json:"type"`
			Engine   string `json:"engine"`
			Query    string `json:"query"`
			FileName string `json:"file_name"`
		} `json:"source"`
		TaskID    int64  `json:"task_id"`
		CompanyID *int64 `json:"company_id"`
		BatchKey  string `json:"batch_key"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, assetImportBodyLimit)).Decode(&body); err != nil {
		var tooLarge *http.MaxBytesError
		if isMaxBytes(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "请求正文过大(上限 32MB)")
			return
		}
		writeErr(w, 400, "invalid JSON: "+err.Error())
		return
	}
	if len(body.Records) == 0 {
		writeErr(w, 400, "records 不能为空")
		return
	}
	if len(body.Records) > assetImportMaxBatch {
		writeErr(w, 400, fmt.Sprintf("单批导入上限 %d 条,收到 %d 条", assetImportMaxBatch, len(body.Records)))
		return
	}
	if body.Source.Type == "" {
		body.Source.Type = "engine"
	}
	if body.Source.Type != "engine" && body.Source.Type != "file" {
		writeErr(w, 400, "source.type 只接受 engine|file")
		return
	}
	if body.CompanyID != nil {
		co, err := as.Companies().GetCompany(*body.CompanyID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if co == nil {
			writeErr(w, 400, fmt.Sprintf("目标公司不存在(id=%d)", *body.CompanyID))
			return
		}
	}

	batchKey := strings.TrimSpace(body.BatchKey)
	newBatch := batchKey == ""
	if newBatch {
		name := body.Source.Query
		if body.Source.Type == "file" {
			name = body.Source.FileName
		} else if body.Source.Engine != "" {
			name = strings.ToUpper(body.Source.Engine) + " " + body.Source.Query
		}
		if name == "" {
			name = time.Now().Format("2006-01-02 15:04:05")
		}
		batchKey = fmt.Sprintf("imp_%s_%06d", time.Now().UTC().Format("20060102150405"), rand.Intn(1000000))
		if _, err := as.CreateImportBatch(db.ImportBatch{
			BatchKey: batchKey, Name: name, SourceType: body.Source.Type,
			Engine: body.Source.Engine, Query: body.Source.Query, FileName: body.Source.FileName,
		}); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	} else if _, err := as.GetImportBatch(batchKey); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 400, "未知导入批次: "+batchKey)
		} else {
			writeErr(w, 500, err.Error())
		}
		return
	}

	// 预判 imported/updated：唯一键已存在 → updated
	var urls, domains, ips []string
	for _, rec := range body.Records {
		if rec.URL != "" {
			urls = append(urls, normalizeURLKey(rec.URL))
		}
		if rec.Domain != "" {
			domains = append(domains, strings.ToLower(rec.Domain))
		}
		if rec.IP != "" {
			ips = append(ips, rec.IP)
		}
	}
	urlSet, _ := as.ExistingURLs(urls)
	domSet, _ := as.ExistingDomains(domains)
	ipSet, _ := as.ExistingIPs(ips)
	var svcKeys [][4]string
	for _, rec := range body.Records {
		if isHTTPRecord(&rec) || rec.Port == 0 {
			continue
		}
		svcKeys = append(svcKeys, [4]string{strings.ToLower(rec.Domain), rec.IP, strconv.Itoa(rec.Port), serviceNameOf(&rec)})
	}
	svcSet, _ := as.ExistingServiceKeys(svcKeys)

	var imported, updated, failed int64
	var errs []string
	for start := 0; start < len(body.Records); start += assetImportTxChunk {
		end := start + assetImportTxChunk
		if end > len(body.Records) {
			end = len(body.Records)
		}
		chunk := body.Records[start:end]
		var cImp, cUpd, cFail int64
		var cErrs []string
		txErr := as.RunInTx(func(scoped *db.AssetStore) error {
			for _, rec := range chunk {
				wasExisting := false
				if rec.URL != "" && urlSet[normalizeURLKey(rec.URL)] {
					wasExisting = true
				} else if rec.Domain != "" && domSet[strings.ToLower(rec.Domain)] {
					wasExisting = true
				} else if rec.IP != "" && ipSet[rec.IP] {
					wasExisting = true
				} else if !isHTTPRecord(&rec) && rec.Port > 0 && svcSet[[4]string{strings.ToLower(rec.Domain), rec.IP, strconv.Itoa(rec.Port), serviceNameOf(&rec)}] {
					wasExisting = true
				}
				assetimport.NormalizeRecord(&rec)
				domains, ips, urls := recordImportCandidates(&rec)
				// 拦截规则 + 任务已批准范围闸门：越界/命中拦截的记录不落库。
				if ok, reason, gerr := scoped.CheckAssetCandidatesIntercept(body.TaskID, domains, ips, urls); gerr != nil || !ok {
					cFail++
					if len(cErrs) < 20 {
						if gerr != nil {
							cErrs = append(cErrs, "拦截规则校验失败: "+gerr.Error())
						} else {
							cErrs = append(cErrs, fmt.Sprintf("记录 %s:%d 被拦截: %s", rec.IP, rec.Port, reason))
						}
					}
					continue
				}
				if body.TaskID > 0 {
					var cid int64
					if body.CompanyID != nil {
						cid = *body.CompanyID
					}
					allowed, hasScope, why, serr := scoped.CandidatesInApprovedScope(body.TaskID, domains, ips, urls, cid)
					if serr != nil || (hasScope && !allowed) {
						cFail++
						if len(cErrs) < 20 {
							if serr != nil {
								cErrs = append(cErrs, "范围校验失败: "+serr.Error())
							} else {
								cErrs = append(cErrs, fmt.Sprintf("记录 %s:%d 不在任务已批准范围内: %s", rec.IP, rec.Port, why))
							}
						}
						continue
					}
				}
				writes := assetimport.ExpandRecord(rec, body.TaskID, batchKey, body.Source.Type,
					map[string]any{"engine": rec.Engine, "query": body.Source.Query, "file": body.Source.FileName},
					body.CompanyID)
				if len(writes) == 0 {
					cFail++
					if len(cErrs) < 20 {
						cErrs = append(cErrs, fmt.Sprintf("记录 %s:%d 无有效字段,跳过", rec.IP, rec.Port))
					}
					continue
				}
				sourceDetail := map[string]any{"engine": rec.Engine, "query": body.Source.Query, "file": body.Source.FileName}
				err := scoped.RunInSavepoint(func(recStore *db.AssetStore) error {
					for _, write := range writes {
						id, err := commitAssetWrite(recStore, write)
						if err != nil {
							return err
						}
						if err := recStore.ApplyImportMeta(id, db.AssetImportMeta{
							BatchKey: batchKey, SourceType: body.Source.Type, SourceDetail: sourceDetail,
							CompanyID: body.CompanyID,
							OS:        write.OS, Country: write.Country, City: write.City,
							ASN: write.ASN, Org: write.Org, Banner: write.Banner, Extra: write.Extra,
						}); err != nil {
							return err
						}
					}
					return nil
				})
				if err != nil {
					cFail++
					if len(cErrs) < 20 {
						cErrs = append(cErrs, err.Error())
					}
					continue
				}
				if wasExisting {
					cUpd++
				} else {
					cImp++
				}
			}
			return nil
		})
		if txErr != nil {
			failed += int64(len(chunk))
			if len(errs) < 20 {
				errs = append(errs, txErr.Error())
			}
			continue
		}
		imported += cImp
		updated += cUpd
		failed += cFail
		errs = append(errs, cErrs...)
		if len(errs) > 20 {
			errs = errs[:20]
		}
	}
	var finishErr error
	if newBatch {
		finishErr = as.FinishImportBatch(batchKey, int64(len(body.Records)), imported, updated, failed)
	} else {
		finishErr = as.AddImportBatchCounters(batchKey, int64(len(body.Records)), imported, updated, failed)
	}
	if finishErr != nil {
		writeErr(w, 500, finishErr.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"batch_key": batchKey, "imported": imported, "updated": updated,
		"failed": failed, "errors": errs,
	})
}

// commitAssetWrite 按 Kind 执行对应 upsert。
func commitAssetWrite(as *db.AssetStore, w assetimport.AssetWrite) (int64, error) {
	switch w.Kind {
	case "root_domain":
		return as.UpsertRootDomain(w.RootDomain)
	case "subdomain":
		return as.UpsertSubdomain(w.Subdomain)
	case "http":
		return as.UpsertHTTPService(w.HTTP)
	case "other":
		return as.UpsertOtherService(w.Other)
	case "ip":
		return as.UpsertIP(w.IPReq)
	default:
		return 0, fmt.Errorf("未知写入类型: %s", w.Kind)
	}
}

// importBatches GET /api/asset-imports/batches
func (s *Server) importBatches(w http.ResponseWriter, r *http.Request) {
	as := s.assetImportStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	batches, err := as.ListImportBatches(limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, batches)
}

// importBatchRollback DELETE /api/asset-imports/batches/{batch_key}
func (s *Server) importBatchRollback(w http.ResponseWriter, r *http.Request) {
	as := s.assetImportStore()
	if as == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	batchKey := r.PathValue("batch_key")
	deleted, skipped, err := as.RollbackImportBatch(batchKey)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": deleted, "skipped": skipped})
}

func isMaxBytes(err error, target **http.MaxBytesError) bool {
	var e *http.MaxBytesError
	if errors.As(err, &e) {
		*target = e
		return true
	}
	return false
}
