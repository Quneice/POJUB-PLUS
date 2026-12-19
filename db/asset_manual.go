package db

import (
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

// Manual asset create/update support for the asset-library UI (15a).
// Creates reuse the existing typed upsert pipeline (so host linking, company
// attribution and projections stay consistent); updates are applied to the
// chosen asset id while refusing natural-key collisions with a clear message.

// ErrAssetNotFound is returned when a manual update targets a missing asset.
var ErrAssetNotFound = errors.New("资产不存在")

// ErrAssetInvalid marks user-supplied asset fields that failed validation.
type ErrAssetInvalid struct {
	Msg string
}

func (e *ErrAssetInvalid) Error() string { return e.Msg }

func assetInvalidf(format string, args ...any) error {
	return &ErrAssetInvalid{Msg: fmt.Sprintf(format, args...)}
}

// AssetConflictError reports that a natural key already belongs to another
// asset row (for example the same root domain or the same URL+method).
type AssetConflictError struct {
	ExistingID int64
	Message    string
}

func (e *AssetConflictError) Error() string { return e.Message }

// ManualAssetInput is the shared payload for manual create and update.
type ManualAssetInput struct {
	Type      string
	CompanyID *int64 // create: nil/0 auto scope; update: nil keep, 0 re-resolve scope, >0 explicit
	// common enrichment fields
	OS      string
	Country string
	City    string
	ASN     string
	Org     string
	Banner  string
	// root_domain / subdomain
	Domain      string
	ICP         string
	RecordType  string
	RecordValue []string
	// ip
	IP string
	// app
	AppName     string
	BundleID    string
	Category    string
	Description string
	AppICP      string
	// service
	URL           string
	ServiceType   string // http | other
	ServiceName   string
	Port          int
	PageTitle     string
	StatusCode    *int
	ContentLength *int64
	Technologies  []string
	FaviconMMH3   string
	// endpoint
	Method string
}

func manifestNullableText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func manifestCleanStringList(items []string) []string {
	out := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		v := strings.TrimSpace(item)
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func manifestCleanRecordValues(items []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, item := range items {
		for _, part := range strings.FieldsFunc(item, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
			v := strings.TrimSpace(part)
			if v == "" || seen[v] {
				continue
			}
			seen[v] = true
			out = append(out, v)
		}
	}
	return out
}

func subdomainIP(recordType string, values []string) string {
	if recordType != "A" && recordType != "AAAA" {
		return ""
	}
	for _, v := range values {
		if net.ParseIP(v) != nil {
			return v
		}
	}
	return ""
}

func normalizeHTTPURL(raw string, label string) (string, string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", assetInvalidf("%s 不能为空", label)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", "", assetInvalidf("%s 格式无效，需要包含协议和主机（例如 https://example.com/path）", label)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", "", assetInvalidf("%s 只支持 http/https 地址", label)
	}
	return normalizeURL(raw), scheme, nil
}

// normalizeManualAssetInput trims/validates fields according to in.Type.
// existingServiceType is non-empty only for updates, where the service subtype
// (http/other) is fixed.
func normalizeManualAssetInput(in *ManualAssetInput, existingServiceType string) error {
	in.Type = strings.ToLower(strings.TrimSpace(in.Type))
	switch in.Type {
	case "root_domain", "subdomain", "ip", "app", "service", "endpoint":
	default:
		return assetInvalidf("不支持的资产类型：%q", in.Type)
	}
	in.OS = strings.TrimSpace(in.OS)
	in.Country = strings.TrimSpace(in.Country)
	in.City = strings.TrimSpace(in.City)
	in.ASN = strings.TrimSpace(in.ASN)
	in.Org = strings.TrimSpace(in.Org)
	in.Banner = strings.TrimSpace(in.Banner)

	switch in.Type {
	case "root_domain":
		in.Domain = DomainKey(in.Domain)
		if in.Domain == "" {
			return assetInvalidf("域名不能为空")
		}
		if net.ParseIP(in.Domain) != nil {
			return assetInvalidf("根域名不能是 IP 地址")
		}
		in.ICP = strings.TrimSpace(in.ICP)
	case "subdomain":
		in.Domain = DomainKey(in.Domain)
		if in.Domain == "" {
			return assetInvalidf("域名不能为空")
		}
		in.RecordType = strings.ToUpper(strings.TrimSpace(in.RecordType))
		if len(in.RecordType) > 32 {
			return assetInvalidf("记录类型过长")
		}
		in.RecordValue = manifestCleanRecordValues(in.RecordValue)
		if in.RecordType == "A" || in.RecordType == "AAAA" {
			for _, v := range in.RecordValue {
				if net.ParseIP(v) == nil {
					return assetInvalidf("%s 记录值必须是 IP 地址：%q", in.RecordType, v)
				}
			}
		}
		in.ICP = strings.TrimSpace(in.ICP)
	case "ip":
		in.IP = strings.TrimSpace(in.IP)
		if in.IP == "" {
			return assetInvalidf("IP 地址不能为空")
		}
		if err := ValidateAssetIP(in.IP); err != nil {
			return assetInvalidf("%s", err.Error())
		}
	case "app":
		in.AppName = strings.TrimSpace(in.AppName)
		if in.AppName == "" {
			return assetInvalidf("应用名称不能为空")
		}
		in.BundleID = strings.TrimSpace(in.BundleID)
		in.Category = strings.TrimSpace(in.Category)
		in.Description = strings.TrimSpace(in.Description)
		in.AppICP = strings.TrimSpace(in.AppICP)
	case "service":
		st := strings.ToLower(strings.TrimSpace(in.ServiceType))
		if existingServiceType != "" {
			if st != "" && st != existingServiceType {
				return assetInvalidf("服务子类型不可修改")
			}
			st = existingServiceType
		}
		if st == "" {
			if strings.TrimSpace(in.URL) != "" {
				st = "http"
			} else {
				st = "other"
			}
		}
		if st != "http" && st != "other" {
			return assetInvalidf("服务子类型只支持 http 或 other")
		}
		in.ServiceType = st
		if st == "http" {
			norm, _, err := normalizeHTTPURL(in.URL, "URL")
			if err != nil {
				return err
			}
			in.URL = norm
			in.IP = strings.TrimSpace(in.IP)
			if err := ValidateAssetIP(in.IP); err != nil {
				return assetInvalidf("%s", err.Error())
			}
			if in.StatusCode != nil && (*in.StatusCode < 100 || *in.StatusCode > 599) {
				return assetInvalidf("状态码需在 100-599 之间")
			}
			if in.ContentLength != nil && *in.ContentLength < 0 {
				return assetInvalidf("响应长度不能为负数")
			}
			in.PageTitle = strings.TrimSpace(in.PageTitle)
			in.FaviconMMH3 = strings.TrimSpace(in.FaviconMMH3)
			in.Technologies = manifestCleanStringList(in.Technologies)
		} else {
			in.Domain = DomainKey(in.Domain)
			in.IP = strings.TrimSpace(in.IP)
			if err := ValidateAssetIP(in.IP); err != nil {
				return assetInvalidf("%s", err.Error())
			}
			if in.Domain == "" && in.IP == "" {
				return assetInvalidf("域名和 IP 至少填写一项")
			}
			if in.Port < 1 || in.Port > 65535 {
				return assetInvalidf("端口需在 1-65535 之间")
			}
			in.ServiceName = strings.ToLower(strings.TrimSpace(in.ServiceName))
			if in.ServiceName == "" {
				return assetInvalidf("服务名称不能为空")
			}
		}
	case "endpoint":
		norm, _, err := normalizeHTTPURL(in.URL, "URL")
		if err != nil {
			return err
		}
		in.URL = norm
		in.Method = strings.ToUpper(strings.TrimSpace(in.Method))
		if in.Method == "" {
			return assetInvalidf("请求方法不能为空")
		}
		for _, r := range in.Method {
			if (r < 'A' || r > 'Z') && r != '-' {
				return assetInvalidf("请求方法格式无效：%q", in.Method)
			}
		}
		in.IP = strings.TrimSpace(in.IP)
		if err := ValidateAssetIP(in.IP); err != nil {
			return assetInvalidf("%s", err.Error())
		}
	}
	return nil
}

func serviceHostRoot(in ManualAssetInput) (domain, root string) {
	domain, _, _ = parseURL(in.URL)
	if domain == "" {
		return "", ""
	}
	root, _ = RootDomain(domain)
	if root == "" {
		root = domain
	}
	return domain, root
}

func manualCompanyLookup(in ManualAssetInput) (rootDomain, ipStr, icp string) {
	switch in.Type {
	case "root_domain":
		return in.Domain, "", in.ICP
	case "subdomain":
		root, _ := RootDomain(in.Domain)
		if root == "" {
			root = in.Domain
		}
		return root, subdomainIP(in.RecordType, in.RecordValue), in.ICP
	case "ip":
		return "", in.IP, ""
	case "app":
		return "", "", in.AppICP
	case "service":
		if in.ServiceType == "http" {
			_, root := serviceHostRoot(in)
			return root, in.IP, ""
		}
		root := ""
		if in.Domain != "" {
			root, _ = RootDomain(in.Domain)
			if root == "" {
				root = in.Domain
			}
		}
		return root, in.IP, ""
	case "endpoint":
		domain, _, _ := parseURL(in.URL)
		root, _ := RootDomain(domain)
		if root == "" {
			root = domain
		}
		return root, in.IP, ""
	}
	return "", "", ""
}

func resolveManualAutoCompany(sc *AssetStore, in ManualAssetInput) (*int64, error) {
	root, ip, icp := manualCompanyLookup(in)
	if in.Type == "subdomain" {
		cid, err := sc.resolveCompanyWithICP(root, "", icp)
		if err != nil || cid != nil {
			return cid, err
		}
		if ip != "" {
			return sc.resolveCompanyWithICP("", ip, "")
		}
		return nil, nil
	}
	return sc.resolveCompanyWithICP(root, ip, icp)
}

func conflictErr(existingID int64, what string) error {
	msg := fmt.Sprintf("已存在相同%s（资产 #%d）", what, existingID)
	if existingID <= 0 {
		msg = fmt.Sprintf("已存在相同%s", what)
	}
	return &AssetConflictError{ExistingID: existingID, Message: msg}
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// checkManualAssetConflictTx returns an AssetConflictError when another asset
// owns the natural key described by in. excludeID is the row being updated
// (0 for create).
func (sc *AssetStore) checkManualAssetConflictTx(excludeID int64, in ManualAssetInput) error {
	var (
		id  int64
		err error
	)
	switch in.Type {
	case "root_domain":
		err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='root_domain' AND domain=$1 AND id<>$2 LIMIT 1`, in.Domain, excludeID).Scan(&id)
		if err == nil {
			return conflictErr(id, "根域名资产")
		}
	case "subdomain":
		err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2 AND id<>$3 LIMIT 1`, in.Domain, in.RecordType, excludeID).Scan(&id)
		if err == nil {
			return conflictErr(id, "子域名资产")
		}
	case "ip":
		err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='ip' AND ip=$1 AND id<>$2 LIMIT 1`, in.IP, excludeID).Scan(&id)
		if err == nil {
			return conflictErr(id, "IP 资产")
		}
	case "app":
		if in.BundleID != "" {
			err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='app' AND bundle_id=$1 AND id<>$2 LIMIT 1`, in.BundleID, excludeID).Scan(&id)
		} else {
			err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1 AND id<>$2 LIMIT 1`, in.AppName, excludeID).Scan(&id)
		}
		if err == nil {
			return conflictErr(id, "应用资产")
		}
	case "service":
		if in.ServiceType == "http" {
			err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1 AND id<>$2 LIMIT 1`, in.URL, excludeID).Scan(&id)
			if err == nil {
				return conflictErr(id, "HTTP 服务资产")
			}
		} else {
			err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4 AND id<>$5 LIMIT 1`,
				in.Domain, in.IP, in.Port, in.ServiceName, excludeID).Scan(&id)
			if err == nil {
				return conflictErr(id, "同主机端口服务资产")
			}
		}
	case "endpoint":
		err = sc.tx.QueryRow(`SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2 AND id<>$3 LIMIT 1`, in.URL, in.Method, excludeID).Scan(&id)
		if err == nil {
			return conflictErr(id, "接口资产")
		}
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return nil
}

func (sc *AssetStore) ensureManualCompanyTx(companyID int64) error {
	if companyID <= 0 {
		return assetInvalidf("所属公司不存在")
	}
	var one int
	err := sc.tx.QueryRow(`SELECT 1 FROM companies WHERE id=$1`, companyID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return assetInvalidf("所属公司不存在")
	}
	return err
}

// applyManualMetaTx writes enrichment/source/company columns that the shared
// upsert structs do not carry.
func (sc *AssetStore) applyManualMetaTx(id int64, in ManualAssetInput, explicitCompany *int64) error {
	set := []string{
		"os = COALESCE(NULLIF($2,''), os)",
		"country = COALESCE(NULLIF($3,''), country)",
		"city = COALESCE(NULLIF($4,''), city)",
		"asn = COALESCE(NULLIF($5,''), asn)",
		"org = COALESCE(NULLIF($6,''), org)",
		"banner = COALESCE(NULLIF($7,''), banner)",
		"source_type = CASE WHEN source_type = '' THEN 'manual' ELSE source_type END",
	}
	args := []any{id, in.OS, in.Country, in.City, in.ASN, in.Org, in.Banner}
	if explicitCompany != nil {
		set = append(set, "company_id = $8", "company_source = 'explicit'")
		args = append(args, *explicitCompany)
	}
	_, err := sc.tx.Exec(`UPDATE assets SET `+strings.Join(set, ", ")+` WHERE id = $1`, args...)
	return err
}

// CreateManualAsset inserts a manually registered asset through the existing
// typed upsert pipeline (source_type=manual) and returns its id.
func (s *AssetStore) CreateManualAsset(in ManualAssetInput) (int64, error) {
	if err := normalizeManualAssetInput(&in, ""); err != nil {
		return 0, err
	}
	var id int64
	err := s.RunInTx(func(sc *AssetStore) error {
		if err := sc.checkManualAssetConflictTx(0, in); err != nil {
			return err
		}
		var explicitCompany *int64
		if in.CompanyID != nil && *in.CompanyID < 0 {
			return assetInvalidf("company_id 非法")
		}
		if in.CompanyID != nil && *in.CompanyID > 0 {
			if err := sc.ensureManualCompanyTx(*in.CompanyID); err != nil {
				return err
			}
			v := *in.CompanyID
			explicitCompany = &v
		}
		var err error
		switch in.Type {
		case "root_domain":
			id, err = sc.UpsertRootDomain(UpsertRootDomainReq{Domain: in.Domain, ICP: in.ICP})
		case "subdomain":
			id, err = sc.UpsertSubdomain(UpsertSubdomainReq{Domain: in.Domain, RecordType: in.RecordType, RecordValue: in.RecordValue, ICP: in.ICP})
		case "ip":
			id, err = sc.UpsertIP(UpsertIPReq{IP: in.IP})
		case "app":
			id, err = sc.UpsertApp(UpsertAppReq{Name: in.AppName, BundleID: in.BundleID, Category: in.Category, Description: in.Description, ICP: in.AppICP, CompanyID: explicitCompany})
		case "service":
			if in.ServiceType == "http" {
				id, err = sc.UpsertHTTPService(UpsertHTTPServiceReq{
					URL: in.URL, Technologies: in.Technologies, StatusCode: in.StatusCode, ContentLength: in.ContentLength,
					PageTitle: in.PageTitle, FaviconMMH3: in.FaviconMMH3, IP: in.IP,
				})
			} else {
				id, err = sc.UpsertOtherService(UpsertOtherServiceReq{
					Domain: in.Domain, IP: in.IP, Port: in.Port, ServiceName: in.ServiceName,
				})
			}
		case "endpoint":
			id, err = sc.UpsertEndpoint(UpsertEndpointReq{URL: in.URL, Method: in.Method, IP: in.IP})
		}
		if err != nil {
			return err
		}
		return sc.applyManualMetaTx(id, in, explicitCompany)
	})
	if err != nil {
		if isUniqueViolation(err) {
			return 0, &AssetConflictError{Message: "已存在相同唯一标识的资产"}
		}
		return 0, err
	}
	return id, nil
}

// UpdateManualAsset edits the identity/structured fields of an existing asset
// by id. Type (and service subtype) cannot be changed. Empty optional values
// clear the corresponding column.
func (s *AssetStore) UpdateManualAsset(id int64, in ManualAssetInput) error {
	if id <= 0 {
		return ErrAssetNotFound
	}
	return s.RunInTx(func(sc *AssetStore) error {
		var existingType, existingServiceType string
		err := sc.tx.QueryRow(`SELECT type, COALESCE(service_type,'') FROM assets WHERE id=$1`, id).Scan(&existingType, &existingServiceType)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrAssetNotFound
		}
		if err != nil {
			return err
		}
		typ := strings.ToLower(strings.TrimSpace(in.Type))
		if typ != "" && typ != existingType {
			return assetInvalidf("资产类型不可修改")
		}
		in.Type = existingType
		if err := normalizeManualAssetInput(&in, existingServiceType); err != nil {
			return err
		}
		if err := sc.checkManualAssetConflictTx(id, in); err != nil {
			return err
		}

		set := []string{
			"os = $%d", "country = $%d", "city = $%d", "asn = $%d", "org = $%d", "banner = $%d",
		}
		args := []any{
			manifestNullableText(in.OS), manifestNullableText(in.Country), manifestNullableText(in.City),
			manifestNullableText(in.ASN), manifestNullableText(in.Org), manifestNullableText(in.Banner),
		}
		// Rewrite the placeholder numbers in order.
		for i := range set {
			set[i] = fmt.Sprintf(set[i], i+1)
		}
		add := func(col string, val any) {
			args = append(args, val)
			set = append(set, fmt.Sprintf("%s = $%d", col, len(args)))
		}

		if in.CompanyID != nil {
			cid := *in.CompanyID
			if cid < 0 {
				return assetInvalidf("company_id 非法")
			}
			var companyID *int64
			source := "scope"
			if cid > 0 {
				if err := sc.ensureManualCompanyTx(cid); err != nil {
					return err
				}
				v := cid
				companyID = &v
				source = "explicit"
			} else {
				companyID, err = resolveManualAutoCompany(sc, in)
				if err != nil {
					return err
				}
			}
			add("company_id", companyID)
			add("company_source", source)
		}

		switch in.Type {
		case "root_domain":
			add("domain", in.Domain)
			add("root_domain", in.Domain)
			add("icp", manifestNullableText(in.ICP))
		case "subdomain":
			root, _ := RootDomain(in.Domain)
			if root == "" {
				root = in.Domain
			}
			ipStr := subdomainIP(in.RecordType, in.RecordValue)
			cseg := calcCSegment(ipStr)
			add("domain", in.Domain)
			add("root_domain", root)
			add("record_type", manifestNullableText(in.RecordType))
			add("record_value", marshalStringArray(in.RecordValue))
			add("ip", manifestNullableText(ipStr))
			add("c_segment", manifestNullableText(cseg))
			add("icp", manifestNullableText(in.ICP))
		case "ip":
			cseg := calcCSegment(in.IP)
			add("ip", in.IP)
			add("c_segment", manifestNullableText(cseg))
		case "app":
			add("app_name", in.AppName)
			add("bundle_id", manifestNullableText(in.BundleID))
			add("category", manifestNullableText(in.Category))
			add("app_description", manifestNullableText(in.Description))
			add("app_icp", manifestNullableText(in.AppICP))
		case "service":
			add("service_type", in.ServiceType)
			if in.ServiceType == "http" {
				domain, root := serviceHostRoot(in)
				_, port, serviceName := parseURL(in.URL)
				cseg := calcCSegment(in.IP)
				add("url", in.URL)
				add("domain", manifestNullableText(domain))
				add("root_domain", manifestNullableText(root))
				add("port", nullableInt(port))
				add("service_name", manifestNullableText(serviceName))
				add("ip", manifestNullableText(in.IP))
				add("c_segment", manifestNullableText(cseg))
				add("page_title", manifestNullableText(in.PageTitle))
				add("status_code", in.StatusCode)
				add("content_length", in.ContentLength)
				add("technologies", marshalStringArray(in.Technologies))
				add("favicon_mmh3", manifestNullableText(in.FaviconMMH3))
			} else {
				root := ""
				if in.Domain != "" {
					root, _ = RootDomain(in.Domain)
					if root == "" {
						root = in.Domain
					}
				}
				cseg := calcCSegment(in.IP)
				add("domain", manifestNullableText(in.Domain))
				add("root_domain", manifestNullableText(root))
				add("ip", manifestNullableText(in.IP))
				add("port", in.Port)
				add("service_name", in.ServiceName)
				add("c_segment", manifestNullableText(cseg))
			}
		case "endpoint":
			domain, port, _ := parseURL(in.URL)
			root, _ := RootDomain(domain)
			if root == "" {
				root = domain
			}
			cseg := calcCSegment(in.IP)
			add("url", in.URL)
			add("method", in.Method)
			add("domain", manifestNullableText(domain))
			add("root_domain", manifestNullableText(root))
			add("ip", manifestNullableText(in.IP))
			add("port", nullableInt(port))
			add("c_segment", manifestNullableText(cseg))
		default:
			return assetInvalidf("不支持的资产类型：%q", in.Type)
		}
		args = append(args, id)
		_, err = sc.tx.Exec(`UPDATE assets SET `+strings.Join(set, ", ")+fmt.Sprintf(" WHERE id = $%d", len(args)), args...)
		if err != nil {
			if isUniqueViolation(err) {
				return &AssetConflictError{Message: "保存失败：存在相同唯一标识的资产"}
			}
			return err
		}
		return nil
	})
}

// AssetAnnotation is the manually-editable annotation patch (PATCH /assets/{id}).
type AssetAnnotation struct {
	Note        *string   `json:"note,omitempty"`
	Tags        *[]string `json:"tags,omitempty"`
	Importance  *string   `json:"importance,omitempty"`
	AssetStatus *string   `json:"asset_status,omitempty"`
}

// UpdateAssetAnnotation updates only human-annotation fields. Annotation is
// also the rollback guard for imported assets (see RollbackImportBatch).
func (s *AssetStore) UpdateAssetAnnotation(id int64, ann AssetAnnotation) error {
	if id <= 0 {
		return ErrAssetNotFound
	}
	sets := []string{}
	args := []any{}
	add := func(col string, val any) {
		args = append(args, val)
		sets = append(sets, fmt.Sprintf("%s = $%d", col, len(args)))
	}
	if ann.Note != nil {
		note := strings.TrimSpace(*ann.Note)
		if utf8.RuneCountInString(note) > 4096 {
			return fmt.Errorf("备注最长 4096 个字符")
		}
		add("note", note)
	}
	if ann.Tags != nil {
		tags := manifestCleanStringList(*ann.Tags)
		if len(tags) > 50 {
			return fmt.Errorf("标签最多 50 个")
		}
		for _, t := range tags {
			if utf8.RuneCountInString(t) > 64 {
				return fmt.Errorf("单个标签最长 64 个字符")
			}
		}
		add("tags", marshalStringArray(tags))
	}
	if ann.Importance != nil {
		v := strings.TrimSpace(*ann.Importance)
		if utf8.RuneCountInString(v) > 32 {
			return fmt.Errorf("importance 最长 32 个字符")
		}
		add("importance", v)
	}
	if ann.AssetStatus != nil {
		v := strings.ToLower(strings.TrimSpace(*ann.AssetStatus))
		switch v {
		case "", "alive", "offline", "unknown", "online":
		default:
			return fmt.Errorf("asset_status 只接受 alive|offline|unknown")
		}
		add("asset_status", v)
	}
	if len(sets) == 0 {
		return fmt.Errorf("至少提供一个可更新字段")
	}
	args = append(args, id)
	res, err := s.db.Exec(`UPDATE assets SET `+strings.Join(sets, ", ")+fmt.Sprintf(" WHERE id = $%d", len(args)), args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrAssetNotFound
	}
	return nil
}
