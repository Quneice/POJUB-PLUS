// Package intel 从文本中保守提取敏感信息（密钥、PII、公司名等）。
// 纯函数、无网络，供 sidecar 工具与服务端流量扫描共用。
package intel

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// 固定分类。前端与 DB 校验共用这些值。
const (
	TypeAPIKey      = "api_key"
	TypeCloudKey    = "cloud_key"
	TypeDBURI       = "db_uri"
	TypeAccount     = "account"
	TypePhone       = "phone"
	TypeEmail       = "email"
	TypeIDCard      = "id_card"
	TypeBankCard    = "bank_card"
	TypeUserRecord  = "user_record"
	TypePerson      = "person"
	TypeCompany     = "company"
	TypeSensitive   = "sensitive_data"
	TypeCredential  = "credential"
	TypeLead        = "lead"
	TypeOther       = "other"
	maxFindings     = 100
	maxValueRunes   = 256
	maxScanBytes    = 2 << 20
	contextPadBytes = 60
)

// Types 返回可供 UI/AI 选择的分类（含兼容旧情报镜像的类型）。
func Types() []string {
	return []string{
		TypeAPIKey, TypeCloudKey, TypeDBURI, TypeAccount, TypePhone, TypeEmail,
		TypeIDCard, TypeBankCard, TypeUserRecord, TypePerson, TypeCompany,
		TypeSensitive, TypeCredential, TypeLead, TypeOther,
	}
}

var typeAliases = map[string]string{
	"apikey":       TypeAPIKey,
	"api-key":      TypeAPIKey,
	"accesskey":    TypeCloudKey,
	"cloudkey":     TypeCloudKey,
	"oss_key":      TypeCloudKey,
	"osskey":       TypeCloudKey,
	"database":     TypeDBURI,
	"db_uri":       TypeDBURI,
	"dburl":        TypeDBURI,
	"connection":   TypeDBURI,
	"phone_number": TypePhone,
	"mobile":       TypePhone,
	"telephone":    TypePhone,
	"mail":         TypeEmail,
	"idcard":       TypeIDCard,
	"id_number":    TypeIDCard,
	"bankcard":     TypeBankCard,
	"company_info": TypeCompany,
	"organization": TypeCompany,
	"org":          TypeCompany,
	"person_name":  TypePerson,
	"name":         TypePerson,
	"user_records": TypeUserRecord,
	"user_data":    TypeUserRecord,
	"users":        TypeUserRecord,
	"account_info": TypeAccount,
	"username":     TypeAccount,
	"sensitive":    TypeSensitive,
}

// NormalizeType 把外部输入归一为固定分类；未知值落到 other。
func NormalizeType(raw string) string {
	t := strings.ToLower(strings.TrimSpace(raw))
	t = strings.ReplaceAll(t, "-", "_")
	t = strings.ReplaceAll(t, " ", "_")
	if t == "" {
		return TypeOther
	}
	if typeAliases[t] != "" {
		t = typeAliases[t]
	}
	for _, known := range Types() {
		if t == known {
			return t
		}
	}
	// camelCase / 复合写法再尝试一次：apiKey -> apikey 已在 alias 中。
	compact := strings.ReplaceAll(t, "_", "")
	if typeAliases[compact] != "" {
		return typeAliases[compact]
	}
	return TypeOther
}

// ValidType 报告归一后是否为已知分类（NormalizeType 的语义下恒真，保留给调用方
// 区分「原值本来就是合法分类」）。
func ValidType(raw string) bool {
	t := strings.ToLower(strings.TrimSpace(raw))
	if t == "" {
		return false
	}
	if typeAliases[t] != "" {
		return true
	}
	for _, known := range Types() {
		if t == known {
			return true
		}
	}
	return false
}

// NormalizeValue 生成去重键：邮箱小写、号码去掉分隔符、身份证大写。
func NormalizeValue(typ, value string) string {
	v := strings.TrimSpace(value)
	v = strings.Trim(v, `"'`)
	switch typ {
	case TypeEmail:
		return strings.ToLower(v)
	case TypePhone, TypeBankCard:
		return stripSeparators(v)
	case TypeIDCard:
		return strings.ToUpper(stripSeparators(v))
	case TypeAPIKey, TypeCloudKey, TypeDBURI:
		// 去掉紧跟其后的标点（JSON/代码里的 , ; ) 等），保留键内部的符号。
		return strings.TrimRight(v, ".,;:)]}")
	default:
		return v
	}
}

// Sensitivity 给自动提取项一个默认敏感级。
func Sensitivity(typ string) string {
	switch typ {
	case TypeAPIKey, TypeCloudKey, TypeDBURI, TypeIDCard, TypeBankCard, TypeCredential:
		return "high"
	case TypePhone, TypeEmail, TypeUserRecord, TypeAccount, TypePerson:
		return "medium"
	default:
		return "low"
	}
}

// Finding 是一条提取结果。SourceURL 由调用方按来源补充。
type Finding struct {
	Type      string `json:"type"`
	Value     string `json:"value"`
	Context   string `json:"context,omitempty"`
	SourceURL string `json:"source_url,omitempty"`
}

type rule struct {
	typ         string
	re          *regexp.Regexp
	group       int
	validate    func(string) bool
	validateCtx func(value, context string) bool
	transform   func(string) string
	maxRunes    int
}

var rules = []rule{
	{typ: TypeCloudKey, re: regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)},
	{typ: TypeCloudKey, re: regexp.MustCompile(`\bLTAI[0-9A-Za-z]{10,24}\b`)},
	{typ: TypeCloudKey, re: regexp.MustCompile(`\bAKID[0-9A-Za-z]{13,40}\b`)},
	{typ: TypeCloudKey, re: regexp.MustCompile(`(?i)(DefaultEndpointsProtocol=[^"'\s]+;AccountName=[^"'\s]+;AccountKey=[A-Za-z0-9+/=]{40,}[^"'\s]*|AccountKey=[A-Za-z0-9+/=]{40,})`), group: 1},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{22,}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z-]{10,}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b`)},
	{typ: TypeAPIKey, re: regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`), maxRunes: 4096},
	{typ: TypeAPIKey, re: regexp.MustCompile(`(?i)(?:api[_-]?key|apikey|app[_-]?key|secret[_-]?key|client[_-]?secret|app[_-]?secret|aws[_-]?secret[_-]?access[_-]?key|access[_-]?key(?:[_-]?(?:id|secret|token))?|secret[_-]?access[_-]?key|secretid|secretkey|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|private[_-]?key|token|secret)['"]?\s*[:=]\s*["']?([A-Za-z0-9_\-./+=]{16,128})`), group: 1},
	{typ: TypeCredential, re: regexp.MustCompile(`(?i)(?:password|passwd|pwd|passcode|pass|密码|口令)['"]?\s*[:=]\s*["']?([^\s"'<>,;&]{4,128})`), group: 1, validate: validCredentialValue},
	{typ: TypeCredential, re: regexp.MustCompile(`(?i)\bauthorization\s*:\s*basic\s+([A-Za-z0-9+/]{8,}={0,2})`), group: 1, transform: basicAuthCredential},
	{typ: TypeCredential, re: regexp.MustCompile(`(?i)\b((?:phpsessid|jsessionid|asp\.net_sessionid|connect\.sid|sessionid|session_id|rememberme|_session_id|sid|auth_token)=[A-Za-z0-9%._\-+/=]{8,})`), group: 1},
	{typ: TypeAPIKey, re: regexp.MustCompile(`(?i)\bbearer\s+([A-Za-z0-9_\-./+=]{20,})`), group: 1},
	{typ: TypeAPIKey, re: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b`), validate: validJWT},
	{typ: TypeDBURI, re: regexp.MustCompile(`(?i)\b(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|mssql|oracle|clickhouse|amqp|rabbitmq)://[^\s"'<>\\]{6,}`)},
	{typ: TypeDBURI, re: regexp.MustCompile(`(?i)\bjdbc:(?:mysql|postgresql|oracle|sqlserver|mariadb)://[^\s"'<>\\]{6,}`)},
	{typ: TypePhone, re: regexp.MustCompile(`\b(1[3-9][0-9]{9})\b`), group: 1},
	{typ: TypeEmail, re: regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}\b`), validate: validEmail},
	{typ: TypeIDCard, re: regexp.MustCompile(`\b[1-9][0-9]{5}(?:18|19|20)[0-9]{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12][0-9]|3[01])[0-9]{3}[0-9Xx]\b`), validate: validIDCard},
	{typ: TypeBankCard, re: regexp.MustCompile(`\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9]{2})[0-9]{12}|62[0-9]{14,17})\b`), validate: validBankCard, validateCtx: bankCardContextOK},
	{typ: TypeCompany, re: regexp.MustCompile(`(?:^|[^\p{Han}A-Za-z0-9])([\p{Han}]{2,20}(?:股份有限公司|集团有限公司|有限责任公司|有限公司))`), group: 1, validate: validCompanyName},
}

var noiseFragments = []string{
	"example", "your_", "your-", "changeme", "change_me", "placeholder",
	"xxxx", "****", "{{", "}}", "${", "undefined", "null", "dummy", "sample",
	"test_key", "testkey", "fake", "redacted", "<", ">",
}

var blockedEmailTLD = map[string]bool{
	"png": true, "jpg": true, "jpeg": true, "gif": true, "svg": true, "webp": true,
	"css": true, "js": true, "json": true, "woff": true, "ttf": true, "ico": true,
	"mp4": true, "webm": true,
}

// Scan 提取一段文本中的敏感信息。结果按 (type, normalized value) 去重。
// 除原文外还会扫描 HTML 实体解码与 JS \xHH/\uHHHH 反转义后的文本（与原文不同才加）。
func Scan(text string) []Finding {
	if text == "" {
		return nil
	}
	if len(text) > maxScanBytes {
		text = text[:maxScanBytes]
	}
	seen := map[string]bool{}
	keySeen := map[string]bool{} // 同一密钥值只保留一次（cloud_key 规则在前，优先于 api_key）
	out := make([]Finding, 0, 8)
	for _, variant := range scanVariants(text) {
		for _, r := range rules {
			for _, m := range r.re.FindAllStringSubmatchIndex(variant, -1) {
				start, end := m[0], m[1]
				if r.group > 0 {
					if 2*r.group+1 >= len(m) || m[2*r.group] < 0 {
						continue
					}
					start, end = m[2*r.group], m[2*r.group+1]
				}
				if start < 0 || end <= start || end > len(variant) {
					continue
				}
				raw := variant[start:end]
				if r.transform != nil {
					raw = r.transform(raw)
					if raw == "" {
						continue
					}
				}
				value := strings.Trim(strings.TrimSpace(raw), `"'`)
				if r.typ == TypeAPIKey || r.typ == TypeCloudKey || r.typ == TypeDBURI || r.typ == TypeCredential {
					value = strings.TrimRight(value, ".,;:)]}")
				}
				if r.typ == TypeCompany {
					value = cleanCompanyName(value)
				}
				limit := maxValueRunes
				if r.maxRunes > 0 {
					limit = r.maxRunes
				}
				if value == "" || utf8.RuneCountInString(value) > limit {
					continue
				}
				if r.validate != nil && !r.validate(value) {
					continue
				}
				ctx := contextAround(variant, start, end)
				if r.validateCtx != nil && !r.validateCtx(value, ctx) {
					continue
				}
				norm := NormalizeValue(r.typ, value)
				if noisy(norm) {
					continue
				}
				key := r.typ + "\x00" + norm
				if seen[key] {
					continue
				}
				if r.typ == TypeAPIKey || r.typ == TypeCloudKey {
					if keySeen[norm] {
						continue
					}
					keySeen[norm] = true
				}
				seen[key] = true
				out = append(out, Finding{
					Type:    r.typ,
					Value:   value,
					Context: ctx,
				})
				if len(out) >= maxFindings {
					return out
				}
			}
		}
	}
	return out
}

var jsEscapeRe = regexp.MustCompile(`\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})`)

func scanVariants(text string) []string {
	out := []string{text}
	add := func(v string) {
		if v == "" || v == text {
			return
		}
		for _, prev := range out {
			if prev == v {
				return
			}
		}
		out = append(out, v)
	}
	htmlDecoded := text
	if strings.Contains(text, "&") {
		htmlDecoded = html.UnescapeString(text)
		add(htmlDecoded)
	}
	if strings.Contains(text, `\u`) || strings.Contains(text, `\x`) {
		add(unescapeJS(text))
		if htmlDecoded != text {
			add(unescapeJS(htmlDecoded))
		}
	}
	return out
}

func unescapeJS(s string) string {
	return jsEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 32)
		if err != nil || n < 0x20 || n > 0x10FFFF {
			return m
		}
		return string(rune(n))
	})
}

var credentialPlaceholders = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "pass": true, "passcode": true,
	"secret": true, "token": true, "string": true, "number": true, "boolean": true,
	"true": true, "false": true, "null": true, "undefined": true, "required": true,
}

func validCredentialValue(v string) bool {
	s := strings.TrimSpace(v)
	s = strings.TrimRight(s, ".,;:)]}")
	if s == "" {
		return false
	}
	if strings.ContainsAny(s[:1], "/$%{<.") {
		return false
	}
	return !credentialPlaceholders[strings.ToLower(s)]
}

func basicAuthCredential(raw string) string {
	decoded, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(raw)
		if err != nil {
			return ""
		}
	}
	s := string(decoded)
	colon := strings.IndexByte(s, ':')
	if colon <= 0 || colon == len(s)-1 || utf8.RuneCountInString(s) > maxValueRunes {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r > 0x7e {
			return ""
		}
	}
	return s
}

var bankCardContextKeywords = []string{
	"card", "bank", "credit", "debit", "visa", "master", "unionpay",
	"银联", "银行卡", "信用卡", "储蓄卡", "卡号", "账号", "account",
}

func bankCardContextOK(_, context string) bool {
	lower := strings.ToLower(context)
	for _, kw := range bankCardContextKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}

func noisy(value string) bool {
	lower := strings.ToLower(value)
	if credentialPlaceholders[lower] {
		return true
	}
	for _, frag := range noiseFragments {
		if strings.Contains(lower, frag) {
			return true
		}
	}
	// 全同字符或明显占位（aaaa..., 0000...）。
	if compact := stripSeparators(lower); compact != "" {
		allSame := true
		for i := 1; i < len(compact); i++ {
			if compact[i] != compact[0] {
				allSame = false
				break
			}
		}
		if allSame && len(compact) >= 8 {
			return true
		}
	}
	return false
}

func stripSeparators(v string) string {
	return strings.NewReplacer(" ", "", "-", "", "_", "").Replace(v)
}

func contextAround(text string, start, end int) string {
	from, to := start-contextPadBytes, end+contextPadBytes
	if from < 0 {
		from = 0
	}
	if to > len(text) {
		to = len(text)
	}
	for from > 0 && !utf8.RuneStart(text[from]) {
		from--
	}
	for to < len(text) && !utf8.RuneStart(text[to]) {
		to++
	}
	ctx := text[from:to]
	ctx = strings.ReplaceAll(ctx, "\r", " ")
	ctx = strings.ReplaceAll(ctx, "\n", " ")
	return strings.TrimSpace(ctx)
}

func validEmail(v string) bool {
	at := strings.LastIndexByte(v, '@')
	if at <= 0 || at == len(v)-1 {
		return false
	}
	dot := strings.LastIndexByte(v, '.')
	if dot <= at+1 || dot == len(v)-1 {
		return false
	}
	return !blockedEmailTLD[strings.ToLower(v[dot+1:])]
}

func validJWT(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || !json.Valid(raw) {
		return false
	}
	return strings.Contains(string(raw), "alg")
}

var idCardWeights = [17]int{7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2}

func validIDCard(v string) bool {
	if len(v) != 18 {
		return false
	}
	sum := 0
	for i := 0; i < 17; i++ {
		c := v[i]
		if c < '0' || c > '9' {
			return false
		}
		sum += int(c-'0') * idCardWeights[i]
	}
	check := "10X98765432"[sum%11]
	last := v[17]
	if last >= 'a' && last <= 'z' {
		last -= 'a' - 'A'
	}
	return last == check
}

func validBankCard(v string) bool {
	digits := stripSeparators(v)
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		c := digits[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if double {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

var companyCutMarkers = []string{
	"项目", "承接", "贵公司", "本公司", "该公司", "以及", "并且", "或者",
	"根据", "来自", "详见", "关于", "主营", "提供方", "供应商", "甲方", "乙方",
}

// cleanCompanyName 剥离常见句子前缀（"为星河…" / "本项目的承接方为星河…"），
// 让公司名从真正的名称开始。仅做保守切分，避免误伤"华为"这类名称。
func cleanCompanyName(v string) string {
	v = strings.TrimSpace(v)
	cut := -1
	hasMulti := false
	for _, m := range companyCutMarkers {
		if i := strings.LastIndex(v, m); i >= 0 {
			hasMulti = true
			if end := i + len(m); end < len(v) && end > cut {
				cut = end
			}
		}
	}
	if hasMulti {
		for _, m := range []string{"为", "由", "是", "的"} {
			if i := strings.LastIndex(v, m); i >= 0 {
				if end := i + len(m); end < len(v) && end > cut {
					cut = end
				}
			}
		}
	}
	if cut > 0 {
		v = v[cut:]
	}
	for _, prefix := range []string{"为", "由", "是"} {
		if strings.HasPrefix(v, prefix) && utf8.RuneCountInString(v) >= 5 {
			v = v[len(prefix):]
			break
		}
	}
	return v
}

var companyNoise = []string{
	"的", "是", "项目", "承接", "以及", "并且", "或者", "根据", "来自",
	"详见", "关于", "主营", "业务",
}

func validCompanyName(v string) bool {
	n := utf8.RuneCountInString(v)
	if n < 4 || n > 50 {
		return false
	}
	for _, frag := range companyNoise {
		if strings.Contains(v, frag) {
			return false
		}
	}
	return true
}
