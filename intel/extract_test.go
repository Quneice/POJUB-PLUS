package intel

import (
	"strings"
	"testing"
)

func typesOf(findings []Finding) map[string][]string {
	out := map[string][]string{}
	for _, f := range findings {
		out[f.Type] = append(out[f.Type], f.Value)
	}
	return out
}

func hasFinding(findings []Finding, typ, value string) bool {
	for _, f := range findings {
		if f.Type == typ && f.Value == value {
			return true
		}
	}
	return false
}

func TestScanKeysAndURIs(t *testing.T) {
	text := `
const cfg = {
  apiKey: "sk_live_1234567890abcdef",
  aws: "AKIAABCDEFGHIJKLMNOP",
  aliyun: "LTAI5tDkQwErTyUiOp12",
  db: "mysql://root:pass@10.0.0.1:3306/app",
  jwt: "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
};`
	got := Scan(text)
	if !hasFinding(got, TypeAPIKey, "sk_live_1234567890abcdef") {
		t.Fatalf("missing api key: %#v", typesOf(got))
	}
	if !hasFinding(got, TypeCloudKey, "AKIAABCDEFGHIJKLMNOP") {
		t.Fatalf("missing aws key: %#v", typesOf(got))
	}
	if !hasFinding(got, TypeCloudKey, "LTAI5tDkQwErTyUiOp12") {
		t.Fatalf("missing aliyun key: %#v", typesOf(got))
	}
	if !hasFinding(got, TypeDBURI, "mysql://root:pass@10.0.0.1:3306/app") {
		t.Fatalf("missing db uri: %#v", typesOf(got))
	}
	if len(typesOf(got)[TypeAPIKey]) != 2 { // assignment key + JWT
		t.Fatalf("jwt not classified as api_key: %#v", typesOf(got))
	}
}

func TestScanPII(t *testing.T) {
	text := "联系电话：13812345678，邮箱 security@acme.cn，身份证 11010519491231002X，银行卡 4111111111111111。"
	got := Scan(text)
	for _, want := range []struct{ typ, value string }{
		{TypePhone, "13812345678"},
		{TypeEmail, "security@acme.cn"},
		{TypeIDCard, "11010519491231002X"},
		{TypeBankCard, "4111111111111111"},
	} {
		if !hasFinding(got, want.typ, want.value) {
			t.Fatalf("missing %s %s: %#v", want.typ, want.value, typesOf(got))
		}
	}
}

func TestScanRejectsNoise(t *testing.T) {
	text := `
apiKey: "your_api_key_here_123456"
logo: "brand@2x.png"
invalidId: "110105194912310020"
invalidCard: "4111111111111112"
`
	got := Scan(text)
	if len(got) != 0 {
		t.Fatalf("noise produced findings: %#v", got)
	}
}

func TestScanCompany(t *testing.T) {
	got := Scan("目标公司：星河网络科技有限公司。")
	if !hasFinding(got, TypeCompany, "星河网络科技有限公司") {
		t.Fatalf("missing company: %#v", typesOf(got))
	}
	noise := Scan("本项目的承接方为星河网络科技有限公司。")
	if hasFinding(noise, TypeCompany, "本项目的承接方为星河网络科技有限公司") {
		t.Fatalf("sentence captured as company: %#v", typesOf(noise))
	}
	if !hasFinding(noise, TypeCompany, "星河网络科技有限公司") {
		t.Fatalf("company not recovered from sentence: %#v", typesOf(noise))
	}
}

func TestCleanCompanyNamePrefixes(t *testing.T) {
	cases := []struct{ text, want string }{
		{"为星河有限公司提供。", "星河有限公司"},
		{"由星河网络科技有限公司提供。", "星河网络科技有限公司"},
		{"华为技术有限公司。", "华为技术有限公司"},
	}
	for _, c := range cases {
		got := Scan(c.text)
		if !hasFinding(got, TypeCompany, c.want) {
			t.Fatalf("Scan(%q) missing company %q: %#v", c.text, c.want, typesOf(got))
		}
	}
}

func TestScanDeduplicatesAndNormalizes(t *testing.T) {
	text := "a@b.cn A@B.CN 138-1234-5678 13812345678"
	got := Scan(text)
	if n := len(typesOf(got)[TypeEmail]); n != 1 {
		t.Fatalf("email not deduped: %#v", typesOf(got))
	}
	if n := len(typesOf(got)[TypePhone]); n != 1 {
		t.Fatalf("phone not deduped: %#v", typesOf(got))
	}
}

func TestNormalizeTypeAliases(t *testing.T) {
	cases := map[string]string{
		"phone_number": "phone",
		"company_info": "company",
		"apiKey":       "api_key",
		"API-KEY":      "api_key",
		"":             TypeOther,
		"bogus":        TypeOther,
	}
	for in, want := range cases {
		if got := NormalizeType(in); got != want {
			t.Fatalf("NormalizeType(%q)=%q want %q", in, got, want)
		}
	}
}

func TestScanAdjacentPhonesSeparatedByPunctuation(t *testing.T) {
	got := Scan("13812345678,13912345678;13712345678")
	if n := len(typesOf(got)[TypePhone]); n != 3 {
		t.Fatalf("separator-consumed phones: %#v", typesOf(got))
	}
}

func TestScanQuotedJSONKeys(t *testing.T) {
	got := Scan(`{"apiKey":"sk_live_1234567890abcdef","oss":{"accessKeySecret":"AbCdEf0123456789XYZxyz"}}`)
	if !hasFinding(got, TypeAPIKey, "sk_live_1234567890abcdef") {
		t.Fatalf("quoted apiKey missed: %#v", typesOf(got))
	}
	if !hasFinding(got, TypeAPIKey, "AbCdEf0123456789XYZxyz") {
		t.Fatalf("accessKeySecret missed: %#v", typesOf(got))
	}
}

func TestNormalizeValueTrimsTrailingPunctuation(t *testing.T) {
	if got := NormalizeValue(TypeAPIKey, "sk_live_1234567890abcdef,"); got != "sk_live_1234567890abcdef" {
		t.Fatalf("api key trim = %q", got)
	}
	if got := NormalizeValue(TypeDBURI, "mysql://root:pass@10.0.0.1:3306/app);"); got != "mysql://root:pass@10.0.0.1:3306/app" {
		t.Fatalf("db uri trim = %q", got)
	}
}

func TestScanTrimsTrailingPunctuationFromKeys(t *testing.T) {
	got := Scan("apiKey: sk_live_1234567890abcdef,")
	if !hasFinding(got, TypeAPIKey, "sk_live_1234567890abcdef") {
		t.Fatalf("key with trailing punctuation: %#v", typesOf(got))
	}
}

func TestScanPrefersCloudKeyOverAssignmentDuplicate(t *testing.T) {
	got := Scan(`accessKeyId: "LTAI5tDkQwErTyUiOp12"`)
	count := 0
	for _, f := range got {
		if f.Value == "LTAI5tDkQwErTyUiOp12" {
			count++
			if f.Type != TypeCloudKey {
				t.Fatalf("type = %s, want cloud_key", f.Type)
			}
		}
	}
	if count != 1 {
		t.Fatalf("duplicate key findings: %#v", got)
	}
}

func TestScanCredentialAssignments(t *testing.T) {
	text := `password: "Sup3rS3cret!"; DB_PASSWORD=Pr0d_Passw0rd; token: "tok_abcdef1234567890"; password="$DB_PASS"; pwd=/home/alice`
	got := Scan(text)
	for _, want := range []struct{ typ, value string }{
		{TypeCredential, "Sup3rS3cret!"},
		{TypeCredential, "Pr0d_Passw0rd"},
		{TypeAPIKey, "tok_abcdef1234567890"},
	} {
		if !hasFinding(got, want.typ, want.value) {
			t.Fatalf("missing %s %q: %#v", want.typ, want.value, typesOf(got))
		}
	}
	for _, f := range got {
		if f.Value == "$DB_PASS" || f.Value == "/home/alice" {
			t.Fatalf("placeholder/path captured: %#v", f)
		}
	}
}

func TestScanVendorKeyFormats(t *testing.T) {
	text := "sk-proj-abcdefghijklmnopqrstuvwx ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 " +
		"AIzaSyA1234567890abcdefghijklmnopqrstuv xoxb-1234567890-abcdefghij " +
		"SG.abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUV"
	got := typesOf(Scan(text))[TypeAPIKey]
	for _, want := range []string{
		"sk-proj-abcdefghijklmnopqrstuvwx",
		"ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
		"AIzaSyA1234567890abcdefghijklmnopqrstuv",
		"xoxb-1234567890-abcdefghij",
		"SG.abcdefghijklmnopqrstuv.ABCDEFGHIJKLMNOPQRSTUV",
	} {
		found := false
		for _, v := range got {
			if v == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing %q in %#v", want, got)
		}
	}
}

func TestScanPrivateKeyBasicAndCookie(t *testing.T) {
	pem := "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA1234567890abcdef\n-----END RSA PRIVATE KEY-----"
	text := pem + "\r\nAuthorization: Basic dXNlcjpwYXNz\r\nSet-Cookie: PHPSESSID=abc12345def67890; Path=/\r\n"
	got := Scan(text)
	if !hasFinding(got, TypeAPIKey, pem) {
		t.Fatalf("missing pem: %#v", typesOf(got))
	}
	if !hasFinding(got, TypeCredential, "user:pass") {
		t.Fatalf("missing basic: %#v", typesOf(got))
	}
	if !hasFinding(got, TypeCredential, "PHPSESSID=abc12345def67890") {
		t.Fatalf("missing cookie: %#v", typesOf(got))
	}
}

func TestScanAzureConnectionString(t *testing.T) {
	text := "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=abcdefghijklmnopqrstuvwxyz0123456789ABCDEF==;EndpointSuffix=core.windows.net"
	got := typesOf(Scan(text))[TypeCloudKey]
	found := false
	for _, v := range got {
		if strings.HasPrefix(v, "DefaultEndpointsProtocol=https;AccountName=acct;AccountKey=") {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing azure conn: %#v", got)
	}
}

func TestScanBankCardRequiresContext(t *testing.T) {
	if got := typesOf(Scan(`"integrity":"sha512-4704509358390574abc"`))[TypeBankCard]; len(got) != 0 {
		t.Fatalf("random digits flagged as card: %#v", got)
	}
	if !hasFinding(Scan(`"cardNo":"4111111111111111"`), TypeBankCard, "4111111111111111") {
		t.Fatal("cardNo context not captured")
	}
}

func TestScanDecodedVariants(t *testing.T) {
	if !hasFinding(Scan(`&#34;apiKey&#34;:&#34;sk_live_1234567890abcdef&#34;`), TypeAPIKey, "sk_live_1234567890abcdef") {
		t.Fatal("html entity variant not scanned")
	}
	if !hasFinding(Scan(`\u0061piKey: "sk_live_1234567890abcdef"`), TypeAPIKey, "sk_live_1234567890abcdef") {
		t.Fatal("js unicode escape variant not scanned")
	}
}
