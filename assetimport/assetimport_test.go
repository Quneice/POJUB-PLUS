package assetimport

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

func TestNormalizeRecordTruncatesBannerAndDropsLowPriorityExtra(t *testing.T) {
	big := strings.Repeat("x", 5000)
	r := EngineRecord{
		Banner: big,
		Extra: map[string]any{
			"cert": big, "big": strings.Repeat("y", 9000),
			"k1": big, "k2": big, "k3": big, "k4": big, "k5": big,
		},
	}
	NormalizeRecord(&r)
	if len(r.Banner) > maxBannerBytes+4 {
		t.Fatalf("banner not truncated: %d", len(r.Banner))
	}
	for k, v := range r.Extra {
		if s, ok := v.(string); ok && len(s) > maxExtraStrBytes+4 {
			t.Fatalf("extra %s single value not truncated: %d", k, len(s))
		}
	}
	if r.Extra["cert"] == nil {
		t.Fatalf("cert extra should be preserved")
	}
	total := 0
	for _, v := range r.Extra {
		if s, ok := v.(string); ok {
			total += len(s)
		}
	}
	if total > maxExtraBytes+256 {
		t.Fatalf("extra total too big after normalize: %d", total)
	}
	if len(r.Extra) >= 7 {
		t.Fatalf("low-priority keys should be dropped under size pressure: %d keys", len(r.Extra))
	}
}

func TestParseCSVFOFA(t *testing.T) {
	csv := "host,ip,port,protocol,domain,link,title,server,icp,os,country_name,city,asn,org,banner,cert,favicon\n" +
		`"example.com:443","93.184.216.34","443","https","example.com","https://example.com","Example Domain","nginx","ICP-X","Linux","United States","LA","AS15133","Edge","banner-x","cert-x","12345"` + "\n"
	records, format, truncated, err := ParseFile([]byte(csv))
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if truncated || format.Container != "csv" || format.Engine != "fofa" {
		t.Fatalf("format=%+v truncated=%v", format, truncated)
	}
	if len(records) != 1 {
		t.Fatalf("records=%d want 1", len(records))
	}
	r := records[0]
	if r.IP != "93.184.216.34" || r.Port != 443 || r.Domain != "example.com" || r.Title != "Example Domain" ||
		r.Server != "nginx" || r.ICP != "ICP-X" || r.Country != "United States" || r.Org != "Edge" ||
		r.Favicon != "12345" || r.Extra["cert"] != "cert-x" {
		t.Fatalf("parsed record wrong: %+v", r)
	}
	if r.URL != "https://example.com" {
		t.Fatalf("url=%q want https://example.com", r.URL)
	}
}

func TestParseJSONShodan(t *testing.T) {
	body := `{"matches":[{"ip_str":"198.51.100.7","port":8080,"transport":"tcp","hostnames":["app.example.com"],"domains":["example.com"],"org":"Example Org","asn":"AS64500","data":"HTTP/1.1 200","location":{"country_name":"US","city":"NY"},"http":{"title":"App","server":"nginx","status":200},"product":"nginx","version":"1.25"}]}`
	records, format, _, err := ParseFile([]byte(body))
	if err != nil {
		t.Fatalf("parse json: %v", err)
	}
	if format.Container != "json" || format.Engine != "shodan" {
		t.Fatalf("format=%+v", format)
	}
	if len(records) != 1 {
		t.Fatalf("records=%d want 1", len(records))
	}
	r := records[0]
	if r.IP != "198.51.100.7" || r.Port != 8080 || r.Domain != "app.example.com" || r.RootDomain != "example.com" ||
		r.Title != "App" || r.StatusCode != 200 || len(r.Technologies) != 1 || r.Technologies[0] != "nginx 1.25" {
		t.Fatalf("shodan record wrong: %+v", r)
	}
}

func buildTestXLSX(t *testing.T, headers []string, data [][]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	write := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	var sst strings.Builder
	sst.WriteString(`<?xml version="1.0" encoding="UTF-8"?><sst xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">`)
	for _, h := range headers {
		fmt.Fprintf(&sst, `<si><t>%s</t></si>`, h)
	}
	sst.WriteString(`</sst>`)

	colName := func(i int) string {
		s := ""
		i++
		for i > 0 {
			i--
			s = string(rune('A'+i%26)) + s
			i /= 26
		}
		return s
	}
	var sheet strings.Builder
	sheet.WriteString(`<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	sheet.WriteString(`<row r="1">`)
	for j := range headers {
		fmt.Fprintf(&sheet, `<c r="%s1" t="s"><v>%d</v></c>`, colName(j), j)
	}
	sheet.WriteString(`</row>`)
	for ri, row := range data {
		fmt.Fprintf(&sheet, `<row r="%d">`, ri+2)
		for ci, val := range row {
			if val == "" {
				continue
			}
			ref := fmt.Sprintf("%s%d", colName(ci), ri+2)
			if _, err := strconv.Atoi(val); err == nil {
				fmt.Fprintf(&sheet, `<c r="%s"><v>%s</v></c>`, ref, val)
			} else {
				fmt.Fprintf(&sheet, `<c r="%s" t="inlineStr"><is><t>%s</t></is></c>`, ref, val)
			}
		}
		sheet.WriteString(`</row>`)
	}
	sheet.WriteString(`</sheetData></worksheet>`)

	write("[Content_Types].xml", `<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>`)
	write("xl/workbook.xml", `<?xml version="1.0"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>`)
	write("xl/_rels/workbook.xml.rels", `<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`)
	write("xl/sharedStrings.xml", sst.String())
	write("xl/worksheets/sheet1.xml", sheet.String())
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseXLSXFOFA(t *testing.T) {
	headers := strings.Split("host,ip,port,protocol,domain,link,title,server,icp,os,country_name,city,asn,org,banner,cert,favicon", ",")
	xlsx := buildTestXLSX(t, headers, [][]string{
		{"example.com:80", "203.0.113.5", "80", "http", "example.com", "http://example.com", "XLSX Site", "apache", "ICP-1", "Linux", "CN", "BJ", "AS1", "Org", "banner", "cert", "999"},
	})
	records, format, _, err := ParseFile(xlsx)
	if err != nil {
		t.Fatalf("parse xlsx: %v", err)
	}
	if format.Container != "xlsx" || format.Engine != "fofa" {
		t.Fatalf("format=%+v", format)
	}
	if len(records) != 1 {
		t.Fatalf("records=%d want 1", len(records))
	}
	r := records[0]
	if r.IP != "203.0.113.5" || r.Port != 80 || r.Domain != "example.com" || r.Title != "XLSX Site" || r.Server != "apache" || r.Favicon != "999" {
		t.Fatalf("xlsx record wrong: %+v", r)
	}
}

func TestParseXLSXMalformed(t *testing.T) {
	if _, _, _, err := ParseFile([]byte("PK\x03\x04not-a-zip")); err == nil {
		t.Fatalf("malformed xlsx should error")
	}
}

func TestExpandRecord(t *testing.T) {
	r := EngineRecord{
		Engine: "fofa", IP: "203.0.113.9", Port: 443, Protocol: "https",
		Domain: "api.example.com", Title: "API", Server: "nginx", StatusCode: 200,
		OS: "Linux", Banner: "b", Country: "CN", City: "SH", ASN: "AS1", Org: "Org",
		Technologies: []string{"nginx 1.2"}, Extra: map[string]any{"cert": "c"},
	}
	ws := ExpandRecord(r, 0, "batch-1", "engine", map[string]any{"engine": "fofa"}, nil)
	kinds := map[string]int{}
	for _, w := range ws {
		kinds[w.Kind]++
	}
	for _, k := range []string{"root_domain", "subdomain", "http", "ip"} {
		if kinds[k] != 1 {
			t.Fatalf("kind %s count=%d writes=%v", k, kinds[k], kinds)
		}
	}
	for _, w := range ws {
		switch w.Kind {
		case "subdomain":
			if w.Subdomain.RecordType != "A" || len(w.Subdomain.RecordValue) != 1 || w.Subdomain.RecordValue[0] != "203.0.113.9" {
				t.Fatalf("subdomain write wrong: %+v", w.Subdomain)
			}
			if w.Subdomain.Domain != "api.example.com" || w.Subdomain.ICP != "" {
				t.Fatalf("subdomain domain wrong: %+v", w.Subdomain)
			}
		case "http":
			if w.HTTP.URL != "https://api.example.com/" || w.HTTP.PageTitle != "API" || w.HTTP.IP != "203.0.113.9" {
				t.Fatalf("http write wrong: %+v", w.HTTP)
			}
			if w.OS != "Linux" || w.Banner != "b" || w.Extra["server"] != "nginx" || w.Extra["cert"] != "c" {
				t.Fatalf("http meta wrong: os=%q banner=%q extra=%v", w.OS, w.Banner, w.Extra)
			}
		case "ip":
			if w.IPReq.IP != "203.0.113.9" || w.Country != "CN" || w.Org != "Org" {
				t.Fatalf("ip write wrong: %+v", w)
			}
		}
	}
}

func TestSimpleQuery(t *testing.T) {
	cases := []struct{ engine, target, want string }{
		{"fofa", "example.com", `domain="example.com"`},
		{"hunter", "203.0.113.1", `ip="203.0.113.1"`},
		{"quake", "example.com", `domain:"example.com"`},
		{"shodan", "example.com", "hostname:example.com"},
	}
	for _, c := range cases {
		got, err := SimpleQuery(c.engine, c.target)
		if err != nil || got != c.want {
			t.Fatalf("SimpleQuery(%s,%s)=%q,%v want %q", c.engine, c.target, got, err, c.want)
		}
	}
	if _, err := SimpleQuery("fofa", "not a target!"); err == nil {
		t.Fatalf("invalid target should error")
	}
}

func TestFOFAAdapterSearch(t *testing.T) {
	var gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/search/all" {
			t.Errorf("path=%s", r.URL.Path)
		}
		qb := r.URL.Query().Get("qbase64")
		raw, _ := base64.StdEncoding.DecodeString(qb)
		gotQuery = string(raw)
		if r.URL.Query().Get("email") != "e@x" || r.URL.Query().Get("key") != "k" {
			t.Errorf("credentials not forwarded")
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"error":false,"size":42,"results":[["example.com:443","93.184.216.34","443","https","example.com","https://example.com","Title","nginx","","","US","LA","AS1","Org","banner","cert","fav"]]}`))
	}))
	defer srv.Close()
	a, ok := Get("fofa")
	if !ok {
		t.Fatal("fofa adapter missing")
	}
	res, err := a.Search(context.Background(), srv.URL, Credentials{Email: "e@x", Key: "k"}, "domain=example.com", 1, 20, srv.Client())
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if gotQuery != "domain=example.com" || res.Total != 42 || len(res.Records) != 1 {
		t.Fatalf("query=%q total=%d records=%d", gotQuery, res.Total, len(res.Records))
	}
	if res.Records[0].Title != "Title" || res.Records[0].IP != "93.184.216.34" {
		t.Fatalf("record wrong: %+v", res.Records[0])
	}
	// Missing credentials must error clearly.
	if _, err := a.Search(context.Background(), srv.URL, Credentials{}, "q", 1, 1, srv.Client()); err == nil {
		t.Fatal("empty credentials should fail")
	}
}
