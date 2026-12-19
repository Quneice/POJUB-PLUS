package assetimport

import "testing"

// FOFA 网页端「资产数据.csv」导出使用 country 列头（而非 API 的 country_name）。
// 文件导入必须把 country 归到 fofa 的 Country 字段，否则国家信息整列丢失。
func TestParseCSVFOFACountryColumn(t *testing.T) {
	csv := "host,ip,port,protocol,title,domain,country,city,link,org\n" +
		`"117.156.117.23:18080","117.156.117.23","18080","http","","","CN","Beijing","http://117.156.117.23:18080","China Mobile"` + "\n"
	records, format, _, err := ParseFile([]byte(csv))
	if err != nil {
		t.Fatalf("parse csv: %v", err)
	}
	if format.Engine != "fofa" || format.Container != "csv" {
		t.Fatalf("format=%+v want fofa/csv", format)
	}
	if len(records) != 1 {
		t.Fatalf("records=%d want 1", len(records))
	}
	r := records[0]
	if r.Country != "CN" || r.City != "Beijing" || r.Org != "China Mobile" || r.Port != 18080 {
		t.Fatalf("fofa export record wrong: %+v", r)
	}
}
