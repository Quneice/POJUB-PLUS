package assetimport

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
)

// Minimal OOXML xlsx reader using only the standard library (the platform keeps
// report/document handling dependency-free; xlsx import follows the same rule).
// It reads the first worksheet: shared strings, inline strings, str/number
// cells, and resolves cell references (A1, B2) to columns.

func readXlsxRows(data []byte) ([][]string, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("不是有效的 xlsx 文件: %w", err)
	}
	readEntry := func(name string) ([]byte, error) {
		name = strings.TrimPrefix(name, "/")
		for _, f := range zr.File {
			if strings.EqualFold(strings.TrimPrefix(f.Name, "/"), name) {
				rc, err := f.Open()
				if err != nil {
					return nil, err
				}
				defer rc.Close()
				return io.ReadAll(io.LimitReader(rc, 64<<20))
			}
		}
		return nil, errors.New("not found")
	}

	var shared []string
	if raw, err := readEntry("xl/sharedStrings.xml"); err == nil {
		shared, _ = parseSharedStrings(raw)
	}
	sheetPath := firstSheetPath(readEntry)
	raw, err := readEntry(sheetPath)
	if err != nil {
		return nil, fmt.Errorf("找不到工作表 %s", sheetPath)
	}
	return parseSheetXML(raw, shared)
}

// firstSheetPath resolves the first worksheet path from workbook.xml + rels,
// falling back to xl/worksheets/sheet1.xml.
func firstSheetPath(readEntry func(string) ([]byte, error)) string {
	const fallback = "xl/worksheets/sheet1.xml"
	wb, err := readEntry("xl/workbook.xml")
	if err != nil {
		return fallback
	}
	type sheetRef struct {
		RID string `xml:"id,attr"`
	}
	var wbDoc struct {
		Sheets []sheetRef `xml:"sheets>sheet"`
	}
	_ = xml.Unmarshal(wb, &wbDoc)
	if len(wbDoc.Sheets) == 0 || wbDoc.Sheets[0].RID == "" {
		return fallback
	}
	rels, err := readEntry("xl/_rels/workbook.xml.rels")
	if err != nil {
		return fallback
	}
	type rel struct {
		ID     string `xml:"Id,attr"`
		Target string `xml:"Target,attr"`
	}
	var rdoc struct {
		Rels []rel `xml:"Relationship"`
	}
	_ = xml.Unmarshal(rels, &rdoc)
	for _, r := range rdoc.Rels {
		if r.ID != wbDoc.Sheets[0].RID || r.Target == "" {
			continue
		}
		t := strings.ReplaceAll(r.Target, "\\", "/")
		if strings.HasPrefix(t, "/") {
			return strings.TrimPrefix(t, "/")
		}
		return path.Join("xl", t)
	}
	return fallback
}

func parseSharedStrings(raw []byte) ([]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var out []string
	var cur strings.Builder
	inSI, inT := false, false
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "si":
				inSI = true
				cur.Reset()
			case "t":
				if inSI {
					inT = true
				}
			}
		case xml.CharData:
			if inT {
				cur.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "t":
				inT = false
			case "si":
				out = append(out, cur.String())
				inSI = false
			}
		}
	}
	return out, nil
}

func parseSheetXML(raw []byte, shared []string) ([][]string, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var rows [][]string
	var curRow []string
	cellCol := -1
	cellType := ""
	var val strings.Builder
	inV, inIS, inT := false, false, false

	flushCell := func() {
		if cellCol < 0 {
			cellCol, cellType, val = -1, "", strings.Builder{}
			return
		}
		for len(curRow) <= cellCol {
			curRow = append(curRow, "")
		}
		s := val.String()
		if cellType == "s" {
			if idx, err := strconv.Atoi(strings.TrimSpace(s)); err == nil && idx >= 0 && idx < len(shared) {
				s = shared[idx]
			}
		}
		curRow[cellCol] = s
		cellCol, cellType, val = -1, "", strings.Builder{}
	}

	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch t.Name.Local {
			case "row":
				curRow = []string{}
			case "c":
				cellType, val = "", strings.Builder{}
				ref := ""
				for _, a := range t.Attr {
					switch a.Name.Local {
					case "r":
						ref = a.Value
					case "t":
						cellType = a.Value
					}
				}
				cellCol = colIndexFromRef(ref)
				if cellCol < 0 {
					cellCol = len(curRow)
				}
			case "v":
				inV = true
			case "is":
				inIS = true
			case "t":
				if inIS {
					inT = true
				}
			}
		case xml.CharData:
			if inV || inT {
				val.Write(t)
			}
		case xml.EndElement:
			switch t.Name.Local {
			case "v":
				inV = false
			case "t":
				inT = false
			case "is":
				inIS = false
			case "c":
				flushCell()
			case "row":
				rows = append(rows, curRow)
				curRow = nil
			}
		}
	}
	return rows, nil
}

// colIndexFromRef converts "B12" to 1 (zero-based column index).
func colIndexFromRef(ref string) int {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return -1
	}
	idx := 0
	letters := 0
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}
		if c < 'A' || c > 'Z' {
			break
		}
		idx = idx*26 + int(c-'A'+1)
		letters++
	}
	if letters == 0 {
		return -1
	}
	return idx - 1
}
