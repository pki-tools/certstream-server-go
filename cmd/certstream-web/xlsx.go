package main

import (
	"archive/zip"
	"bufio"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// cellKind is how a column is written to a spreadsheet.
type cellKind int

const (
	kindText cellKind = iota
	kindNumber
	kindDate
)

// kindOf maps a ClickHouse type to a cell kind.
func kindOf(chType string) cellKind {
	t := chType
	for _, wrap := range []string{"Nullable(", "LowCardinality("} {
		for strings.HasPrefix(t, wrap) {
			t = strings.TrimSuffix(strings.TrimPrefix(t, wrap), ")")
		}
	}

	switch {
	case strings.HasPrefix(t, "Int"), strings.HasPrefix(t, "UInt"), strings.HasPrefix(t, "Float"), strings.HasPrefix(t, "Decimal"):
		return kindNumber
	case strings.HasPrefix(t, "Date"):
		return kindDate
	default:
		return kindText
	}
}

// xlsxWriter streams one worksheet into an XLSX file: rows are written as
// they arrive, so memory use does not grow with the export. Text is stored
// inline rather than in a shared string table, which needs no second pass.
type xlsxWriter struct {
	z     *zip.Writer
	w     *bufio.Writer
	kinds []cellKind
	ncols int
	rows  int
}

// XLSX allows 1,048,576 rows including the header.
const xlsxMaxRows = 1048575

func newXLSX(out io.Writer, names []string, kinds []cellKind) (*xlsxWriter, error) {
	x := &xlsxWriter{z: zip.NewWriter(out), kinds: kinds, ncols: len(names)}

	for _, f := range [][2]string{
		{"[Content_Types].xml", contentTypesXML},
		{"_rels/.rels", relsXML},
		{"xl/_rels/workbook.xml.rels", workbookRelsXML},
		{"xl/styles.xml", stylesXML},
	} {
		w, err := x.z.Create(f[0])
		if err != nil {
			return nil, err
		}

		if _, err := io.WriteString(w, f[1]); err != nil {
			return nil, err
		}
	}

	sheet, err := x.z.Create("xl/worksheets/sheet1.xml")
	if err != nil {
		return nil, err
	}

	x.w = bufio.NewWriterSize(sheet, 64<<10)
	x.w.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
		`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
		`<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>` +
		`<sheetData><row>`)

	for _, n := range names {
		x.w.WriteString(`<c t="inlineStr" s="2"><is><t>`)
		writeXMLText(x.w, n)
		x.w.WriteString(`</t></is></c>`)
	}

	x.w.WriteString(`</row>`)

	return x, nil
}

// Row writes one row of values as decoded from ClickHouse's JSON output.
func (x *xlsxWriter) Row(vals []any) error {
	if x.rows >= xlsxMaxRows {
		return errXLSXFull
	}

	x.rows++
	x.w.WriteString(`<row>`)

	for i, v := range vals {
		if v == nil {
			x.w.WriteString(`<c/>`)
			continue
		}

		kind := kindText
		if i < len(x.kinds) {
			kind = x.kinds[i]
		}

		s := cellString(v)

		switch kind {
		case kindNumber:
			if _, err := strconv.ParseFloat(s, 64); err == nil {
				x.w.WriteString(`<c><v>` + s + `</v></c>`)
				continue
			}
		case kindDate:
			if serial, ok := excelDate(s); ok {
				x.w.WriteString(`<c s="1"><v>` + serial + `</v></c>`)
				continue
			}
		}

		x.w.WriteString(`<c t="inlineStr"><is><t xml:space="preserve">`)
		writeXMLText(x.w, s)
		x.w.WriteString(`</t></is></c>`)
	}

	x.w.WriteString(`</row>`)

	return nil
}

var errXLSXFull = fmt.Errorf("an XLSX sheet holds at most %d rows", xlsxMaxRows)

func (x *xlsxWriter) Close() error {
	last, n := colName(max(x.ncols, 1)-1), strconv.Itoa(x.rows+1)
	ref := "A1:" + last + n
	x.w.WriteString(`</sheetData><autoFilter ref="` + ref + `"/></worksheet>`)

	if err := x.w.Flush(); err != nil {
		return err
	}

	w, err := x.z.Create("xl/workbook.xml")
	if err != nil {
		return err
	}

	_, err = io.WriteString(w, `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`+
		`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">`+
		`<sheets><sheet name="Results" sheetId="1" r:id="rId1"/></sheets>`+
		`<definedNames><definedName name="_xlnm._FilterDatabase" localSheetId="0" hidden="1">Results!$A$1:$`+
		last+"$"+n+`</definedName></definedNames></workbook>`)
	if err != nil {
		return err
	}

	return x.z.Close()
}

// colName returns the spreadsheet column letters for a 0-based index.
func colName(i int) string {
	s := ""
	for i++; i > 0; i = (i - 1) / 26 {
		s = string(rune('A'+(i-1)%26)) + s
	}

	return s
}

// excelDate converts "2006-01-02 15:04:05" or "2006-01-02" to a
// spreadsheet date serial number.
func excelDate(s string) (string, bool) {
	var (
		t   time.Time
		err error
	)

	if len(s) == 10 {
		t, err = time.Parse(time.DateOnly, s)
	} else {
		t, err = time.Parse(time.DateTime, s[:min(len(s), 19)])
	}

	if err != nil {
		return "", false
	}

	days := float64(t.Unix())/86400 + 25569

	return strconv.FormatFloat(days, 'f', -1, 64), true
}

// writeXMLText escapes s for XML, dropping characters XML cannot hold, and
// cuts it to the 32,767 characters a cell can hold.
func writeXMLText(w *bufio.Writer, s string) {
	n := 0

	for _, r := range s {
		if n++; n > 32767 {
			return
		}

		switch {
		case r == '<':
			w.WriteString("&lt;")
		case r == '>':
			w.WriteString("&gt;")
		case r == '&':
			w.WriteString("&amp;")
		case r == '\t' || r == '\n' || r == '\r':
			w.WriteRune(r)
		case r < 0x20 || r == 0xFFFE || r == 0xFFFF || r == utf8.RuneError:
		default:
			w.WriteRune(r)
		}
	}
}

const contentTypesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>
<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>
<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>
</Types>`

const relsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>
</Relationships>`

const workbookRelsXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>
<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
</Relationships>`

// Styles: 0 plain, 1 date and time, 2 bold (the header).
const stylesXML = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">
<numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd hh:mm:ss"/></numFmts>
<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>
<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>
<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>
<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>
<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>
</styleSheet>`
