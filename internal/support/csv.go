package support

import (
	"os"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
)

// ParseCSV reproduces csv.reader over a file opened in text mode (default
// dialect, strict=False). Unlike encoding/csv it keeps blank lines as empty
// rows and accepts stray quotes exactly as CPython does.
func ParseCSV(text string) [][]string {
	text = UniversalNewlines(text)
	const (
		startRecord = iota
		startField
		inField
		inQuoted
		quoteInQuoted
	)
	var rows [][]string
	var row []string
	var field strings.Builder
	state := startRecord
	endField := func() {
		row = append(row, field.String())
		field.Reset()
	}
	endRecord := func() {
		rows = append(rows, row)
		row = nil
	}
	for _, c := range text {
		switch state {
		case startRecord:
			if c == '\n' {
				rows = append(rows, []string{})
				continue
			}
			state = startField
			fallthrough
		case startField:
			switch c {
			case '"':
				state = inQuoted
			case ',':
				endField()
			case '\n':
				endField()
				endRecord()
				state = startRecord
			default:
				field.WriteRune(c)
				state = inField
			}
		case inField:
			switch c {
			case ',':
				endField()
				state = startField
			case '\n':
				endField()
				endRecord()
				state = startRecord
			default:
				field.WriteRune(c)
			}
		case inQuoted:
			if c == '"' {
				state = quoteInQuoted
			} else {
				field.WriteRune(c)
			}
		case quoteInQuoted:
			switch c {
			case '"':
				field.WriteRune('"')
				state = inQuoted
			case ',':
				endField()
				state = startField
			case '\n':
				endField()
				endRecord()
				state = startRecord
			default:
				field.WriteRune(c)
				state = inField
			}
		}
	}
	if state != startRecord {
		endField()
		endRecord()
	}
	return rows
}

// ReadCSV parses a CSV file.
func ReadCSV(p string) [][]string { return ParseCSV(ReadText(p)) }

// ReadCSVBody returns list(csv.reader(f))[1:].
func ReadCSVBody(p string) [][]string {
	rows := ReadCSV(p)
	if len(rows) == 0 {
		return nil
	}
	return rows[1:]
}

// CSVField renders a value the way csv.writer stringifies it.
func CSVField(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	}
	return jsonval.Str(v)
}

// FormatCSVRow is csv.writer(...).writerow(row) with QUOTE_MINIMAL and \r\n.
func FormatCSVRow(row []any) string {
	parts := make([]string, len(row))
	for i, v := range row {
		s := CSVField(v)
		if strings.ContainsAny(s, ",\"\r\n") || (len(row) == 1 && s == "") {
			s = `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
		}
		parts[i] = s
	}
	return strings.Join(parts, ",") + "\r\n"
}

// CSVWriter accumulates rows and writes them like csv.writer.
type CSVWriter struct{ b strings.Builder }

// Row appends one row.
func (w *CSVWriter) Row(values ...any) { w.b.WriteString(FormatCSVRow(values)) }

// Rows appends many rows.
func (w *CSVWriter) Rows(rows [][]any) {
	for _, r := range rows {
		w.Row(r...)
	}
}

// String returns the CSV text.
func (w *CSVWriter) String() string { return w.b.String() }

// Save writes the CSV text, creating parents.
func (w *CSVWriter) Save(p string) { WriteText(p, w.String()) }

// DictRows writes a header and dict rows (csv.DictWriter with given fields).
func DictRows(p string, fields []string, rows []*jsonval.Obj) {
	var w CSVWriter
	w.Row(jsonval.Strings(fields)...)
	for _, r := range rows {
		vals := make([]any, len(fields))
		for i, f := range fields {
			vals[i] = r.V(f)
		}
		w.Row(vals...)
	}
	w.Save(p)
}

// ReadDictCSV is list(csv.DictReader(f)) as ordered objects.
func ReadDictCSV(p string) []*jsonval.Obj {
	rows := ReadCSV(p)
	if len(rows) == 0 {
		return nil
	}
	header := rows[0]
	var out []*jsonval.Obj
	for _, r := range rows[1:] {
		if len(r) == 0 {
			continue // DictReader skips blank rows
		}
		o := jsonval.NewObj()
		for i, h := range header {
			if i < len(r) {
				o.Set(h, r[i])
			} else {
				o.Set(h, nil)
			}
		}
		if len(r) > len(header) {
			o.Set("", jsonval.Strings(r[len(header):])) // restkey None in Python
		}
		out = append(out, o)
	}
	return out
}

// FileExists reports whether p is an existing regular file.
func FileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}
