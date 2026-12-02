package support

import (
	"os"
	"reflect"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
)

// testdata/csv.json holds CPython csv.reader/csv.writer results.
func TestCSVMatchesCPython(t *testing.T) {
	data := jsonval.AsObj(jsonval.MustLoads(Must1(os.ReadFile("testdata/csv.json"))))
	for _, c := range jsonval.AsList(data.V("reads")) {
		o := jsonval.AsObj(c)
		var want [][]string
		for _, r := range jsonval.AsList(o.V("rows")) {
			row := []string{}
			for _, f := range jsonval.AsList(r) {
				row = append(row, f.(string))
			}
			want = append(want, row)
		}
		got := ParseCSV(o.V("text").(string))
		if len(got) == 0 && len(want) == 0 {
			continue
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("read %q: got %q want %q", o.V("text"), got, want)
		}
	}
	for _, c := range jsonval.AsList(data.V("writes")) {
		o := jsonval.AsObj(c)
		if got := FormatCSVRow(jsonval.AsList(o.V("row"))); got != o.V("out") {
			t.Errorf("write %v: got %q want %q", o.V("row"), got, o.V("out"))
		}
	}
}

func TestPythonRegexClasses(t *testing.T) {
	if FullMatch(`[\w.-]+/[\w.-]+`, "ownér/repo.x") == nil {
		t.Fatal(`\w must be Unicode-aware`)
	}
	if Search(`gh\s+api\b`, "gh\vapi x") == nil {
		t.Fatal(`\s must include \v`)
	}
	if FullMatch(`a`, "a\n") != nil {
		t.Fatal("fullmatch must not accept a trailing newline")
	}
}
