package jsonval

import (
	"os"
	"testing"
)

// testdata/cases.json was produced by CPython's json module; each case holds
// an input document and Python's output for several dumps() variants.
func TestMatchesCPython(t *testing.T) {
	raw, err := os.ReadFile("testdata/cases.json")
	if err != nil {
		t.Fatal(err)
	}
	cases := AsList(MustLoads(raw))
	for i, c := range cases {
		o := AsObj(c)
		v := MustLoads([]byte(AsString(o.V("input"))))
		check := func(name, got string) {
			if want := AsString(o.V(name)); got != want {
				t.Errorf("case %d %s:\n got %s\nwant %s", i, name, got, want)
			}
		}
		check("default", Dumps(v))
		check("sorted", DumpsSorted(v))
		check("indent2", DumpsIndent(v, 2))
		opt := Default()
		opt.Indent, opt.SortKeys = 2, true
		check("indent2sorted", DumpsOpts(v, opt))
		opt = Default()
		opt.EnsureASCII = false
		check("noascii", DumpsOpts(v, opt))
		check("compact", DumpsOpts(v, Default().WithSeparators(",", ":")))
		check("repr", Repr(v))
		check("str", Str(v))
	}
}

func TestOrderAndEquality(t *testing.T) {
	a := MustLoads([]byte(`{"b":1,"a":2,"b":3}`)).(*Obj)
	if got := Dumps(a); got != `{"b": 3, "a": 2}` {
		t.Fatalf("duplicate key handling: %s", got)
	}
	if !Equal(a, MustLoads([]byte(`{"a":2.0,"b":3.0}`))) {
		t.Fatal("dicts compare unordered and 2 == 2.0")
	}
	if Equal(a, MustLoads([]byte(`{"a":2,"b":true}`))) {
		t.Fatal("3 != True")
	}
	if !Equal(MustLoads([]byte(`[1]`)), MustLoads([]byte(`[true]`))) {
		t.Fatal("1 == True in Python")
	}
}
