package support

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
)

func typeName(v any) string {
	switch v.(type) {
	case nil:
		return "NoneType"
	case string:
		return "str"
	case bool:
		return "bool"
	case int, int64:
		return "int"
	case float64:
		return "float"
	case []any:
		return "list"
	case *jsonval.Obj:
		return "dict"
	}
	return fmt.Sprintf("%T", v)
}

// Get is v.get(key, def) and raises AttributeError when v is not a dict.
func Get(v any, key string, def any) any {
	o, ok := v.(*jsonval.Obj)
	if !ok || o == nil {
		panic(&Error{"AttributeError", fmt.Sprintf("'%s' object has no attribute 'get'", typeName(v))})
	}
	return o.GetOr(key, def)
}

// Item is v[key] for a dict and raises KeyError/TypeError like Python.
func Item(v any, key string) any {
	o, ok := v.(*jsonval.Obj)
	if !ok || o == nil {
		panic(&Error{"TypeError", fmt.Sprintf("'%s' object is not subscriptable", typeName(v))})
	}
	x, ok := o.Get(key)
	if !ok {
		panic(&Error{"KeyError", "'" + key + "'"})
	}
	return x
}

// Obj is Item(...) asserted to a dict.
func Obj(v any, key string) *jsonval.Obj { return jsonval.AsObj(Item(v, key)) }

// Iter iterates a Python iterable decoded from JSON: list items, dict keys or string characters.
func Iter(v any) []any {
	switch t := v.(type) {
	case []any:
		return t
	case *jsonval.Obj:
		return jsonval.Strings(t.Keys())
	case string:
		out := []any{}
		for _, r := range t {
			out = append(out, string(r))
		}
		return out
	case nil:
		panic(&Error{"TypeError", "'NoneType' object is not iterable"})
	}
	panic(&Error{"TypeError", fmt.Sprintf("'%s' object is not iterable", typeName(v))})
}

// In is Python's `x in container`.
func In(x, container any) bool {
	switch t := container.(type) {
	case *jsonval.Obj:
		s, ok := x.(string)
		return ok && t.Has(s)
	case string:
		s, ok := x.(string)
		if !ok {
			panic(&Error{"TypeError", "'in <string>' requires string as left operand"})
		}
		return len(s) == 0 || indexOf(t, s) >= 0
	}
	for _, v := range Iter(container) {
		if jsonval.Equal(v, x) {
			return true
		}
	}
	return false
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

// Head returns xs[:n].
func Head(xs []any, n int) []any {
	if len(xs) > n {
		return xs[:n]
	}
	return xs
}

// StringSet is a Python set of strings.
type StringSet map[string]bool

// Add inserts values.
func (s StringSet) Add(xs ...string) {
	for _, x := range xs {
		s[x] = true
	}
}

// Sorted returns sorted(s).
func (s StringSet) Sorted() []string {
	out := make([]string, 0, len(s))
	for x := range s {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}

// Minus returns s - {xs}.
func (s StringSet) Minus(xs ...string) StringSet {
	out := StringSet{}
	for x := range s {
		out[x] = true
	}
	for _, x := range xs {
		delete(out, x)
	}
	return out
}

// SortedStrings returns a sorted copy.
func SortedStrings(xs []string) []string {
	out := append([]string(nil), xs...)
	sort.Strings(out)
	return out
}

// SortPaths sorts slash-separated relative paths like sorted() over pathlib Paths
// (component-wise comparison).
func SortPaths(paths []string) {
	sort.Slice(paths, func(i, j int) bool {
		a, b := strings.Split(paths[i], "/"), strings.Split(paths[j], "/")
		for k := 0; k < len(a) && k < len(b); k++ {
			if a[k] != b[k] {
				return a[k] < b[k]
			}
		}
		return len(a) < len(b)
	})
}
