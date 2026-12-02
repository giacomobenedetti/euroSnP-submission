package jsonval

import (
	"fmt"
	"math"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"unicode"
)

// Value semantics over decoded JSON values (truthiness, equality, ordering
// and str/repr), following Python's rules like the rest of jsonval.

// Truthy is Python's bool(v).
func Truthy(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case string:
		return t != ""
	case int:
		return t != 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	case *big.Int:
		return t.Sign() != 0
	case *Obj:
		return t != nil && t.Len() > 0
	case []any:
		return len(t) > 0
	}
	rv := reflect.ValueOf(v)
	switch rv.Kind() {
	case reflect.Slice, reflect.Map, reflect.Array:
		return rv.Len() > 0
	case reflect.Pointer:
		return !rv.IsNil()
	}
	return true
}

// numeric returns v as a float/int pair when v is a Python number (bool counts).
func numeric(v any) (f float64, i *big.Int, isFloat bool, ok bool) {
	switch t := v.(type) {
	case bool:
		if t {
			return 1, big.NewInt(1), false, true
		}
		return 0, big.NewInt(0), false, true
	case int:
		return float64(t), big.NewInt(int64(t)), false, true
	case int64:
		return float64(t), big.NewInt(t), false, true
	case *big.Int:
		f, _ := new(big.Float).SetInt(t).Float64()
		return f, t, false, true
	case float64:
		return t, nil, true, true
	}
	return 0, nil, false, false
}

// Equal is Python's == for JSON-like values (1 == 1.0 == True, dicts unordered).
func Equal(a, b any) bool {
	af, ai, aFloat, aNum := numeric(a)
	bf, bi, bFloat, bNum := numeric(b)
	if aNum || bNum {
		if !(aNum && bNum) {
			return false
		}
		if !aFloat && !bFloat {
			return ai.Cmp(bi) == 0
		}
		return af == bf
	}
	switch at := a.(type) {
	case nil:
		return b == nil
	case string:
		bt, ok := b.(string)
		return ok && at == bt
	case *Obj:
		bt, ok := b.(*Obj)
		if !ok || at.Len() != bt.Len() {
			return false
		}
		for _, k := range at.Keys() {
			bv, ok := bt.Get(k)
			if !ok || !Equal(at.V(k), bv) {
				return false
			}
		}
		return true
	case []any:
		bt, ok := b.([]any)
		if !ok || len(at) != len(bt) {
			return false
		}
		for i := range at {
			if !Equal(at[i], bt[i]) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

// Str is Python's str(v).
func Str(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return Repr(v)
}

// Repr is Python's repr(v) for JSON-like values.
func Repr(v any) string {
	switch t := v.(type) {
	case nil:
		return "None"
	case bool:
		if t {
			return "True"
		}
		return "False"
	case string:
		return stringRepr(t)
	case int:
		return strconv.Itoa(t)
	case int64:
		return strconv.FormatInt(t, 10)
	case *big.Int:
		return t.String()
	case float64:
		return FloatRepr(t)
	case *Obj:
		parts := []string{}
		for _, k := range t.Keys() {
			parts = append(parts, stringRepr(k)+": "+Repr(t.V(k)))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = Repr(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case Tuple:
		parts := make([]string, len(t))
		for i, x := range t {
			parts[i] = Repr(x)
		}
		if len(t) == 1 {
			return "(" + parts[0] + ",)"
		}
		return "(" + strings.Join(parts, ", ") + ")"
	}
	return fmt.Sprint(v)
}

func stringRepr(s string) string {
	quote := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, "\"") {
		quote = '"'
	}
	var b strings.Builder
	b.WriteByte(quote)
	for _, r := range s {
		switch {
		case r == rune(quote) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r != ' ' && !unicode.IsPrint(r):
			switch {
			case r < 0x100:
				fmt.Fprintf(&b, `\x%02x`, r)
			case r < 0x10000:
				fmt.Fprintf(&b, `\u%04x`, r)
			default:
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte(quote)
	return b.String()
}

// ---------------------------------------------------------------- accessors

// AsObj returns v as *Obj or nil.
func AsObj(v any) *Obj {
	o, _ := v.(*Obj)
	return o
}

// AsList returns v as []any or nil.
func AsList(v any) []any {
	l, _ := v.([]any)
	return l
}

// AsString returns v as a string or "".
func AsString(v any) string {
	s, _ := v.(string)
	return s
}

// IsString reports whether v is a string.
func IsString(v any) bool { _, ok := v.(string); return ok }

// IsInt reports whether v is a Python int (bool excluded).
func IsInt(v any) bool {
	switch v.(type) {
	case int, int64, *big.Int:
		return true
	}
	return false
}

// IsBool reports whether v is a bool.
func IsBool(v any) bool { _, ok := v.(bool); return ok }

// AsInt returns an integer value (bools and integral floats included).
func AsInt(v any) int64 {
	switch t := v.(type) {
	case bool:
		if t {
			return 1
		}
		return 0
	case int:
		return int64(t)
	case int64:
		return t
	case float64:
		return int64(t)
	case *big.Int:
		return t.Int64()
	}
	return 0
}

// AsFloat returns a numeric value as float64.
func AsFloat(v any) float64 {
	f, _, _, ok := numeric(v)
	if !ok {
		return math.NaN()
	}
	return f
}

// Path walks nested objects; missing keys yield nil.
func Path(v any, keys ...string) any {
	for _, k := range keys {
		o := AsObj(v)
		if o == nil {
			return nil
		}
		v = o.V(k)
	}
	return v
}

// Strings converts a list of strings to []any.
func Strings(xs []string) []any {
	out := make([]any, len(xs))
	for i, x := range xs {
		out[i] = x
	}
	return out
}

// Tuple is a Python tuple: it repr()s as (a, b) and encodes as a JSON list.
type Tuple []any

// CompareValues orders values like Python's < for str/int/float/tuple/list.
func CompareValues(a, b any) int {
	switch at := a.(type) {
	case Tuple:
		return compareSeq([]any(at), []any(b.(Tuple)))
	case []any:
		return compareSeq(at, b.([]any))
	case string:
		bs := b.(string)
		switch {
		case at < bs:
			return -1
		case at > bs:
			return 1
		}
		return 0
	case nil:
		return 0
	}
	af, bf := AsFloat(a), AsFloat(b)
	switch {
	case af < bf:
		return -1
	case af > bf:
		return 1
	}
	return 0
}

func compareSeq(a, b []any) int {
	for i := 0; i < len(a) && i < len(b); i++ {
		if c := CompareValues(a[i], b[i]); c != 0 {
			return c
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// DeepCopy is copy.deepcopy for JSON-like values.
func DeepCopy(v any) any {
	switch t := v.(type) {
	case *Obj:
		c := NewObj()
		for _, k := range t.Keys() {
			c.Set(k, DeepCopy(t.V(k)))
		}
		return c
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = DeepCopy(x)
		}
		return out
	}
	return v
}
