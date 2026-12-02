// Package jsonval provides the JSON values of the pipeline's file formats.
// The formats were defined by the pipeline's first, Python implementation, and
// jsonval reproduces its json module closely enough that files and identity
// hashes are byte-identical: insertion-ordered objects, the int/float distinction,
// Python float repr, ensure_ascii escaping and Python's separators.
package jsonval

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// Obj is an insertion-ordered JSON object, like a Python dict.
type Obj struct {
	keys []string
	vals map[string]any
}

// NewObj returns an empty ordered object.
func NewObj() *Obj { return &Obj{vals: map[string]any{}} }

// O builds an object from alternating key/value arguments.
func O(kv ...any) *Obj {
	if len(kv)%2 != 0 {
		panic("jsonval.O: odd number of arguments")
	}
	o := NewObj()
	for i := 0; i < len(kv); i += 2 {
		o.Set(kv[i].(string), kv[i+1])
	}
	return o
}

// Set assigns a key. An existing key keeps its position, as in Python.
func (o *Obj) Set(k string, v any) *Obj {
	if _, ok := o.vals[k]; !ok {
		o.keys = append(o.keys, k)
	}
	o.vals[k] = v
	return o
}

// Get returns the value for k.
func (o *Obj) Get(k string) (any, bool) {
	if o == nil {
		return nil, false
	}
	v, ok := o.vals[k]
	return v, ok
}

// V returns the value for k or nil.
func (o *Obj) V(k string) any {
	if o == nil {
		return nil
	}
	return o.vals[k]
}

// GetOr returns the value for k or def when absent (Python dict.get).
func (o *Obj) GetOr(k string, def any) any {
	if v, ok := o.Get(k); ok {
		return v
	}
	return def
}

// Has reports whether k is present.
func (o *Obj) Has(k string) bool {
	if o == nil {
		return false
	}
	_, ok := o.vals[k]
	return ok
}

// Delete removes k.
func (o *Obj) Delete(k string) {
	if _, ok := o.vals[k]; !ok {
		return
	}
	delete(o.vals, k)
	for i, key := range o.keys {
		if key == k {
			o.keys = append(o.keys[:i], o.keys[i+1:]...)
			break
		}
	}
}

// Keys returns keys in insertion order.
func (o *Obj) Keys() []string {
	if o == nil {
		return nil
	}
	return append([]string(nil), o.keys...)
}

// Len returns the number of keys.
func (o *Obj) Len() int {
	if o == nil {
		return 0
	}
	return len(o.keys)
}

// Copy returns a shallow copy (Python dict(x)).
func (o *Obj) Copy() *Obj {
	c := NewObj()
	for _, k := range o.Keys() {
		c.Set(k, o.vals[k])
	}
	return c
}

// Update merges other into o (Python dict.update).
func (o *Obj) Update(other *Obj) *Obj {
	for _, k := range other.Keys() {
		o.Set(k, other.vals[k])
	}
	return o
}

// Each iterates in insertion order.
func (o *Obj) Each(f func(k string, v any)) {
	for _, k := range o.Keys() {
		f(k, o.vals[k])
	}
}

// MarshalJSON lets Obj be used with encoding/json if ever needed.
func (o *Obj) MarshalJSON() ([]byte, error) { return []byte(Dumps(o)), nil }

// ---------------------------------------------------------------- decoding

// Loads parses JSON like Python's json.loads: objects become *Obj, integers
// int64 (or *big.Int when they overflow), other numbers float64.
func Loads(data []byte) (any, error) {
	data = replacePythonConstants(data)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	v, err := decodeValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("jsonval: extra data after JSON value")
	}
	return v, nil
}

// MustLoads panics on invalid JSON.
func MustLoads(data []byte) any {
	v, err := Loads(data)
	if err != nil {
		panic(err)
	}
	return v
}

const (
	nanSentinel    = "\"\x00pyjson-NaN\x00\""
	infSentinel    = "\"\x00pyjson-Infinity\x00\""
	negInfSentinel = "\"\x00pyjson-NegInfinity\x00\""
)

// replacePythonConstants rewrites NaN/Infinity tokens (accepted by Python)
// outside strings into sentinel strings decoded back to floats.
func replacePythonConstants(data []byte) []byte {
	if !bytes.Contains(data, []byte("NaN")) && !bytes.Contains(data, []byte("Infinity")) {
		return data
	}
	var out bytes.Buffer
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out.WriteByte(c)
			if c == '\\' && i+1 < len(data) {
				i++
				out.WriteByte(data[i])
			} else if c == '"' {
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out.WriteByte(c)
		case bytes.HasPrefix(data[i:], []byte("NaN")):
			out.WriteString(nanSentinel)
			i += 2
		case bytes.HasPrefix(data[i:], []byte("-Infinity")):
			out.WriteString(negInfSentinel)
			i += 8
		case bytes.HasPrefix(data[i:], []byte("Infinity")):
			out.WriteString(infSentinel)
			i += 7
		default:
			out.WriteByte(c)
		}
	}
	return out.Bytes()
}

func decodeValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	return decodeToken(dec, tok)
}

func decodeToken(dec *json.Decoder, tok json.Token) (any, error) {
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			o := NewObj()
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				k, ok := kt.(string)
				if !ok {
					return nil, fmt.Errorf("jsonval: non-string key")
				}
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				o.Set(k, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return o, nil
		case '[':
			list := []any{}
			for dec.More() {
				v, err := decodeValue(dec)
				if err != nil {
					return nil, err
				}
				list = append(list, v)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return list, nil
		}
		return nil, fmt.Errorf("jsonval: unexpected delimiter %v", t)
	case json.Number:
		return parseNumber(string(t))
	case string:
		switch "\"" + t + "\"" {
		case nanSentinel:
			return math.NaN(), nil
		case infSentinel:
			return math.Inf(1), nil
		case negInfSentinel:
			return math.Inf(-1), nil
		}
		return t, nil
	case bool:
		return t, nil
	case nil:
		return nil, nil
	}
	return nil, fmt.Errorf("jsonval: unexpected token %T", tok)
}

func parseNumber(s string) (any, error) {
	if strings.ContainsAny(s, ".eE") {
		return strconv.ParseFloat(s, 64)
	}
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n, nil
	}
	b, ok := new(big.Int).SetString(s, 10)
	if !ok {
		return nil, fmt.Errorf("jsonval: bad integer %q", s)
	}
	return b, nil
}

// ---------------------------------------------------------------- encoding

// Options mirrors the json.dumps keyword arguments used by the project.
type Options struct {
	Indent       int // <0: compact single line
	SortKeys     bool
	EnsureASCII  bool
	ItemSep      string
	KeySep       string
	customSepSet bool
}

// Default returns json.dumps() defaults.
func Default() Options { return Options{Indent: -1, EnsureASCII: true} }

// WithSeparators sets explicit separators (json.dumps separators=).
func (o Options) WithSeparators(item, key string) Options {
	o.ItemSep, o.KeySep, o.customSepSet = item, key, true
	return o
}

// Dumps is json.dumps(v).
func Dumps(v any) string { return DumpsOpts(v, Default()) }

// DumpsSorted is json.dumps(v, sort_keys=True).
func DumpsSorted(v any) string {
	o := Default()
	o.SortKeys = true
	return DumpsOpts(v, o)
}

// DumpsIndent is json.dumps(v, indent=n).
func DumpsIndent(v any, n int) string {
	o := Default()
	o.Indent = n
	return DumpsOpts(v, o)
}

// DumpsOpts encodes v with the given options.
func DumpsOpts(v any, opt Options) string {
	if !opt.customSepSet {
		if opt.Indent >= 0 {
			opt.ItemSep, opt.KeySep = ",", ": "
		} else {
			opt.ItemSep, opt.KeySep = ", ", ": "
		}
	}
	var b strings.Builder
	encode(&b, v, opt, 0)
	return b.String()
}

func newline(b *strings.Builder, opt Options, level int) {
	if opt.Indent < 0 {
		return
	}
	b.WriteByte('\n')
	b.WriteString(strings.Repeat(" ", opt.Indent*level))
}

func encode(b *strings.Builder, v any, opt Options, level int) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		if t {
			b.WriteString("true")
		} else {
			b.WriteString("false")
		}
	case string:
		b.WriteString(QuoteString(t, opt.EnsureASCII))
	case int:
		b.WriteString(strconv.Itoa(t))
	case int64:
		b.WriteString(strconv.FormatInt(t, 10))
	case int32:
		b.WriteString(strconv.FormatInt(int64(t), 10))
	case uint64:
		b.WriteString(strconv.FormatUint(t, 10))
	case *big.Int:
		b.WriteString(t.String())
	case float64:
		b.WriteString(jsonFloat(t))
	case float32:
		b.WriteString(jsonFloat(float64(t)))
	case *Obj:
		if t == nil {
			b.WriteString("null")
			return
		}
		keys := t.Keys()
		if opt.SortKeys {
			sort.Strings(keys)
		}
		encodeObject(b, keys, func(k string) any { return t.vals[k] }, opt, level)
	case []any:
		encodeList(b, len(t), func(i int) any { return t[i] }, opt, level)
	case Tuple:
		encodeList(b, len(t), func(i int) any { return t[i] }, opt, level)
	case json.Number:
		b.WriteString(string(t))
	default:
		rv := reflect.ValueOf(v)
		switch rv.Kind() {
		case reflect.Slice, reflect.Array:
			if rv.Kind() == reflect.Slice && rv.IsNil() {
				b.WriteString("[]")
				return
			}
			encodeList(b, rv.Len(), func(i int) any { return rv.Index(i).Interface() }, opt, level)
		case reflect.Map:
			if rv.Type().Key().Kind() != reflect.String {
				panic(fmt.Sprintf("jsonval: unsupported map key %s", rv.Type().Key()))
			}
			keys := make([]string, 0, rv.Len())
			for _, k := range rv.MapKeys() {
				keys = append(keys, k.String())
			}
			// Go maps have no order; they are always emitted sorted.
			sort.Strings(keys)
			encodeObject(b, keys, func(k string) any {
				return rv.MapIndex(reflect.ValueOf(k).Convert(rv.Type().Key())).Interface()
			}, opt, level)
		case reflect.Pointer:
			if rv.IsNil() {
				b.WriteString("null")
				return
			}
			encode(b, rv.Elem().Interface(), opt, level)
		case reflect.String:
			b.WriteString(QuoteString(rv.String(), opt.EnsureASCII))
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			b.WriteString(strconv.FormatInt(rv.Int(), 10))
		case reflect.Bool:
			encode(b, rv.Bool(), opt, level)
		case reflect.Float64, reflect.Float32:
			b.WriteString(jsonFloat(rv.Float()))
		default:
			panic(fmt.Sprintf("jsonval: cannot encode %T", v))
		}
	}
}

func encodeObject(b *strings.Builder, keys []string, get func(string) any, opt Options, level int) {
	if len(keys) == 0 {
		b.WriteString("{}")
		return
	}
	b.WriteByte('{')
	for i, k := range keys {
		if i > 0 {
			b.WriteString(opt.ItemSep)
		}
		newline(b, opt, level+1)
		b.WriteString(QuoteString(k, opt.EnsureASCII))
		b.WriteString(opt.KeySep)
		encode(b, get(k), opt, level+1)
	}
	newline(b, opt, level)
	b.WriteByte('}')
}

func encodeList(b *strings.Builder, n int, get func(int) any, opt Options, level int) {
	if n == 0 {
		b.WriteString("[]")
		return
	}
	b.WriteByte('[')
	for i := 0; i < n; i++ {
		if i > 0 {
			b.WriteString(opt.ItemSep)
		}
		newline(b, opt, level+1)
		encode(b, get(i), opt, level+1)
	}
	newline(b, opt, level)
	b.WriteByte(']')
}

func jsonFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	}
	return FloatRepr(f)
}

// QuoteString encodes s as a JSON string with Python's escaping rules.
func QuoteString(s string, ensureASCII bool) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		i += size
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		default:
			switch {
			case r < 0x20:
				fmt.Fprintf(&b, `\u%04x`, r)
			case ensureASCII && r > 0x7e:
				if r > 0xffff {
					r1, r2 := utf16.EncodeRune(r)
					fmt.Fprintf(&b, `\u%04x\u%04x`, r1, r2)
				} else {
					fmt.Fprintf(&b, `\u%04x`, r)
				}
			default:
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// FloatRepr reproduces Python's repr(float).
func FloatRepr(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	if f == 0 {
		if math.Signbit(f) {
			return "-0.0"
		}
		return "0.0"
	}
	// Shortest round-trip digits, then Python's layout rules.
	s := strconv.FormatFloat(f, 'e', -1, 64)
	sign := ""
	if s[0] == '-' {
		sign, s = "-", s[1:]
	}
	mant, expPart, _ := strings.Cut(s, "e")
	exp, _ := strconv.Atoi(expPart)
	digits := strings.Replace(mant, ".", "", 1)
	// Python: scientific when exp < -4 or exp >= 16.
	if exp < -4 || exp >= 16 {
		m := digits[:1]
		if len(digits) > 1 {
			m += "." + digits[1:]
		}
		es := "+"
		if exp < 0 {
			es = "-"
			exp = -exp
		}
		return fmt.Sprintf("%s%se%s%02d", sign, m, es, exp)
	}
	var out string
	if exp >= 0 {
		if len(digits) <= exp+1 {
			out = digits + strings.Repeat("0", exp+1-len(digits)) + ".0"
		} else {
			out = digits[:exp+1] + "." + digits[exp+1:]
		}
	} else {
		out = "0." + strings.Repeat("0", -exp-1) + digits
	}
	return sign + out
}
