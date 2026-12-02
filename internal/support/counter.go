package support

import (
	"math"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
)

// Counter is collections.Counter with insertion-ordered keys of any
// comparable-by-repr value (strings, ints, tuples).
type Counter struct {
	keys   []any
	counts map[string]int
	index  map[string]int
}

// NewCounter returns an empty Counter.
func NewCounter() *Counter { return &Counter{counts: map[string]int{}, index: map[string]int{}} }

func keyOf(k any) string { return jsonval.Repr(k) }

// Add increments key by n.
func (c *Counter) Add(k any, n int) {
	s := keyOf(k)
	if _, ok := c.index[s]; !ok {
		c.index[s] = len(c.keys)
		c.keys = append(c.keys, k)
	}
	c.counts[s] += n
}

// Inc increments key by one.
func (c *Counter) Inc(k any) { c.Add(k, 1) }

// Get returns the count (0 when absent).
func (c *Counter) Get(k any) int { return c.counts[keyOf(k)] }

// Keys returns keys in insertion order.
func (c *Counter) Keys() []any { return c.keys }

// Len returns the number of distinct keys.
func (c *Counter) Len() int { return len(c.keys) }

// KV is one counter entry.
type KV struct {
	Key   any
	Count int
}

// MostCommon is Counter.most_common(): count descending, insertion order on ties.
func (c *Counter) MostCommon() []KV {
	out := make([]KV, len(c.keys))
	for i, k := range c.keys {
		out[i] = KV{k, c.counts[keyOf(k)]}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	return out
}

// Repr is repr(Counter(...)).
func (c *Counter) Repr() string {
	if len(c.keys) == 0 {
		return "Counter()"
	}
	parts := []string{}
	for _, kv := range c.MostCommon() {
		parts = append(parts, jsonval.Repr(kv.Key)+": "+jsonval.Repr(int64(kv.Count)))
	}
	return "Counter({" + strings.Join(parts, ", ") + "})"
}

// DictRepr is repr(dict(counter)) (insertion order).
func (c *Counter) DictRepr() string {
	parts := []string{}
	for _, k := range c.keys {
		parts = append(parts, jsonval.Repr(k)+": "+jsonval.Repr(int64(c.counts[keyOf(k)])))
	}
	return "{" + strings.Join(parts, ", ") + "}"
}

// Obj converts a string-keyed counter to an ordered JSON object (dict(counter)).
func (c *Counter) Obj() *jsonval.Obj {
	o := jsonval.NewObj()
	for _, k := range c.keys {
		o.Set(jsonval.Str(k), int64(c.counts[keyOf(k)]))
	}
	return o
}

// MostCommonRepr is repr(counter.most_common()).
func (c *Counter) MostCommonRepr() string {
	parts := []string{}
	for _, kv := range c.MostCommon() {
		parts = append(parts, "("+jsonval.Repr(kv.Key)+", "+jsonval.Repr(int64(kv.Count))+")")
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

// Median is statistics.median for ints: an int for odd lengths, else a float.
func Median(xs []int) any {
	s := append([]int(nil), xs...)
	sort.Ints(s)
	n := len(s)
	if n%2 == 1 {
		return int64(s[n/2])
	}
	return float64(s[n/2-1]+s[n/2]) / 2
}

// MedianFloat is statistics.median over floats.
func MedianFloat(xs []float64) float64 {
	s := append([]float64(nil), xs...)
	sort.Float64s(s)
	n := len(s)
	if n == 0 {
		return math.NaN()
	}
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}
