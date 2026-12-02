// Package authz is the authorization analysis: bounded authorization-
// enforcement analysis where unknown is an explicit result.
package authz

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/support"
)

// A bounded GitHub Actions expression evaluator.
// Unsupported syntax stays unknown.

type unknownType struct{}

// Unknown is the UNKNOWN sentinel (distinct from nil/None, true and false).
var Unknown any = &unknownType{}

// IsUnknown reports v is Unknown.
func IsUnknown(v any) bool { return v == Unknown }

var token = regexp.MustCompile(`^` + support.TranslatePattern(`\s*(?:(\&\&|\|\||==|!=|[!(),])|('(?:[^']|'')*')|([A-Za-z_][A-Za-z0-9_.-]*)|([0-9]+))`))

func truth(v any) any {
	switch t := v.(type) {
	case nil:
		return false
	case bool:
		return t
	case int64:
		return t != 0
	case float64:
		return t != 0
	case string:
		return t != ""
	}
	if v == Unknown {
		return Unknown
	}
	return true
}

func logical(op string, a, b any) any {
	a, b = truth(a), truth(b)
	if op == "&&" {
		if a == false || b == false {
			return false
		}
		if a == Unknown || b == Unknown {
			return Unknown
		}
		return true
	}
	if a == true || b == true {
		return true
	}
	if a == Unknown || b == Unknown {
		return Unknown
	}
	return false
}

type node struct {
	op    string // literal, reference, not, call, &&, ||, ==, !=
	value any
	name  string
	args  []*node
	l, r  *node
}

type parseError struct{ msg string }

// Expression is a parsed condition.
type Expression struct {
	tokens     []string
	pos        int
	statusUsed bool
	tree       *node
}

func fail(msg string) { panic(parseError{msg}) }

// NewExpression parses text; it panics with parseError on unsupported syntax.
func NewExpression(text string) *Expression {
	text = support.Strip(text)
	if strings.HasPrefix(text, "${{") && strings.HasSuffix(text, "}}") && len(text) >= 5 {
		text = support.Strip(text[3 : len(text)-2])
	} else if text == "${{}}" {
		text = ""
	}
	e := &Expression{}
	for pos := 0; pos < len(text); {
		m := token.FindStringSubmatchIndex(text[pos:])
		if m == nil {
			fail("unsupported expression syntax")
		}
		for g := 1; g <= 4; g++ {
			if m[2*g] >= 0 {
				e.tokens = append(e.tokens, text[pos+m[2*g]:pos+m[2*g+1]])
				break
			}
		}
		pos += m[1]
	}
	e.tree = e.parse(0)
	if e.pos != len(e.tokens) {
		fail("trailing expression")
	}
	return e
}

// CheckExpression returns false when text does not parse.
func CheckExpression(text string) (ok bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, isParse := r.(parseError); !isParse {
				panic(r)
			}
			ok = false
		}
	}()
	NewExpression(text)
	return true
}

func (e *Expression) take() string {
	if e.pos >= len(e.tokens) {
		fail("incomplete expression")
	}
	t := e.tokens[e.pos]
	e.pos++
	return t
}

var precedence = map[string]int{"||": 1, "&&": 2, "==": 3, "!=": 3}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func (e *Expression) parse(minimum int) *node {
	t := e.take()
	var left *node
	switch {
	case t == "!":
		left = &node{op: "not", l: e.parse(4)}
	case t == "(":
		left = e.parse(0)
		if e.take() != ")" {
			fail("unclosed expression")
		}
	case strings.HasPrefix(t, "'"):
		left = &node{op: "literal", value: strings.ReplaceAll(t[1:len(t)-1], "''", "'")}
	case t == "true":
		left = &node{op: "literal", value: true}
	case t == "false":
		left = &node{op: "literal", value: false}
	case t == "null":
		left = &node{op: "literal", value: nil}
	case isDigits(t):
		n, err := strconv.ParseInt(t, 10, 64)
		if err != nil {
			fail("integer overflow")
		}
		left = &node{op: "literal", value: n}
	default:
		if e.pos < len(e.tokens) && e.tokens[e.pos] == "(" {
			e.take()
			var args []*node
			if e.pos < len(e.tokens) && e.tokens[e.pos] != ")" {
				for {
					args = append(args, e.parse(0))
					if e.pos >= len(e.tokens) || e.tokens[e.pos] != "," {
						break
					}
					e.take()
				}
			}
			if e.take() != ")" {
				fail("unclosed call")
			}
			switch t {
			case "always", "success", "failure", "cancelled":
				e.statusUsed = true
			}
			left = &node{op: "call", name: t, args: args}
		} else {
			left = &node{op: "reference", name: t}
		}
	}
	for e.pos < len(e.tokens) {
		p, ok := precedence[e.tokens[e.pos]]
		if !ok || p < minimum {
			break
		}
		op := e.take()
		left = &node{op: op, l: left, r: e.parse(precedence[op] + 1)}
	}
	return left
}

// Status holds success/failure/cancelled values (bool or Unknown).
type Status map[string]any

// DefaultStatus is dict(success=True,failure=False,cancelled=False).
func DefaultStatus() Status { return Status{"success": true, "failure": false, "cancelled": false} }

// Context maps expression references to values.
type Context map[string]any

func sameType(a, b any) bool {
	switch a.(type) {
	case nil:
		return b == nil
	case bool:
		_, ok := b.(bool)
		return ok
	case int64:
		_, ok := b.(int64)
		return ok
	case string:
		_, ok := b.(string)
		return ok
	}
	return false
}

// Evaluate evaluates the expression under context and status.
func (e *Expression) Evaluate(context Context, status Status) any {
	var ev func(n *node) any
	ev = func(n *node) any {
		switch n.op {
		case "literal":
			return n.value
		case "reference":
			if v, ok := context[n.name]; ok {
				return v
			}
			return Unknown
		case "not":
			v := truth(ev(n.l))
			if v == Unknown {
				return Unknown
			}
			return !v.(bool)
		case "call":
			switch n.name {
			case "always", "success", "failure", "cancelled":
				if len(n.args) == 0 {
					if n.name == "always" {
						return true
					}
					v, ok := status[n.name]
					if !ok {
						panic(&support.Error{Kind: "KeyError", Msg: "'" + n.name + "'"})
					}
					return v
				}
			}
			args := make([]any, len(n.args))
			allStrings := true
			for i, a := range n.args {
				args[i] = ev(a)
				if _, ok := args[i].(string); !ok {
					allStrings = false
				}
			}
			if (n.name == "startsWith" || n.name == "endsWith" || n.name == "contains") && len(args) == 2 && allStrings {
				a, b := strings.ToLower(args[0].(string)), strings.ToLower(args[1].(string))
				switch n.name {
				case "startsWith":
					return strings.HasPrefix(a, b)
				case "endsWith":
					return strings.HasSuffix(a, b)
				}
				return strings.Contains(a, b)
			}
			return Unknown
		}
		a, b := ev(n.l), ev(n.r)
		if n.op == "&&" || n.op == "||" {
			return logical(n.op, a, b)
		}
		if a == Unknown || b == Unknown {
			return Unknown
		}
		// Only same-type comparisons modeled. GitHub's mixed-type coercions
		// are deliberately not guessed.
		if !sameType(a, b) {
			return Unknown
		}
		var equal bool
		if s, ok := a.(string); ok {
			equal = strings.ToLower(s) == strings.ToLower(b.(string))
		} else {
			equal = a == b
		}
		if n.op == "==" {
			return equal
		}
		return !equal
	}
	value := truth(ev(e.tree))
	if e.statusUsed {
		return value
	}
	return logical("&&", status["success"], value)
}

// Evaluate is conditions.evaluate(text, context, status).
func Evaluate(text string, context Context, status Status) (result any) {
	if text == "" {
		return status["success"]
	}
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(parseError); !ok {
				panic(r)
			}
			result = Unknown
		}
	}()
	return NewExpression(text).Evaluate(context, status)
}
