package support

import (
	"regexp"
	"strings"
	"sync"
)

// Python's \w, \d and \s are Unicode-aware for str patterns, and \s also
// includes \v and \x1c-\x1f. RE2's classes are ASCII-only, so translate them.
const (
	uWord  = `\p{L}\p{N}_`
	uDigit = `\p{Nd}`
	uSpace = `\t\n\v\f\r\x{1c}-\x{1f}\x{85}\p{Z}`
)

// TranslatePattern converts a Python regular expression to RE2 syntax for the
// constructs the project uses. Unsupported constructs make Compile panic.
func TranslatePattern(p string) string {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '\\' && i+1 < len(p) {
			n := p[i+1]
			i++
			switch n {
			case 'w', 'd', 's':
				cls := map[byte]string{'w': uWord, 'd': uDigit, 's': uSpace}[n]
				if inClass {
					b.WriteString(cls)
				} else {
					b.WriteString("[" + cls + "]")
				}
			case 'W', 'D', 'S':
				if inClass {
					panic("support: negated class escape inside a character class is unsupported: " + p)
				}
				cls := map[byte]string{'W': uWord, 'D': uDigit, 'S': uSpace}[n]
				b.WriteString("[^" + cls + "]")
			case 'Z':
				b.WriteString(`\z`)
			default:
				b.WriteByte('\\')
				b.WriteByte(n)
			}
			continue
		}
		switch {
		case c == '[' && !inClass:
			inClass = true
			b.WriteByte(c)
			// A leading ']' or '^]' is literal in both dialects.
			if i+1 < len(p) && p[i+1] == '^' {
				i++
				b.WriteByte('^')
			}
			if i+1 < len(p) && p[i+1] == ']' {
				i++
				b.WriteString(`\]`)
			}
		case c == ']' && inClass:
			inClass = false
			b.WriteByte(c)
		case c == '(' && !inClass && strings.HasPrefix(p[i:], "(?P<"):
			b.WriteString("(?P<")
			i += 3
		case c == '(' && !inClass && (strings.HasPrefix(p[i:], "(?=") || strings.HasPrefix(p[i:], "(?!") || strings.HasPrefix(p[i:], "(?<")):
			panic("support: lookaround is unsupported by RE2: " + p)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

var cache sync.Map

// Re compiles (and caches) a Python pattern with optional inline flags such as "s" or "i".
func Re(pattern string, flags ...string) *regexp.Regexp {
	key := strings.Join(flags, "") + "\x00" + pattern
	if r, ok := cache.Load(key); ok {
		return r.(*regexp.Regexp)
	}
	src := TranslatePattern(pattern)
	if f := strings.Join(flags, ""); f != "" {
		src = "(?" + f + ")" + src
	}
	r := regexp.MustCompile(src)
	cache.Store(key, r)
	return r
}

// FullMatch is re.fullmatch: groups (index 0 = whole match) or nil.
func FullMatch(pattern, s string, flags ...string) []string {
	r := Re(`^(?:`+pattern+`)$`, flags...)
	return r.FindStringSubmatch(s)
}

// Search is re.search: groups or nil.
func Search(pattern, s string, flags ...string) []string {
	return Re(pattern, flags...).FindStringSubmatch(s)
}

// Match is re.match (anchored at the start only).
func Match(pattern, s string, flags ...string) []string {
	return Re(`^(?:`+pattern+`)`, flags...).FindStringSubmatch(s)
}

// FindAll is re.findall: whole matches, the single group, or group tuples.
func FindAll(pattern, s string, flags ...string) [][]string {
	r := Re(pattern, flags...)
	return r.FindAllStringSubmatch(s, -1)
}

// FindAllGroup returns re.findall results for a pattern with exactly one group.
func FindAllGroup(pattern, s string, flags ...string) []string {
	var out []string
	for _, m := range FindAll(pattern, s, flags...) {
		if len(m) > 1 {
			out = append(out, m[1])
		} else {
			out = append(out, m[0])
		}
	}
	return out
}

// Sub is re.sub with a literal replacement (no backreferences).
func Sub(pattern, repl, s string, flags ...string) string {
	return Re(pattern, flags...).ReplaceAllLiteralString(s, repl)
}
