package support

import (
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsSpace is str.isspace() for one rune.
func IsSpace(r rune) bool {
	switch {
	case r >= '\t' && r <= '\r', r >= 0x1c && r <= 0x1f, r == ' ', r == 0x85:
		return true
	}
	return r > 0x7f && unicode.In(r, unicode.Z)
}

// Strip is str.strip().
func Strip(s string) string { return strings.TrimFunc(s, IsSpace) }

// LStrip is str.lstrip(chars).
func LStrip(s, chars string) string { return strings.TrimLeft(s, chars) }

// RStrip is str.rstrip(chars).
func RStrip(s, chars string) string { return strings.TrimRight(s, chars) }

// SplitLines is str.splitlines() (line boundaries removed).
func SplitLines(s string) []string {
	var out []string
	start := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch r {
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, s[start:i])
			i += size
			start = i
		case '\r':
			out = append(out, s[start:i])
			i += size
			if i < len(s) && s[i] == '\n' {
				i++
			}
			start = i
		default:
			i += size
		}
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// Split is str.split() without arguments (runs of whitespace).
func Split(s string) []string { return strings.FieldsFunc(s, IsSpace) }

// Casefold approximates str.casefold() (full folding for the cases that
// matter for identifiers; ASCII and common Latin letters fold identically).
func Casefold(s string) string {
	s = strings.ToLower(s)
	return strings.ReplaceAll(s, "ß", "ss")
}

// LastRunes returns the last n code points (Python s[-n:]).
func LastRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[len(r)-n:])
}

// Quote is urllib.parse.quote(s, safe=safe).
func Quote(s, safe string) string {
	const always = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-~"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if strings.IndexByte(always, c) >= 0 || (c < 0x80 && strings.IndexByte(safe, c) >= 0) {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

// FnmatchCase is fnmatch.fnmatchcase(name, pat).
func FnmatchCase(name, pat string) bool {
	return regexp.MustCompile(fnmatchTranslate(pat)).MatchString(name)
}

// fnmatchTranslate converts a shell glob to RE2 like Python's fnmatch.translate (anchored, (?s)).
func fnmatchTranslate(pat string) string {
	runes := []rune(pat)
	var b strings.Builder
	b.WriteString(`(?s)^`)
	for i := 0; i < len(runes); {
		c := runes[i]
		i++
		switch c {
		case '*':
			for i < len(runes) && runes[i] == '*' {
				i++
			}
			b.WriteString(`.*`)
		case '?':
			b.WriteString(`.`)
		case '[':
			j := i
			if j < len(runes) && runes[j] == '!' {
				j++
			}
			if j < len(runes) && runes[j] == ']' {
				j++
			}
			for j < len(runes) && runes[j] != ']' {
				j++
			}
			if j >= len(runes) {
				b.WriteString(`\[`)
				continue
			}
			stuff := string(runes[i:j])
			i = j + 1
			if stuff == "" {
				b.WriteString(`[^\s\S]`) // empty set never matches
				continue
			}
			if stuff == "!" {
				b.WriteString(`.`)
				continue
			}
			neg := false
			if stuff[0] == '!' {
				neg = true
				stuff = stuff[1:]
			}
			var cls strings.Builder
			for _, r := range stuff {
				switch r {
				case '\\', '[', ']', '^':
					cls.WriteByte('\\')
					cls.WriteRune(r)
				default:
					cls.WriteRune(r)
				}
			}
			if neg {
				b.WriteString("[^" + cls.String() + "]")
			} else {
				b.WriteString("[" + cls.String() + "]")
			}
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString(`$`)
	return b.String()
}

// NormPath is posixpath.normpath.
func NormPath(p string) string {
	if p == "" {
		return "."
	}
	initial := 0
	if strings.HasPrefix(p, "/") {
		initial = 1
		if strings.HasPrefix(p, "//") && !strings.HasPrefix(p, "///") {
			initial = 2
		}
	}
	var comps []string
	for _, c := range strings.Split(p, "/") {
		if c == "" || c == "." {
			continue
		}
		if c != ".." || (initial == 0 && len(comps) == 0) || (len(comps) > 0 && comps[len(comps)-1] == "..") {
			comps = append(comps, c)
		} else if len(comps) > 0 {
			comps = comps[:len(comps)-1]
		}
	}
	out := strings.Repeat("/", initial) + strings.Join(comps, "/")
	if out == "" {
		return "."
	}
	return out
}

// PosixJoin is posixpath.join(a, b).
func PosixJoin(a, b string) string {
	if strings.HasPrefix(b, "/") {
		return b
	}
	if a == "" || strings.HasSuffix(a, "/") {
		return a + b
	}
	return a + "/" + b
}
