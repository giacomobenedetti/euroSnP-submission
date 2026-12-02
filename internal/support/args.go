package support

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Args is a minimal argparse: --name value, --name=value, store_true flags,
// repeated (append) options, choices, required options and interspersed
// positionals.
type Args struct {
	prog, desc  string
	opts        map[string]*opt
	order       []string
	positionals []string
	values      map[string][]string
	pos         map[string]string
	set         map[string]bool
}

type opt struct {
	name, help, def string
	flag, required  bool
	repeat          bool
	choices         []string
}

// NewArgs starts a parser.
func NewArgs(prog, desc string) *Args {
	return &Args{prog: prog, desc: desc, opts: map[string]*opt{}, values: map[string][]string{}, pos: map[string]string{}, set: map[string]bool{}}
}

func (a *Args) add(o *opt) *Args { a.opts[o.name] = o; a.order = append(a.order, o.name); return a }

// String declares --name with a default.
func (a *Args) String(name, def, help string) *Args {
	return a.add(&opt{name: name, def: def, help: help})
}

// Required declares a required --name.
func (a *Args) Required(name, help string) *Args {
	return a.add(&opt{name: name, required: true, help: help})
}

// Flag declares a store_true --name.
func (a *Args) Flag(name, help string) *Args { return a.add(&opt{name: name, flag: true, help: help}) }

// Append declares a repeatable --name.
func (a *Args) Append(name, help string) *Args {
	return a.add(&opt{name: name, repeat: true, help: help})
}

// Choice declares --name restricted to choices.
func (a *Args) Choice(name, def string, choices []string, help string) *Args {
	return a.add(&opt{name: name, def: def, choices: choices, help: help})
}

// Positional declares a required positional argument.
func (a *Args) Positional(name string) *Args { a.positionals = append(a.positionals, name); return a }

func (a *Args) usage() string {
	var b strings.Builder
	fmt.Fprintf(&b, "usage: %s", a.prog)
	for _, n := range a.order {
		o := a.opts[n]
		switch {
		case o.flag:
			fmt.Fprintf(&b, " [--%s]", n)
		case o.required:
			fmt.Fprintf(&b, " --%s %s", n, strings.ToUpper(strings.ReplaceAll(n, "-", "_")))
		default:
			fmt.Fprintf(&b, " [--%s %s]", n, strings.ToUpper(strings.ReplaceAll(n, "-", "_")))
		}
	}
	for _, p := range a.positionals {
		fmt.Fprintf(&b, " %s", p)
	}
	b.WriteString("\n")
	if a.desc != "" {
		b.WriteString("\n" + a.desc + "\n")
	}
	return b.String()
}

func (a *Args) fail(msg string) {
	fmt.Fprint(os.Stderr, a.usage())
	fmt.Fprintf(os.Stderr, "%s: error: %s\n", a.prog, msg)
	os.Exit(2)
}

// Parse parses argv (without the program name).
func (a *Args) Parse(argv []string) *Args {
	var positional []string
	for i := 0; i < len(argv); i++ {
		arg := argv[i]
		if arg == "-h" || arg == "--help" {
			fmt.Print(a.usage())
			os.Exit(0)
		}
		if arg == "--" {
			positional = append(positional, argv[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "--") {
			positional = append(positional, arg)
			continue
		}
		name, value, hasValue := strings.Cut(arg[2:], "=")
		o, ok := a.opts[name]
		if !ok {
			// argparse accepts unambiguous prefixes.
			var matches []string
			for k := range a.opts {
				if strings.HasPrefix(k, name) {
					matches = append(matches, k)
				}
			}
			sort.Strings(matches)
			if len(matches) != 1 {
				a.fail("unrecognized arguments: " + arg)
			}
			o = a.opts[matches[0]]
		}
		if o.flag {
			if hasValue {
				a.fail("argument --" + o.name + ": ignored explicit argument '" + value + "'")
			}
			a.set[o.name] = true
			continue
		}
		if !hasValue {
			if i+1 >= len(argv) {
				a.fail("argument --" + o.name + ": expected one argument")
			}
			i++
			value = argv[i]
		}
		if o.choices != nil && !contains(o.choices, value) {
			a.fail(fmt.Sprintf("argument --%s: invalid choice: '%s' (choose from %s)", o.name, value, quoteList(o.choices)))
		}
		if o.repeat {
			a.values[o.name] = append(a.values[o.name], value)
		} else {
			a.values[o.name] = []string{value}
		}
		a.set[o.name] = true
	}
	var missing []string
	for _, n := range a.order {
		if a.opts[n].required && !a.set[n] {
			missing = append(missing, "--"+n)
		}
	}
	if len(positional) > len(a.positionals) {
		a.fail("unrecognized arguments: " + strings.Join(positional[len(a.positionals):], " "))
	}
	for i, p := range a.positionals {
		if i < len(positional) {
			a.pos[p] = positional[i]
		} else {
			missing = append(missing, p)
		}
	}
	if len(missing) > 0 {
		a.fail("the following arguments are required: " + strings.Join(missing, ", "))
	}
	return a
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func quoteList(xs []string) string {
	q := make([]string, len(xs))
	for i, x := range xs {
		q[i] = "'" + x + "'"
	}
	return strings.Join(q, ", ")
}

// Get returns the option value (or default).
func (a *Args) Get(name string) string {
	if v, ok := a.values[name]; ok {
		return v[len(v)-1]
	}
	if o, ok := a.opts[name]; ok {
		return o.def
	}
	return a.pos[name]
}

// IsSet reports whether the option was given.
func (a *Args) IsSet(name string) bool { return a.set[name] }

// Bool returns a store_true flag.
func (a *Args) Bool(name string) bool { return a.set[name] }

// List returns an append option's values (nil when absent).
func (a *Args) List(name string) []string { return a.values[name] }

// Int parses an integer option.
func (a *Args) Int(name string) int {
	n, err := strconv.Atoi(strings.TrimSpace(a.Get(name)))
	if err != nil {
		a.fail(fmt.Sprintf("argument --%s: invalid int value: '%s'", name, a.Get(name)))
	}
	return n
}

// Path returns the option as an absolute, symlink-resolved path (Path.resolve()).
func (a *Args) Path(name string) string {
	v := a.Get(name)
	if v == "" {
		return ""
	}
	return Resolve(v)
}

// Resolve is Path(p).resolve() (non-strict).
func Resolve(p string) string {
	abs, err := filepath.Abs(p)
	if err != nil {
		return p
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		return r
	}
	// Resolve the existing prefix, as Python's non-strict resolve does.
	dir, base := filepath.Split(abs)
	dir = filepath.Clean(dir)
	if dir == abs {
		return abs
	}
	return filepath.Join(Resolve(dir), base)
}

// Main runs f and reports an uncaught error as "Kind: message" on stderr
// with exit status 1.
func Main(f func()) {
	if err := Catch(f); err != nil {
		var msg string
		if pe, ok := err.(*Error); ok {
			msg = pe.Kind + ": " + pe.Msg
		} else {
			msg = "Error: " + err.Error()
		}
		fmt.Fprintln(os.Stderr, msg)
		os.Exit(1)
	}
}
