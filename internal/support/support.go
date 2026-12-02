// Package support is the pipeline's small runtime: project-root discovery,
// command-line arguments, hashing, JSON file I/O, subprocesses, CSV, regular
// expressions and timestamps.
//
// The pipeline was first written in Python, and its file formats, CSV and
// regular-expression dialects, error kinds and number formatting follow that
// implementation exactly, so that outputs are byte-identical to the recorded
// evaluation runs. Comments name the Python behaviour a helper reproduces.
package support

import (
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
)

// Root returns the fritkot-v2 project root. It honours FRITKOT_PROJECT_ROOT and
// otherwise walks up from the working directory (then from the executable)
// until it finds the shared CodeQL query packs.
func Root() string {
	if r := os.Getenv("FRITKOT_PROJECT_ROOT"); r != "" {
		abs, _ := filepath.Abs(r)
		return abs
	}
	starts := []string{}
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if exe, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(exe))
	}
	for _, dir := range starts {
		for d := dir; ; d = filepath.Dir(d) {
			if IsDir(filepath.Join(d, "prototypes", "codeql-planner", "queries")) {
				return d
			}
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	panic("support: cannot locate the fritkot-v2 project root; set FRITKOT_PROJECT_ROOT")
}

// IsDir reports whether p is an existing directory.
func IsDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

// IsFile reports whether p is an existing regular file (following links).
func IsFile(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular()
}

// Exists reports whether p exists.
func Exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

// IsSymlink reports whether p is a symbolic link.
func IsSymlink(p string) bool {
	st, err := os.Lstat(p)
	return err == nil && st.Mode()&os.ModeSymlink != 0
}

// Size returns the size of p (0 when missing).
func Size(p string) int64 {
	st, err := os.Stat(p)
	if err != nil {
		return 0
	}
	return st.Size()
}

// NonEmpty reports p exists with nonzero size (Python: exists() and st_size).
func NonEmpty(p string) bool { return Exists(p) && Size(p) > 0 }

// Must panics on error; the prototypes abort on any unexpected I/O failure.
func Must(err error) {
	if err != nil {
		panic(err)
	}
}

// Must1 returns v or panics.
func Must1[T any](v T, err error) T {
	Must(err)
	return v
}

// Errorf raises a Python-style exception (ValueError, RuntimeError, ...).
type Error struct {
	Kind string
	Msg  string
}

func (e *Error) Error() string { return e.Kind + ": " + e.Msg }

// ValueError panics with a ValueError.
func ValueError(format string, args ...any) {
	panic(&Error{"ValueError", fmt.Sprintf(format, args...)})
}

// RuntimeError panics with a RuntimeError.
func RuntimeError(format string, args ...any) {
	panic(&Error{"RuntimeError", fmt.Sprintf(format, args...)})
}

// Catch runs f and converts a panic into an error (Python try/except Exception).
func Catch(f func()) (err error) {
	defer func() {
		if r := recover(); r != nil {
			switch t := r.(type) {
			case error:
				err = t
			default:
				err = fmt.Errorf("%v", t)
			}
		}
	}()
	f()
	return nil
}

// ErrorMessage is str(exc) for a caught error.
func ErrorMessage(err error) string {
	var pe *Error
	if errors.As(err, &pe) {
		return pe.Msg
	}
	return err.Error()
}

// ---------------------------------------------------------------- hashing

// SHA256Bytes returns the hex digest of b.
func SHA256Bytes(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// SHA256 returns hashlib.sha256(Path(p).read_bytes()).hexdigest().
func SHA256(p string) string { return SHA256Bytes(Must1(os.ReadFile(p))) }

// GitBlobSHA1 returns the git blob id of content.
func GitBlobSHA1(content []byte) string {
	h := sha1.New()
	fmt.Fprintf(h, "blob %d\x00", len(content))
	h.Write(content)
	return hex.EncodeToString(h.Sum(nil))
}

// Digest is sha256(json.dumps(value, sort_keys=True)).
func Digest(value any) string { return SHA256Bytes([]byte(jsonval.DumpsSorted(value))) }

// Identity is prefix+'_'+Digest(value)[:n].
func Identity(prefix string, value any, n int) string { return prefix + "_" + Digest(value)[:n] }

// ---------------------------------------------------------------- JSON files

// ReadJSON is json.loads(Path(p).read_text()).
func ReadJSON(p string) any { return jsonval.MustLoads(Must1(os.ReadFile(p))) }

// ReadObj reads a JSON object file.
func ReadObj(p string) *jsonval.Obj { return jsonval.AsObj(ReadJSON(p)) }

// WriteJSON writes json.dumps(v, indent=2)+"\n", creating parents.
func WriteJSON(p string, v any) {
	WriteText(p, jsonval.DumpsIndent(v, 2)+"\n")
}

// WriteText writes s, creating parent directories.
func WriteText(p, s string) {
	Must(os.MkdirAll(filepath.Dir(p), 0o755))
	Must(os.WriteFile(p, []byte(s), 0o644))
}

// WriteTextNoParents writes s without creating parents (Path.write_text).
func WriteTextNoParents(p, s string) { Must(os.WriteFile(p, []byte(s), 0o644)) }

// ReadText returns the file content.
func ReadText(p string) string { return string(Must1(os.ReadFile(p))) }

// MkdirExclusive is Path.mkdir(parents=True, exist_ok=False).
func MkdirExclusive(p string) {
	if Exists(p) {
		panic(&Error{"FileExistsError", fmt.Sprintf("[Errno 17] File exists: '%s'", p)})
	}
	Must(os.MkdirAll(p, 0o755))
}

// CopyFile copies a regular file preserving mode and modification time (copy2).
func CopyFile(src, dst string) {
	data := Must1(os.ReadFile(src))
	st := Must1(os.Stat(src))
	Must(os.WriteFile(dst, data, st.Mode().Perm()))
	Must(os.Chtimes(dst, st.ModTime(), st.ModTime()))
}

// CopyTree copies a directory recursively (shutil.copytree, target must not exist).
func CopyTree(src, dst string) {
	if Exists(dst) {
		panic(&Error{"FileExistsError", fmt.Sprintf("[Errno 17] File exists: '%s'", dst)})
	}
	Must(filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, info.Mode().Perm()|0o700)
		}
		CopyFile(p, target)
		return nil
	}))
}

// ---------------------------------------------------------------- processes

// Result is a finished subprocess (text mode, universal newlines).
type Result struct {
	Stdout, Stderr string
	ReturnCode     int
}

// UniversalNewlines mimics Python's text-mode decoding.
func UniversalNewlines(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.ReplaceAll(s, "\r", "\n")
}

// Run executes argv in dir with an optional stdin and timeout.
func Run(dir string, argv []string, stdin string, timeout time.Duration) (Result, error) {
	ctx := context.Background()
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Dir = dir
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return Result{}, &Error{"TimeoutExpired", fmt.Sprintf("Command '%v' timed out after %v seconds", argv, timeout.Seconds())}
	}
	res := Result{Stdout: UniversalNewlines(out.String()), Stderr: UniversalNewlines(errb.String())}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			res.ReturnCode = ee.ExitCode()
			return res, nil
		}
		return res, &Error{"FileNotFoundError", err.Error()}
	}
	return res, nil
}

// Command is the planner's command(): run in ROOT, write stdout+stderr to log,
// and raise unless the exit status is allowed (default: 0 only).
func Command(root string, argv []string, log string, allowed ...int) Result {
	if len(allowed) == 0 {
		allowed = []int{0}
	}
	res, err := Run(root, argv, "", 1200*time.Second)
	if err != nil {
		panic(err)
	}
	WriteText(log, res.Stdout+res.Stderr)
	for _, a := range allowed {
		if res.ReturnCode == a {
			return res
		}
	}
	RuntimeError("exit %d; see %s", res.ReturnCode, log)
	return res
}

// CheckOutput is subprocess.check_output(argv, text=True).
func CheckOutput(argv []string, stdin string) string {
	res, err := Run("", argv, stdin, 0)
	if err != nil {
		panic(err)
	}
	if res.ReturnCode != 0 {
		panic(&Error{"CalledProcessError", fmt.Sprintf("Command '%v' returned non-zero exit status %d.", argv, res.ReturnCode)})
	}
	return res.Stdout
}

// ---------------------------------------------------------------- time

// NowISO is datetime.now(timezone.utc).isoformat().
func NowISO() string { return ISOFormat(time.Now().UTC()) }

// ISOFormat renders t like Python's isoformat() for an aware UTC datetime.
func ISOFormat(t time.Time) string {
	base := t.Format("2006-01-02T15:04:05")
	if us := t.Nanosecond() / 1000; us != 0 {
		base += fmt.Sprintf(".%06d", us)
	}
	return base + "+00:00"
}

// OutputBytes runs argv and returns raw stdout bytes (no newline translation),
// raising like subprocess.run(check=True) on failure.
func OutputBytes(argv []string) []byte {
	cmd := exec.Command(argv[0], argv[1:]...)
	var errb bytes.Buffer
	cmd.Stderr = &errb
	out, err := cmd.Output()
	if err != nil {
		panic(&Error{"CalledProcessError", fmt.Sprintf("Command '%v' failed: %v", argv, err)})
	}
	return out
}
