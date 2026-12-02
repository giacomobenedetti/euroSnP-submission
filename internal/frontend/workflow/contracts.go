package workflow

import (
	"path"
	"regexp"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/model"
	"gopkg.in/yaml.v3"
)

var releaseRef = regexp.MustCompile(`^v([0-9]+)(?:\.[0-9]+){0,2}$`)

// Contracts are scoped to an entire action identity and a reviewed release
// family. Unknown owners, branch refs and unresolved commit refs remain opaque.
func actionContract(uses, identity string, majors ...string) bool {
	parts := strings.Split(strings.TrimSpace(uses), "@")
	if len(parts) != 2 || !strings.EqualFold(parts[0], identity) {
		return false
	}
	match := releaseRef.FindStringSubmatch(parts[1])
	return len(match) == 2 && containsString(majors, match[1])
}

func literal(value string) bool {
	return !strings.Contains(value, "${{") && !strings.ContainsAny(value, "\n\r")
}

func containsString(values []string, value string) bool {
	for _, candidate := range values {
		if candidate == value {
			return true
		}
	}
	return false
}

func (wf *parsedWorkflow) diagnostic(code, detail string, source *model.SourceRef) {
	wf.diagnostics = append(wf.diagnostics, model.Diagnostic{Severity: "warning", Code: code, Detail: detail, Source: source})
}

func workflowRunActivities(on *yaml.Node) []string {
	wr := field(on, "workflow_run")
	if wr == nil {
		return nil
	}
	types := field(wr, "types")
	if types == nil {
		// GitHub's default includes completed. Preserve actual configured types
		// when present rather than unconditionally inventing completed.
		return []string{"completed", "requested", "in_progress"}
	}
	if types.Kind == yaml.ScalarNode && literal(types.Value) {
		return []string{types.Value}
	}
	var activities []string
	if types.Kind == yaml.SequenceNode {
		for _, item := range types.Content {
			if item.Kind == yaml.ScalarNode && literal(item.Value) {
				activities = append(activities, item.Value)
			}
		}
	}
	return activities
}

func supportedDownload(dl download, wf *parsedWorkflow) bool {
	if !literal(dl.name) {
		return false
	}
	uses := dl.step.model.Uses.Raw
	inputs := dl.step.with
	if actionContract(uses, "dawidd6/action-download-artifact", "2", "6") {
		// These inputs change selection, extraction or side effects. Their
		// general semantics are outside the exact-run literal-name contract.
		for _, key := range []string{"pr", "commit", "branch", "ref", "run_number", "workflow_conclusion"} {
			if scalar(field(inputs, key)) != "" {
				return false
			}
		}
		for _, key := range []string{"name_is_regexp", "skip_unpack", "dry_run"} {
			if raw := strings.TrimSpace(scalar(field(inputs, key))); raw != "" && raw != "false" {
				return false
			}
		}
		return sameRepository(scalar(field(inputs, "repo")))
	}
	if actionContract(uses, "actions/download-artifact", "4") {
		if scalar(field(inputs, "github-token")) == "" || scalar(field(inputs, "pattern")) != "" || scalar(field(inputs, "artifact-ids")) != "" {
			return false
		}
		return sameRepository(scalar(field(inputs, "repository")))
	}
	return false
}

func sameRepository(raw string) bool {
	return raw == "" || regexp.MustCompile(`^\$\{\{\s*github\.repository\s*\}\}$`).MatchString(strings.TrimSpace(raw))
}

// workspacePath uses component identity (not substring matching), rejecting
// paths whose origin depends on expressions, absolute paths, tilde expansion
// or traversal outside the workspace. POSIX runner paths are the current scope.
func workspacePath(raw string) (string, bool) {
	if raw == "" {
		return ".", true
	}
	if !literal(raw) || strings.ContainsAny(raw, "\\~\x00") || path.IsAbs(raw) {
		return "", false
	}
	clean := path.Clean(raw)
	return clean, clean != ".." && !strings.HasPrefix(clean, "../")
}

func artifactContains(dl download, up upload, file string) bool {
	if strings.TrimSpace(file) == "" {
		return false
	}
	root, ok := workspacePath(scalar(field(dl.step.with, "path")))
	if !ok {
		return false
	}
	// Both reviewed downloaders place all-artifact downloads under a named
	// subdirectory and named single-artifact downloads directly under path.
	merged := ""
	if actionContract(dl.step.model.Uses.Raw, "actions/download-artifact", "4") {
		merged = scalar(field(dl.step.with, "merge-multiple"))
	}
	if merged != "" && merged != "true" && merged != "false" {
		return false
	}
	if dl.name == "" && merged != "true" {
		artifact, valid := workspacePath(up.name)
		if !valid || artifact == "." || strings.Contains(artifact, "/") {
			return false
		}
		root = path.Join(root, artifact)
	}
	reader, ok := workspacePath(file)
	return ok && reader != "." && reader != root && (root == "." || strings.HasPrefix(reader, root+"/"))
}

// Unknown intermediate operations may overwrite artifact bytes or outputs or
// validate them. Withhold both the sink and absent-validation assertion until
// an explicit contract exists for that interval.
func transparentInterval(job *parsedJob, download, reader, sink *parsedStep) bool {
	for _, step := range job.steps {
		if step.model.Index > download.model.Index && step.model.Index < sink.model.Index && step != reader {
			return false
		}
	}
	return true
}

type truth int

const (
	unknown truth = iota
	no
	yes
)

// A positive guard result means satisfiable under one shared, explicit
// success/failure context, not a claim that a run already happened. Other
// expressions remain unknown. Producer needs failures and fork refs are
// modeled attacker-profile assumptions; labels and arbitrary outputs are not.
type guardContext struct {
	producer bool
	outcome  string
}

func possibleGuardStatus(producer bool, guards ...string) string {
	uncertain := false
	for _, outcome := range []string{"success", "failure"} {
		state := guardSet(guardContext{producer, outcome}, guards...)
		if state == yes {
			return "allowed"
		}
		uncertain = uncertain || state == unknown
	}
	if uncertain {
		return "unknown"
	}
	return "blocked"
}

func feasibleChain(up upload, dl download, reader, sink *parsedStep) bool {
	for _, outcome := range []string{"success", "failure"} {
		producer := guardContext{true, outcome}
		consumer := guardContext{false, outcome}
		if guardSet(producer, up.job.model.If.Raw, up.step.model.If.Raw) == yes &&
			guardSet(consumer, dl.job.model.If.Raw, dl.step.model.If.Raw, reader.model.If.Raw, sink.model.If.Raw) == yes {
			return true
		}
	}
	return false
}

func guardSet(context guardContext, guards ...string) truth {
	result := yes
	for _, guard := range guards {
		state := evaluateGuard(guard, context)
		if state == no {
			return no
		}
		if state == unknown {
			result = unknown
		}
	}
	return result
}

func evaluateGuard(raw string, context guardContext) truth {
	expression := strings.TrimSpace(raw)
	if strings.HasPrefix(expression, "${{") && strings.HasSuffix(expression, "}}") {
		expression = strings.TrimSpace(expression[3 : len(expression)-2])
	}
	return guardExpression(expression, context)
}

func guardExpression(expression string, context guardContext) truth {
	expression = strings.TrimSpace(expression)
	// Split only outside strings and parentheses so precedence is preserved.
	for _, operator := range []string{"||", "&&"} {
		if left, right, ok := splitBoolean(expression, operator); ok {
			a, b := guardExpression(left, context), guardExpression(right, context)
			if operator == "&&" {
				if a == no || b == no {
					return no
				}
				if a == yes && b == yes {
					return yes
				}
			} else {
				if a == yes || b == yes {
					return yes
				}
				if a == no && b == no {
					return no
				}
			}
			return unknown
		}
	}
	if strings.HasPrefix(expression, "(") && strings.HasSuffix(expression, ")") && outerParentheses(expression) {
		return guardExpression(expression[1:len(expression)-1], context)
	}
	if strings.HasPrefix(expression, "!") && !strings.HasPrefix(expression, "!=") {
		state := guardExpression(expression[1:], context)
		if state == yes {
			return no
		}
		if state == no {
			return yes
		}
		return unknown
	}
	switch expression {
	case "", "true", "always()":
		return yes
	case "false":
		return no
	}
	if !context.producer {
		match := regexp.MustCompile(`^github\.event\.workflow_run\.conclusion\s*(==|!=)\s*'(success|failure)'$`).FindStringSubmatch(expression)
		if len(match) == 3 {
			if (context.outcome == match[2]) == (match[1] == "==") {
				return yes
			}
			return no
		}
	}
	if context.producer {
		if regexp.MustCompile(`^contains\(\s*needs\.\*\.result\s*,\s*'failure'\s*\)$`).MatchString(expression) {
			if context.outcome == "failure" {
				return yes
			}
			return no
		}
		match := regexp.MustCompile(`^github\.ref\s*(==|!=)\s*'(refs/heads/[^']+)'$`).FindStringSubmatch(expression)
		if len(match) == 3 {
			// Under a fork PR event the ref is refs/pull/<id>/merge, not a branch.
			if match[1] == "!=" {
				return yes
			}
			return no
		}
	}
	return unknown
}

func splitBoolean(expression, operator string) (string, string, bool) {
	depth := 0
	var quote byte
	for i := 0; i < len(expression); i++ {
		c := expression[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '(' {
			depth++
		}
		if c == ')' {
			depth--
		}
		if depth == 0 && strings.HasPrefix(expression[i:], operator) {
			return expression[:i], expression[i+len(operator):], true
		}
	}
	return "", "", false
}

func outerParentheses(expression string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(expression); i++ {
		c := expression[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		if c == '(' {
			depth++
		}
		if c == ')' {
			depth--
			if depth == 0 && i != len(expression)-1 {
				return false
			}
		}
	}
	return depth == 0 && quote == 0
}
