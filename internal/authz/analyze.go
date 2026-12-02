package authz

// Authorization analysis of one repository.
//
// Bounded authorization-enforcement analysis. Unknown is an explicit result.
// Uses CodeQL artifact observations, source-located YAML, and byte-pinned reviewed
// verifier contracts. Does not execute downloaded code or assume a helper is a
// verifier because of its name. Outcomes concern explicit counterfactual events.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Here is prototypes/authorization.
func Here(root string) string { return filepath.Join(root, "prototypes", "authorization") }

// YAMLHelper is the source-located YAML parser binary.
func YAMLHelper(root string) string { return filepath.Join(root, ".cache/fritkot-authorization-yaml") }

func val(n any, def any) any {
	if o, ok := n.(*jsonval.Obj); ok {
		return o.GetOr("value", def)
	}
	return def
}

func sval(n any) string { return jsonval.Str(val(n, "")) }

func field(n any, k string) any {
	return support.Get(support.Get(n, "map", jsonval.NewObj()), k, jsonval.NewObj())
}

func mapping(n any) *jsonval.Obj {
	out := jsonval.NewObj()
	m := jsonval.AsObj(support.Get(n, "map", jsonval.NewObj()))
	for _, k := range m.Keys() {
		out.Set(k, val(m.V(k), ""))
	}
	return out
}

func mget(m *jsonval.Obj, k string) string { return jsonval.Str(m.GetOr(k, "")) }

// Ident is 'op_'+sha256(sorted json)[:16].
func Ident(x any) string { return support.Identity("op", x, 16) }

// Expr strips a surrounding ${{ }}.
func Expr(x any) string {
	s := jsonval.Str(x)
	if m := support.FullMatch(`\s*\$\{\{\s*(.*?)\s*\}\}\s*`, s, "s"); m != nil {
		return support.Strip(m[1])
	}
	return support.Strip(s)
}

// Snapshot hashes regular .yml/.yaml files in .github/workflows.
func Snapshot(root string) *jsonval.Obj {
	out := jsonval.NewObj()
	entries, err := os.ReadDir(filepath.Join(root, ".github/workflows"))
	if err != nil {
		panic(&support.Error{Kind: "FileNotFoundError", Msg: err.Error()})
	}
	for _, e := range entries {
		p := filepath.Join(root, ".github/workflows", e.Name())
		if s := planner.Suffix(e.Name()); support.IsFile(p) && (s == ".yml" || s == ".yaml") {
			out.Set(".github/workflows/"+e.Name(), support.SHA256(p))
		}
	}
	return out
}

func scenario(valid bool) Context {
	pick := func(good, bad string) string {
		if valid {
			return good
		}
		return bad
	}
	return Context{"github.repository": "base/repo", "github.event.workflow_run.event": "pull_request",
		"github.event.workflow_run.conclusion":                "success",
		"github.event.workflow_run.head_repository.full_name": pick("base/repo", "fork/repo"),
		"github.event.workflow_run.actor.login":               pick("dependabot[bot]", "contributor"),
		"github.event.workflow_run.head_branch":               pick("dependabot/pkg", "contributor-change")}
}

type tok struct{ kind, variable, scope string }

func tokens(script string) []tok {
	// Operation discovery is lexical. It is not a general shell/JS interpreter.
	var result []tok
	if support.Search(`gh\s+api\b`, script) != nil {
		if support.Search(`issues/[^\s"']+/comments`, script) != nil {
			result = append(result, tok{"pr_comment", "PR", "pull-requests"})
		}
		if support.Search(`/check-runs\b`, script) != nil {
			result = append(result, tok{"check_run", "HEAD_SHA", "checks"})
		}
	}
	if support.Search(`git\s+push\s+origin`, script) != nil {
		result = append(result, tok{"branch_write", "HEAD_BRANCH", "contents"})
	}
	return result
}

// outputs maps step id -> output name -> origin dict.
type outputs = *jsonval.Obj

func sourceOf(raw any, env *jsonval.Obj, outs outputs) *jsonval.Obj {
	r := Expr(raw)
	if m := support.FullMatch(`steps\.([\w-]+)\.outputs\.([\w-]+)`, r); m != nil {
		step := jsonval.AsObj(outs.GetOr(m[1], jsonval.NewObj()))
		if item := step.V(m[2]); jsonval.Truthy(item) {
			return jsonval.AsObj(item)
		}
		if item := step.V("*"); jsonval.Truthy(item) {
			return jsonval.AsObj(item).Copy().Set("field", m[2])
		}
		return jsonval.O("kind", "unknown")
	}
	if m := support.FullMatch(`(?:\$\{?(\w+)\}?|(?:Number\()?process\.env\.(\w+)\)?)`, r); m != nil {
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if env.Has(name) {
			return sourceOf(env.V(name), jsonval.NewObj(), outs)
		}
		return jsonval.O("kind", "unknown")
	}
	if strings.HasPrefix(r, "github.event.workflow_run.") {
		return jsonval.O("kind", "event", "field", r)
	}
	if r == "github.repository" {
		return jsonval.O("kind", "base_repo")
	}
	return jsonval.O("kind", "unknown")
}

func pathParts(p string) []string {
	var parts []string
	for _, x := range strings.Split(p, "/") {
		if x != "" && x != "." {
			parts = append(parts, x)
		}
	}
	return parts
}

func contractFor(step any, index int, steps []any, context string, contracts []any, outs outputs, artifactPaths []string) *jsonval.Obj {
	run := sval(field(step, "run"))
	env := mapping(field(step, "env"))
	digest := support.SHA256Bytes([]byte(run))
	line := support.Item(step, "line")
	extend := func(c *jsonval.Obj, sha string) *jsonval.Obj {
		return c.Copy().Set("index", int64(index)).Set("id", val(field(step, "id"), "")).Set("source_line", line).Set("source_sha256", sha)
	}
	envMatches := func(m *jsonval.Obj) bool {
		for _, k := range m.Keys() {
			if Expr(env.GetOr(k, "")) != jsonval.Str(m.V(k)) {
				return false
			}
		}
		return true
	}
	for _, x := range contracts {
		c := jsonval.AsObj(x)
		if !jsonval.Equal(c.V("kind"), "inline") || !jsonval.Equal(c.V("sha256"), digest) {
			continue
		}
		// The contract is about specified input bindings, not arbitrary env.
		if !envMatches(jsonval.AsObj(c.V("authority_env"))) {
			continue
		}
		ok := true
		meta := jsonval.AsObj(c.V("metadata_env"))
		for _, k := range meta.Keys() {
			v := env.GetOr(k, "")
			if !jsonval.Equal(sourceOf(v, jsonval.NewObj(), outs).V("kind"), "artifact") || !strings.HasSuffix(Expr(v), ".outputs."+jsonval.Str(meta.V(k))) {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		return extend(c, digest)
	}
	m := support.FullMatch(`\s*node\s+([A-Za-z0-9_./-]+)\s*`, run)
	if m == nil {
		return nil
	}
	invoked := m[1]
	for _, x := range contracts {
		c := jsonval.AsObj(x)
		if !jsonval.Equal(c.V("kind"), "helper") {
			continue
		}
		helper := filepath.Join(context, jsonval.Str(c.V("path")))
		if !support.IsFile(helper) || support.IsSymlink(helper) || support.SHA256(helper) != jsonval.Str(c.V("sha256")) {
			continue
		}
		if !envMatches(jsonval.AsObj(c.V("authority_env"))) {
			continue
		}
		meta := mget(env, "META_PATH")
		inPaths := false
		for _, p := range artifactPaths {
			if p == "" || strings.HasPrefix(meta, p+"/") {
				inPaths = true
			}
		}
		hasDotDot := false
		for _, part := range pathParts(meta) {
			if part == ".." {
				hasDotDot = true
			}
		}
		if meta == "" || strings.Contains(meta, "${{") || hasDotDot || !inPaths {
			continue
		}
		anyArtifact := false
		for _, k := range outs.Keys() {
			if jsonval.Equal(support.Get(jsonval.AsObj(outs.V(k)).GetOr("*", jsonval.NewObj()), "kind", nil), "artifact") {
				anyArtifact = true
			}
		}
		if !anyArtifact {
			continue
		}
		trusted := false
		for _, checkout := range steps[:index] {
			uses := strings.ToLower(strings.SplitN(sval(field(checkout, "uses")), "@", 2)[0])
			args := mapping(field(checkout, "with"))
			prefix := strings.TrimRight(mget(args, "path"), "/")
			if uses != "actions/checkout" || prefix == "" || invoked != prefix+"/"+jsonval.Str(c.V("path")) {
				continue
			}
			if r := mget(args, "repository"); r != "" && r != "${{ github.repository }}" {
				continue
			}
			if r := mget(args, "ref"); r != "" && r != "${{ github.sha }}" {
				continue
			}
			// A conditionally skipped checkout does not establish helper origin.
			if jsonval.Truthy(val(field(checkout, "if"), "")) {
				continue
			}
			trusted = true
		}
		if trusted {
			return extend(c, jsonval.Str(c.V("sha256")))
		}
	}
	return nil
}

type choice struct {
	score     int
	bad, good Context
	b, g      any
}

func copyContext(c Context) Context {
	out := Context{}
	for k, v := range c {
		out[k] = v
	}
	return out
}

func jobContexts(condition string) (Context, Context, any, any) {
	var choices []choice
	for _, conclusion := range []string{"success", "failure", "neutral", "cancelled", "timed_out"} {
		bad, good := scenario(false), scenario(true)
		bad["github.event.workflow_run.conclusion"] = conclusion
		good["github.event.workflow_run.conclusion"] = conclusion
		b := Evaluate(condition, bad, DefaultStatus())
		g := Evaluate(condition, good, DefaultStatus())
		score := 0
		if g == true {
			score += 4
		}
		if b == true {
			score += 2
		}
		if g == Unknown {
			score++
		}
		choices = append(choices, choice{score, bad, good, b, g})
	}
	best := choices[0]
	for _, c := range choices[1:] {
		if c.score > best.score {
			best = c
		}
	}
	return best.bad, best.good, best.b, best.g
}

func gate(step any, checker *jsonval.Obj, valid bool, index int, allSteps []any, base Context) any {
	context := copyContext(base)
	status := DefaultStatus()
	for _, st := range allSteps {
		sid := sval(field(st, "id"))
		values := [][2]string{{"pr_number", "99"}, {"head_sha", strings.Repeat("b", 40)}, {"changed_lines", "1"}, {"skip", "false"}, {"present", "true"}, {"changed", "true"}}
		if valid {
			values[0][1], values[1][1] = "42", strings.Repeat("a", 40)
		}
		for _, nv := range values {
			context[fmt.Sprintf("steps.%s.outputs.%s", sid, nv[0])] = nv[1]
		}
	}
	if checker != nil {
		cindex := int(jsonval.AsInt(checker.V("index")))
		cstep := allSteps[cindex]
		activation := Evaluate(sval(field(cstep, "if")), context, status)
		coe := val(field(cstep, "continue-on-error"), "false")
		if !jsonval.Equal(coe, "true") && !jsonval.Equal(coe, "false") {
			return Unknown
		}
		var outcome, conclusion any
		switch {
		case cindex >= index:
			outcome, conclusion = "", ""
		case activation == Unknown:
			outcome, conclusion = Unknown, Unknown
		case activation == false:
			outcome, conclusion = "skipped", "skipped"
		default:
			if valid {
				outcome = "success"
			} else {
				outcome = "failure"
			}
			if valid || jsonval.Equal(coe, "true") {
				conclusion = "success"
			} else {
				conclusion = "failure"
			}
			if valid && jsonval.Equal(checker.V("kind"), "inline") && context["github.event.workflow_run.head_repository.full_name"] != context["github.repository"] {
				outcome, conclusion = Unknown, Unknown // reviewed fork lookup is not guaranteed to resolve
			}
		}
		id := jsonval.Str(checker.V("id"))
		context["steps."+id+".outcome"] = outcome
		context["steps."+id+".conclusion"] = conclusion
		if conclusion == Unknown {
			status["success"], status["failure"] = Unknown, Unknown
		} else {
			status["success"] = conclusion != "failure"
			status["failure"] = conclusion == "failure"
		}
	}
	return Evaluate(sval(field(step, "if")), context, status)
}

func noneIfUnknown(v any) any {
	if v == Unknown {
		return nil
	}
	return v
}

type found struct {
	kind  string
	raw   string
	scope string
}

// Analyze is analyze(root, evidence, context, contracts).
func Analyze(projectRoot, root, evidence, context string, contracts []any) *jsonval.Obj {
	hashes := Snapshot(root)
	original := support.ReadObj(filepath.Join(evidence, "model.json"))
	if !jsonval.Equal(hashes, original.V("input_hashes")) {
		support.ValueError("CodeQL evidence does not match exact workflow snapshot")
	}
	ast := jsonval.AsObj(jsonval.MustLoads([]byte(support.CheckOutput([]string{YAMLHelper(projectRoot), root}, ""))))
	var artifactRows [][]string
	for _, r := range support.ReadCSVBody(filepath.Join(evidence, "StudyExposure.csv")) {
		if len(r) > 0 && r[0] == "potential_untrusted_artifact_download" {
			artifactRows = append(artifactRows, r)
		}
	}
	modelSHA := support.SHA256(filepath.Join(evidence, "model.json"))
	operations, diagnostics := []any{}, []any{}
	files := jsonval.AsObj(ast.V("files"))
	for _, file := range files.Keys() {
		doc := files.V(file)
		jobs := jsonval.AsObj(support.Get(field(doc, "jobs"), "map", jsonval.NewObj()))
		for _, job := range jobs.Keys() {
			jn := jobs.V(job)
			if jsonval.Truthy(field(jn, "uses")) {
				diagnostics = append(diagnostics, jsonval.O("file", file, "job", job, "reason", "reusable-job-outside-local-model"))
				continue
			}
			steps := jsonval.AsList(support.Get(field(jn, "steps"), "items", []any{}))
			outs := jsonval.NewObj()
			var checkers []*jsonval.Obj
			jobIf := sval(field(jn, "if"))
			badContext, goodContext, badJob, goodJob := jobContexts(jobIf)
			var paths []string
			for _, r := range artifactRows {
				if r[1] == file && r[2] == job {
					paths = append(paths, strings.TrimRight(strings.ReplaceAll(r[4], "GITHUB_WORKSPACE/", ""), "/"))
				}
			}
			if len(paths) == 0 {
				continue
			}
			permissions := field(jn, "permissions")
			if !jsonval.Truthy(permissions) {
				permissions = field(doc, "permissions")
			}
			pm := mapping(permissions)
			for index, st := range steps {
				sid := sval(field(st, "id"))
				run := sval(field(st, "run"))
				uses := strings.ToLower(strings.SplitN(sval(field(st, "uses")), "@", 2)[0])
				env := mapping(field(doc, "env")).Update(mapping(field(jn, "env"))).Update(mapping(field(st, "env")))
				args := mapping(field(st, "with"))
				checker := contractFor(st, index, steps, context, contracts, outs, paths)
				if checker != nil {
					checkers = append(checkers, checker)
					if jsonval.Equal(checker.V("kind"), "helper") && sid != "" {
						o := jsonval.NewObj()
						for _, name := range jsonval.AsList(checker.V("outputs")) {
							n := jsonval.Str(name)
							o.Set(n, jsonval.O("kind", "verified", "field", n, "verifier", sid))
						}
						outs.Set(sid, o)
					}
				}
				if sid != "" && uses == "juliangruber/read-file-action" {
					for _, p := range paths {
						if p == "" || strings.HasPrefix(strings.TrimLeft(mget(args, "path"), "./"), strings.TrimLeft(p, "./")+"/") {
							outs.Set(sid, jsonval.O("content", jsonval.O("kind", "artifact", "field", "content", "reader", sid)))
							break
						}
					}
				}
				if sid != "" && run != "" && strings.Contains(run, "$GITHUB_OUTPUT") && support.Search(`\bjq\b|\bcat\b|readFileSync`, run) != nil {
					for _, p := range paths {
						if p == "" || strings.Contains(run, p) {
							outs.Set(sid, jsonval.O("*", jsonval.O("kind", "artifact", "field", "metadata", "reader", sid, "abstraction", "file-read-output-taint-overapproximation")))
							break
						}
					}
				}
				var discovered []found
				for _, t := range tokens(run) {
					raw := mget(env, t.variable)
					if t.kind == "branch_write" && raw == "" {
						if m := support.Search(`HEAD:\s*(\$\{\{.*?\}\})`, run); m != nil {
							raw = m[1]
						}
					}
					discovered = append(discovered, found{t.kind, raw, t.scope})
				}
				if uses == "peter-evans/create-or-update-comment" {
					discovered = append(discovered, found{"pr_comment", mget(args, "issue-number"), "pull-requests"})
				}
				if uses == "actions/github-script" {
					script := mget(args, "script")
					if support.Search(`github\.rest\.issues\.createComment\s*\(`, script) != nil {
						raw := ""
						if m := support.Search(`issue_number:\s*(\$\{\{.*?\}\}|Number\(process\.env\.\w+\)|process\.env\.\w+)`, script); m != nil {
							raw = m[1]
						}
						discovered = append(discovered, found{"pr_comment", raw, "pull-requests"})
					}
				}
				for _, f := range discovered {
					src := sourceOf(f.raw, env, outs)
					wanted := "head_ref"
					switch f.kind {
					case "pr_comment":
						wanted = "pr_number"
					case "check_run":
						wanted = "head_sha"
					}
					var relevant *jsonval.Obj
					for i := len(checkers) - 1; i >= 0; i-- {
						c := checkers[i]
						if (jsonval.Equal(src.V("kind"), "verified") && jsonval.Equal(src.V("verifier"), c.V("id")) && jsonval.Equal(src.V("field"), wanted)) ||
							(jsonval.Equal(src.V("kind"), "artifact") && jsonval.Equal(src.V("field"), wanted) && support.In(wanted, c.V("binds"))) {
							relevant = c
							break
						}
					}
					bad := gate(st, relevant, false, index, steps, badContext)
					good := gate(st, relevant, true, index, steps, goodContext)
					conditionEvaluations := jsonval.O("mismatch_step", noneIfUnknown(bad), "valid_step", noneIfUnknown(good),
						"mismatch_job", noneIfUnknown(badJob), "valid_job", noneIfUnknown(goodJob))
					if badJob == false {
						bad = false
					}
					if goodJob == false {
						good = false
					}
					if badJob == Unknown && bad == true {
						bad = Unknown
					}
					if goodJob == Unknown && good == true {
						good = Unknown
					}
					forkContext := copyContext(goodContext)
					forkContext["github.event.workflow_run.head_repository.full_name"] = "fork/repo"
					forkContext["github.event.workflow_run.actor.login"] = "contributor"
					forkContext["github.event.workflow_run.head_branch"] = "contributor-change"
					forkJob := Evaluate(jobIf, forkContext, DefaultStatus())
					forkGood := gate(st, relevant, true, index, steps, forkContext)
					if forkJob == false {
						forkGood = false
					} else if forkJob == Unknown && forkGood == true {
						forkGood = Unknown
					}
					var status string
					switch {
					case bad == false:
						status = "mismatch_blocked"
					case relevant != nil && bad == true:
						status = "mismatch_write_possible"
					default:
						status = "binding_unresolved"
					}
					if jsonval.Equal(src.V("kind"), "unknown") && bad != false {
						status = "binding_unresolved"
					}
					// A helper's outputs may be absent after it fails. An enabled
					// step alone does not demonstrate a valid bad API target.
					if jsonval.Equal(src.V("kind"), "verified") && bad != false {
						status = "binding_unresolved"
					}
					repoSource := sourceOf(env.GetOr("GH_REPO", ""), env, outs)
					baseRepoKnown := f.kind == "branch_write" || uses == "peter-evans/create-or-update-comment" || uses == "actions/github-script" || jsonval.Equal(repoSource.V("kind"), "base_repo")
					if !baseRepoKnown && bad != false {
						status = "binding_unresolved"
					}
					var authority, verifier any
					if relevant != nil {
						authority, verifier = relevant.V("name"), relevant
					}
					line := support.Item(st, "line")
					declared := jsonval.Equal(pm.GetOr(f.scope, nil), "write") || jsonval.Equal(val(permissions, ""), "write-all")
					operations = append(operations, jsonval.O("id", Ident([]any{file, job, int64(index), f.kind}), "file", file, "job", job, "step", int64(index), "line", line,
						"kind", f.kind, "scope", f.scope, "target", f.raw, "target_origin", src, "base_repository_known", baseRepoKnown,
						"condition_evaluations", conditionEvaluations, "contract", authority, "verifier", verifier, "if_condition", val(field(st, "if"), ""),
						"status", status, "valid_scenario_enabled", noneIfUnknown(good), "valid_fork_enabled", noneIfUnknown(forkGood),
						"valid_fork_admitted_by_job", noneIfUnknown(forkJob), "mismatch_scenario_enabled", noneIfUnknown(bad), "declared_write", declared,
						"evidence", jsonval.O("file_sha256", hashes.V(file), "yaml_line", line, "codeql_model_sha256", modelSHA),
						"assumptions", []any{"Origin-resource policy applies", "Format-valid metadata; nonempty PR/SHA; changed_lines=1; artifact present",
							"Counterfactual mismatch or matching identity; recognized write command reached", "Declared token scopes granted; runtime settings not verified",
							"Reviewed verifier contract and authoritative API response hold"}))
				}
			}
		}
	}
	return jsonval.O("schema", "fritkot.authorization.enforcement.v0.1", "input_hashes", hashes, "operations", operations, "diagnostics", diagnostics,
		"yaml_diagnostics", ast.V("diagnostics"), "limits", []any{"Local jobs and recognized API/shell forms only", "No whole-workflow safety verdict",
			"Hash-pinned reviewed verifier contracts; arbitrary validators remain unknown", "Conditional scenarios, not confirmed exploitation", "No claim of independent ground-truth labels"})
}

// Contracts loads prototypes/authorization/contracts.json.
func Contracts(root string) []any {
	return jsonval.AsList(support.ReadObj(filepath.Join(Here(root), "contracts.json")).V("contracts"))
}

// StatusCounts is the printed status summary.
func StatusCounts(result *jsonval.Obj) *jsonval.Obj {
	counts := jsonval.NewObj()
	for _, s := range []string{"mismatch_blocked", "mismatch_write_possible", "binding_unresolved"} {
		n := 0
		for _, o := range jsonval.AsList(result.V("operations")) {
			if jsonval.Equal(jsonval.AsObj(o).V("status"), s) {
				n++
			}
		}
		counts.Set(s, n)
	}
	return counts
}

// MainAnalyze implements `fritkot-research authz analyze`.
func MainAnalyze(argv []string) {
	a := support.NewArgs("authz analyze", "").Required("root", "").Required("evidence", "").Required("context", "").Required("out", "").Parse(argv)
	root := support.Root()
	result := Analyze(root, a.Path("root"), a.Path("evidence"), a.Path("context"), Contracts(root))
	support.WriteJSON(a.Get("out"), result)
	fmt.Println(jsonval.Dumps(jsonval.O("operations", len(jsonval.AsList(result.V("operations"))), "statuses", StatusCounts(result))))
}
