package authz

// Repair search and the end-to-end entry point.

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// PatchHelper is the narrow YAML condition patcher binary.
func PatchHelper(root string) string {
	return filepath.Join(root, ".cache/fritkot-authorization-patch")
}

func yamlAST(root, dir string) *jsonval.Obj {
	return jsonval.AsObj(jsonval.MustLoads([]byte(support.CheckOutput([]string{YAMLHelper(root), dir}, ""))))
}

func canonical(n any) any {
	switch t := n.(type) {
	case []any:
		out := make([]any, len(t))
		for i, v := range t {
			out[i] = canonical(v)
		}
		return out
	case *jsonval.Obj:
		out := jsonval.NewObj()
		for _, k := range t.Keys() {
			if k != "line" {
				out.Set(k, canonical(t.V(k)))
			}
		}
		return out
	}
	return n
}

// Extract runs fresh CodeQL extraction plus the StudyExposure query (s.p.extract + s.query).
func Extract(s *Tools, source, out string) {
	planner.Extract(source, out, s.Tools)
	s.QueryRows("StudyExposure", filepath.Join(out, "codeql-db"), out)
}

type stepKey struct {
	job  string
	step int64
}

// Repair adds a verifier-outcome success conjunct to recognized write steps,
// checks that only those conditions changed, and re-analyzes from scratch.
func Repair(s *Tools, root, evidence, context string, contracts []any, out string, scopeFiles []string) *jsonval.Obj {
	baseline := Analyze(s.Root, root, evidence, context, contracts)
	inScope := map[string]bool{}
	for _, f := range scopeFiles {
		inScope[f] = true
	}
	var candidates []*jsonval.Obj
	for _, o := range jsonval.AsList(baseline.V("operations")) {
		op := jsonval.AsObj(o)
		if inScope[jsonval.Str(op.V("file"))] && jsonval.Equal(op.V("status"), "mismatch_write_possible") && jsonval.Truthy(op.V("verifier")) {
			candidates = append(candidates, op)
		}
	}
	if len(candidates) == 0 {
		return jsonval.O("status", "no_supported_gate_repair", "scope_files", jsonval.Strings(scopeFiles))
	}
	support.MkdirExclusive(out)
	target := filepath.Join(out, "repository")
	before := Snapshot(root)
	for _, rel := range before.Keys() {
		dest := filepath.Join(target, rel)
		support.Must(os.MkdirAll(filepath.Dir(dest), 0o755))
		support.CopyFile(filepath.Join(root, rel), dest)
	}
	targets := jsonval.NewObj() // file -> ordered changes
	changeKeys := map[string][]stepKey{}
	changeValues := map[string]map[stepKey]string{}
	for _, op := range candidates {
		old := Expr(op.V("if_condition"))
		verifierID := jsonval.Str(support.Get(op.V("verifier"), "id", nil))
		newCond := fmt.Sprintf("steps.%s.outcome == 'success'", verifierID)
		if old != "" {
			newCond = fmt.Sprintf("(%s) && steps.%s.outcome == 'success'", old, verifierID)
		}
		if !CheckExpression(newCond) {
			support.ValueError("unsupported expression syntax")
		}
		file := jsonval.Str(op.V("file"))
		if !targets.Has(file) {
			targets.Set(file, true)
			changeValues[file] = map[stepKey]string{}
		}
		key := stepKey{jsonval.Str(op.V("job")), jsonval.AsInt(op.V("step"))}
		if _, seen := changeValues[file][key]; !seen {
			changeKeys[file] = append(changeKeys[file], key)
		}
		changeValues[file][key] = newCond
	}
	for _, file := range targets.Keys() {
		reqTargets := []any{}
		for _, k := range changeKeys[file] {
			reqTargets = append(reqTargets, jsonval.O("job", k.job, "step", k.step, "condition", changeValues[file][k]))
		}
		request := jsonval.O("content", support.ReadText(filepath.Join(root, file)), "targets", reqTargets)
		res, err := support.Run("", []string{PatchHelper(s.Root)}, jsonval.Dumps(request), 0)
		if err != nil || res.ReturnCode != 0 {
			panic(&support.Error{Kind: "CalledProcessError", Msg: "patch helper failed"})
		}
		support.WriteTextNoParents(filepath.Join(target, file), jsonval.Str(support.Item(jsonval.MustLoads([]byte(res.Stdout)), "content")))
	}
	oldAST, newAST := yamlAST(s.Root, root), yamlAST(s.Root, target)
	if jsonval.Truthy(oldAST.V("diagnostics")) || jsonval.Truthy(newAST.V("diagnostics")) {
		support.ValueError("Unsupported YAML in structural check")
	}
	expected := canonical(oldAST)
	for _, file := range targets.Keys() {
		for _, k := range changeKeys[file] {
			steps := jsonval.Path(expected, "files", file, "map", "jobs", "map", k.job, "map", "steps", "items")
			st := jsonval.AsList(steps)[k.step]
			jsonval.AsObj(jsonval.AsObj(st).V("map")).Set("if", jsonval.O("kind", "scalar", "value", changeValues[file][k]))
		}
	}
	if !jsonval.Equal(canonical(newAST), expected) {
		support.ValueError("Changes extend beyond selected step conditions")
	}
	fresh := filepath.Join(out, "codeql")
	Extract(s, target, fresh)
	modified := Analyze(s.Root, target, fresh, context, contracts)
	support.WriteJSON(filepath.Join(out, "analysis.json"), modified)
	var scoped []*jsonval.Obj
	for _, o := range jsonval.AsList(modified.V("operations")) {
		if inScope[jsonval.Str(jsonval.AsObj(o).V("file"))] {
			scoped = append(scoped, jsonval.AsObj(o))
		}
	}
	blocked, inrepo, fork := len(scoped) > 0, len(scoped) > 0, len(scoped) > 0
	for _, o := range scoped {
		blocked = blocked && jsonval.Equal(o.V("status"), "mismatch_blocked")
		inrepo = inrepo && o.V("valid_scenario_enabled") == true
		fork = fork && (o.V("valid_fork_admitted_by_job") != true || o.V("valid_fork_enabled") == true)
	}
	status := "mismatch_goal_not_blocked"
	if blocked && inrepo && fork {
		status = "scoped_scenarios_preserved"
	} else if blocked {
		status = "blocked_but_functionality_unresolved"
	}
	changes := []any{}
	for _, file := range targets.Keys() {
		for _, k := range changeKeys[file] {
			changes = append(changes, jsonval.O("file", file, "job", k.job, "step", k.step, "condition", changeValues[file][k]))
		}
	}
	result := jsonval.O("status", status, "scope_files", jsonval.Strings(scopeFiles), "changes", changes,
		"structural_check", "Only selected step if conditions changed; triggers/jobs/permissions/step bodies/secret references preserved",
		"mismatch_blocked", blocked, "inrepo_scenario_preserved", inrepo, "fork_scenario_preserved", fork,
		"original_inputs_unchanged", jsonval.Equal(Snapshot(root), before),
		"execution_scope", "Fresh CodeQL plus bounded conditional analysis; no workflow execution or general functionality proof")
	support.WriteJSON(filepath.Join(out, "result.json"), result)
	return result
}

// MainRun implements `fritkot-research authz run`: experimental end-to-end entry point; never executes repository code.
func MainRun(argv []string) {
	a := support.NewArgs("authz run", "Experimental end-to-end entry point; never executes repository code.").
		Required("root", "").Required("out", "").String("context", "", "Referenced helper source; defaults to repository root").
		String("evidence", "", "Reuse exact-hash-matching CodeQL observations").
		Append("workflow", "Restrict the stated proof scope to named .github/workflows files").
		Flag("no-reason", "Export facts without invoking MulVal").Parse(argv)
	s := NewTools()
	root, out := a.Path("root"), a.Path("out")
	support.MkdirExclusive(out)
	context := root
	if a.Get("context") != "" {
		context = a.Path("context")
	}
	evidence := filepath.Join(out, "codeql")
	if a.Get("evidence") != "" {
		evidence = a.Path("evidence")
	} else {
		Extract(s, root, evidence)
	}
	result := Analyze(s.Root, root, evidence, context, Contracts(s.Root))
	if wf := a.List("workflow"); wf != nil {
		allowed := support.StringSet{}
		allowed.Add(wf...)
		hashes := jsonval.AsObj(result.V("input_hashes"))
		for f := range allowed {
			if !hashes.Has(f) {
				support.ValueError("Unknown workflow scope")
			}
		}
		kept := []any{}
		for _, o := range jsonval.AsList(result.V("operations")) {
			if allowed[jsonval.Str(jsonval.AsObj(o).V("file"))] {
				kept = append(kept, o)
			}
		}
		result.Set("operations", kept)
		result.Set("explicit_workflow_scope", jsonval.Strings(allowed.Sorted()))
	}
	support.WriteJSON(filepath.Join(out, "analysis.json"), result)
	Export(s.Root, result, filepath.Join(out, "lag"), !a.Bool("no-reason"), nil)
	fmt.Println(filepath.Join(out, "analysis.json"))
	fmt.Println(filepath.Join(out, "lag/proof-results.json"))
}
