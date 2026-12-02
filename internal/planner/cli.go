package planner

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/support"
)

const runDoc = `Experimental CodeQL -> explicit assumptions -> MulVal -> intervention planner.

No alert-to-exploit conversion. Goals are conditional on the supplied policy.
The older Fritkot extractor and A2 rule set are deliberately not used here.`

// MainRun implements `fritkot-research planner run`.
func MainRun(argv []string) {
	root := support.Root()
	d := DefaultTools(root)
	a := support.NewArgs("planner run", runDoc).
		Required("root", "").Required("policy", "").Required("out", "").
		String("codeql", d.CodeQL, "").String("cache", d.Cache, "").String("fritkot", d.Fritkot, "").String("yamltool", d.YAMLTool, "").
		Flag("validate", "").String("max-set-size", "3", "").Parse(argv)
	t := Tools{Root: root, CodeQL: a.Path("codeql"), Cache: a.Path("cache"), Fritkot: a.Path("fritkot"), YAMLTool: a.Path("yamltool")}
	srcRoot, out, policyPath := a.Path("root"), a.Path("out"), a.Get("policy")
	maxSize := a.Int("max-set-size")
	if maxSize < 1 || maxSize > 4 {
		support.ValueError("max-set-size must be 1–4")
	}
	policy := support.ReadObj(policyPath)
	CheckPolicy(policy)
	if res, err := support.Run("", []string{"docker", "image", "inspect", Image}, "", 30*time.Second); err != nil || res.ReturnCode != 0 {
		code := 1
		if err == nil {
			code = res.ReturnCode
		}
		panic(&support.Error{Kind: "CalledProcessError", Msg: fmt.Sprintf("Command '['docker', 'image', 'inspect', '%s']' returned non-zero exit status %d.", Image, code)})
	}
	sourceHashes := WorkflowHashes(srcRoot)
	support.MkdirExclusive(out)
	source := filepath.Join(out, "baseline-source")
	for _, rel := range sourceHashes.Keys() {
		target := filepath.Join(source, rel)
		support.Must(os.MkdirAll(filepath.Dir(target), 0o755))
		support.CopyFile(filepath.Join(srcRoot, rel), target)
	}
	support.WriteJSON(filepath.Join(out, "policy.json"), policy)
	support.WriteJSON(filepath.Join(out, "baseline-constraint-request.json"), jsonval.O("root", source, "actions", []any{}, "constraints", policy.V("constraints")))
	checked := t.Command([]string{t.YAMLTool, filepath.Join(out, "baseline-constraint-request.json")}, filepath.Join(out, "baseline-constraints.log"))
	if jsonval.Truthy(jsonval.Path(jsonval.MustLoads([]byte(checked.Stdout)), "violations")) {
		support.ValueError("baseline does not satisfy the declared configuration requirements")
	}
	// Preserve exact runner sources as well as hashes for later reproduction.
	support.WriteText(filepath.Join(out, "runner-source.go"), RunnerSource())
	support.CopyTree(filepath.Join(Here(root), "queries"), filepath.Join(out, "query-sources"))
	codeqlVersion := jsonval.MustLoads([]byte(support.CheckOutput([]string{t.CodeQL, "version", "--format=json"}, "")))
	queryHashes := jsonval.NewObj()
	entries, _ := os.ReadDir(filepath.Join(Here(root), "queries"))
	for _, e := range entries {
		p := filepath.Join(Here(root), "queries", e.Name())
		if s := Suffix(e.Name()); support.IsFile(p) && (s == ".ql" || s == ".yml") {
			queryHashes.Set(e.Name(), support.SHA256(p))
		}
	}
	exe, _ := os.Executable()
	support.WriteJSON(filepath.Join(out, "provenance.json"), jsonval.O("created_at", support.NowISO(), "original_root", srcRoot, "input_hashes", sourceHashes,
		"codeql", codeqlVersion, "query_hashes", queryHashes,
		"fritkot_sha256", support.SHA256(t.Fritkot), "yamltool_sha256", support.SHA256(t.YAMLTool), "runner_sha256", support.SHA256Bytes([]byte(RunnerSource())),
		"runner_executable_sha256", support.SHA256(exe), "runner_language", "go", "mulval_image", Image,
		"policy_sha256", support.SHA256(policyPath), "workflow_execution", false, "original_a2_extractor_used", false))
	fmt.Println("Extracting structured CodeQL evidence…")
	model := Extract(source, filepath.Join(out, "baseline"), t)
	baseline := Reason(model, policy, filepath.Join(out, "baseline/mulval"), t)
	routes := jsonval.AsList(baseline.V("routes"))
	actions := CandidateActions(model, routes)
	cuts := MinimalCuts(actions, len(routes), maxSize)
	actionList := make([]any, len(actions))
	for i, x := range actions {
		actionList[i] = x
	}
	cutList := make([]any, len(cuts))
	for i, c := range cuts {
		cutList[i] = jsonval.Strings(c)
	}
	report := jsonval.O("schema", "fritkot.dev/codeql-planning-prototype-v1", "baseline", baseline, "flow_count", jsonval.AsObj(model.V("flows")).Len(),
		"actions", actionList, "minimal_model_cuts", cutList, "plans", []any{}, "search_bound", maxSize, "global_minimality_claimed", false)
	for i, cut := range cuts {
		inCut := map[string]bool{}
		for _, id := range cut {
			inCut[id] = true
		}
		var planActions []any
		for _, x := range actions {
			if inCut[jsonval.Str(x.V("id"))] {
				planActions = append(planActions, x)
			}
		}
		plan := jsonval.O("id", fmt.Sprintf("plan-%02d", i+1), "actions", planActions)
		folder := filepath.Join(out, "plans", jsonval.Str(plan.V("id")))
		support.MkdirExclusive(folder)
		request := jsonval.O("root", source, "out", filepath.Join(folder, "repository"), "actions", planActions, "constraints", policy.V("constraints"))
		support.WriteJSON(filepath.Join(folder, "patch-request.json"), request)
		if err := support.Catch(func() {
			proc := t.Command([]string{t.YAMLTool, filepath.Join(folder, "patch-request.json")}, filepath.Join(folder, "patch.log"))
			patch := jsonval.AsObj(jsonval.MustLoads([]byte(proc.Stdout)))
			plan.Update(patch)
			if !jsonval.Truthy(patch.V("violations")) && a.Bool("validate") {
				fmt.Println("Re-extracting", plan.V("id"))
				modified := Extract(filepath.Join(folder, "repository"), filepath.Join(folder, "analysis"), t)
				result := Reason(modified, policy, filepath.Join(folder, "analysis/mulval"), t)
				plan.Set("validation", result)
				if jsonval.Truthy(result.V("conditional_goal_derived")) {
					plan.Set("validation_status", "goal_survives")
				} else {
					plan.Set("validation_status", "no_goal_derived_under_policy")
				}
				plan.Set("new_flow_count", jsonval.AsObj(modified.V("flows")).Len())
			}
		}); err != nil {
			plan.Set("validation_status", "error_not_security_outcome")
			plan.Set("error", support.ErrorMessage(err))
		}
		report.Set("plans", append(jsonval.AsList(report.V("plans")), plan))
		support.WriteJSON(filepath.Join(folder, "plan.json"), plan)
		status := plan.V("validation_status")
		if status == nil {
			status = plan.V("violations")
		}
		fmt.Println(plan.V("id"), jsonval.Str(status))
	}
	report.Set("original_inputs_unchanged", jsonval.Equal(WorkflowHashes(srcRoot), sourceHashes))
	support.WriteJSON(filepath.Join(out, "planning.json"), report)
	RenderReport(report, out)
	if !jsonval.Truthy(report.V("original_inputs_unchanged")) {
		support.RuntimeError("original workflow inputs changed")
	}
	fmt.Println(filepath.Join(out, "REPORT.md"))
}

// MainAudit implements `fritkot-research planner audit`: integrity and configuration-constraint replay.
func MainAudit(argv []string) {
	root := support.Root()
	a := support.NewArgs("planner audit", "Integrity and configuration-constraint replay for an existing prototype run.").
		Positional("out").String("yamltool", filepath.Join(root, ".cache/fritkot-plan-yaml"), "").Parse(argv)
	out := support.Resolve(a.Get("out"))
	yamltool := a.Get("yamltool")
	provenance := support.ReadObj(filepath.Join(out, "provenance.json"))
	planning := support.ReadObj(filepath.Join(out, "planning.json"))
	original := jsonval.Str(provenance.V("original_root"))
	inputs := jsonval.AsObj(provenance.V("input_hashes"))
	allMatch := func(base string, hashes *jsonval.Obj) bool {
		for _, f := range hashes.Keys() {
			if support.SHA256(filepath.Join(base, f)) != jsonval.Str(hashes.V(f)) {
				return false
			}
		}
		return true
	}
	checks := jsonval.NewObj()
	checks.Set("original_unchanged", allMatch(original, inputs))
	checks.Set("baseline_copy_matches_original", allMatch(filepath.Join(out, "baseline-source"), inputs))
	// Runs made by the earlier implementation archive runner-source.py.
	runner := filepath.Join(out, "runner-source.py")
	if !support.Exists(runner) {
		runner = filepath.Join(out, "runner-source.go")
	}
	checks.Set("archived_runner_matches_record", !support.Exists(runner) || support.SHA256(runner) == jsonval.Str(provenance.V("runner_sha256")))
	checks.Set("archived_queries_match_record", !support.Exists(filepath.Join(out, "query-sources")) || allMatch(filepath.Join(out, "query-sources"), jsonval.AsObj(provenance.V("query_hashes"))))
	replay := []any{}
	for _, p := range jsonval.AsList(planning.V("plans")) {
		plan := jsonval.AsObj(p)
		id := jsonval.Str(plan.V("id"))
		folder := filepath.Join(out, "plans", id)
		req := support.ReadObj(filepath.Join(folder, "patch-request.json"))
		req.Set("out", "")
		res, err := support.Run("", []string{yamltool, "/dev/stdin"}, jsonval.Dumps(req), 0)
		if err != nil || res.ReturnCode != 0 {
			panic(&support.Error{Kind: "CalledProcessError", Msg: "constraint replay failed for " + id})
		}
		result := jsonval.AsObj(jsonval.MustLoads([]byte(res.Stdout)))
		checks.Set(id+"_constraint_replay", jsonval.Equal(result.V("violations"), plan.GetOr("violations", []any{})))
		if plan.Has("validation") {
			model := support.ReadObj(filepath.Join(folder, "analysis/model.json"))
			checks.Set(id+"_reextracted_snapshot_matches", allMatch(filepath.Join(folder, "repository"), jsonval.AsObj(model.V("input_hashes"))))
			status := jsonval.Str(plan.V("validation_status"))
			checks.Set(id+"_not_a_relabelled_engine_error", status == "goal_survives" || status == "no_goal_derived_under_policy")
		}
		replay = append(replay, jsonval.O("plan", id, "violations", result.V("violations"), "validation", plan.V("validation_status")))
	}
	all := true
	for _, k := range checks.Keys() {
		all = all && jsonval.Truthy(checks.V(k))
	}
	result := jsonval.O("checks", checks, "all_passed", all, "constraint_replays", replay, "workflow_execution", false, "functionality_verified", false)
	support.WriteText(filepath.Join(out, "integrity-audit.json"), jsonval.DumpsIndent(result, 2)+"\n")
	fmt.Println(jsonval.DumpsIndent(result, 2))
	if !all {
		os.Exit(1)
	}
}
