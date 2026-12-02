// Package planner is the CodeQL planner: CodeQL -> explicit
// assumptions -> MulVal -> intervention planner.
//
// No alert-to-exploit conversion. Goals are conditional on the supplied policy.
// The older Fritkot extractor and A2 rule set are deliberately not used here.
package planner

import (
	_ "embed"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Image is the pinned MulVAL Docker image.
const Image = "sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d"

// Rules is the conditional planner theory.
const Rules = `% Experimental conditional goal; not the original A2 rule set.
primitive(codeql_potential_execution(_,_)).
primitive(assumed_feasible(_)).
primitive(declared_write(_,_)).
primitive(assumed_token_grant(_,_)).
primitive(secret_reference(_,_)).
primitive(assumed_secret_available(_,_)).
derived(available_capability(_,_)).
derived(conditional_execution(_,_,_)).
derived(planner_goal(_)).
:- table available_capability/2.
:- table conditional_execution/3.
:- table planner_goal/1.
interaction_rule((available_capability(J,C) :- declared_write(J,C),assumed_token_grant(J,C)),rule_desc('TOKEN_CAPABILITY_UNDER_ASSUMPTION',1)).
interaction_rule((available_capability(J,C) :- secret_reference(J,C),assumed_secret_available(J,C)),rule_desc('SECRET_CAPABILITY_UNDER_ASSUMPTION',1)).
interaction_rule((conditional_execution(F,J,C) :- codeql_potential_execution(F,J),assumed_feasible(F),available_capability(J,C)),rule_desc('CONDITIONAL_PRIVILEGED_EXECUTION',1)).
interaction_rule((planner_goal('privileged_untrusted_execution') :- conditional_execution(F,J,C)),rule_desc('PLANNER_GOAL',1)).
`

//go:embed planner.go
var runnerSource string

// Here returns prototypes/codeql-planner under the project root (queries live there).
func Here(root string) string { return filepath.Join(root, "prototypes", "codeql-planner") }

// Identity is identity(prefix, value): prefix_<sha256(sorted json)[:20]>.
func Identity(prefix string, value any) string { return support.Identity(prefix, value, 20) }

// Suffix is pathlib's Path.suffix.
func Suffix(name string) string {
	i := strings.LastIndex(name, ".")
	if 0 < i && i < len(name)-1 {
		return name[i:]
	}
	return ""
}

// WorkflowHashes hashes .github/workflows/*.yml|*.yaml with the prototype's limits.
func WorkflowHashes(root string) *jsonval.Obj {
	folder := filepath.Join(root, ".github", "workflows")
	if support.IsSymlink(filepath.Join(root, ".github")) || support.IsSymlink(folder) {
		support.ValueError("symlinked workflow directories are unsupported")
	}
	entries, err := os.ReadDir(folder)
	if err != nil {
		panic(&support.Error{Kind: "FileNotFoundError", Msg: fmt.Sprintf("[Errno 2] No such file or directory: '%s'", folder)})
	}
	if len(entries) > 250 {
		support.ValueError("too many workflow entries")
	}
	result := jsonval.NewObj()
	var total int64
	for _, e := range entries {
		if s := Suffix(e.Name()); s != ".yml" && s != ".yaml" {
			continue
		}
		p := filepath.Join(folder, e.Name())
		if support.IsSymlink(p) || !support.IsFile(p) || support.Size(p) > 2*1024*1024 {
			support.ValueError("unsafe workflow input")
		}
		result.Set(".github/workflows/"+e.Name(), support.SHA256(p))
		total += support.Size(p)
	}
	if result.Len() == 0 || total > 20*1024*1024 {
		support.ValueError("invalid workflow snapshot size")
	}
	return result
}

// Tools carries the external executables (the command-line defaults).
type Tools struct {
	Root     string // project root; commands run here
	CodeQL   string
	Cache    string
	Fritkot  string
	YAMLTool string
}

// DefaultTools mirrors the argparse defaults.
func DefaultTools(root string) Tools {
	return Tools{
		Root:     root,
		CodeQL:   filepath.Join(root, ".cache/codeql-comparison/cli-v2.27.3/codeql/codeql"),
		Cache:    filepath.Join(root, ".cache/codeql-comparison/common-cache"),
		Fritkot:  filepath.Join(root, ".cache/fritkot-ui"),
		YAMLTool: filepath.Join(root, ".cache/fritkot-plan-yaml"),
	}
}

// Command runs argv in the project root (command()).
func (t Tools) Command(argv []string, log string, allowed ...int) support.Result {
	return support.Command(t.Root, argv, log, allowed...)
}

// Extract creates a CodeQL database and runs the planner queries.
func Extract(source, out string, t Tools) *jsonval.Obj {
	support.Must(os.MkdirAll(out, 0o755))
	db := filepath.Join(out, "codeql-db")
	cache := "--common-caches=" + t.Cache
	t.Command([]string{t.CodeQL, "database", "create", db, "--language=actions", "--source-root=" + source, "--threads=2", "--ram=2048", cache}, filepath.Join(out, "create.log"))
	rows := map[string][][]string{}
	for _, name := range []string{"ConfigurationFacts", "ExecutionFlows"} {
		bqrs, csvfile := filepath.Join(out, name+".bqrs"), filepath.Join(out, name+".csv")
		t.Command([]string{t.CodeQL, "query", "run", filepath.Join(Here(t.Root), "queries", name+".ql"), "--database=" + db, "--output=" + bqrs, "--threads=2", "--ram=2048", cache}, filepath.Join(out, name+".log"))
		t.Command([]string{t.CodeQL, "bqrs", "decode", bqrs, "--format=csv", "--output=" + csvfile}, filepath.Join(out, name+"-decode.log"))
		rows[name] = support.ReadCSVBody(csvfile)
	}
	return BuildModel(rows, source, out, t.Root)
}

// Atoi parses the decimal integer strings CodeQL emits.
func Atoi(s string) int64 {
	n, err := strconv.ParseInt(strings.TrimSpace(strings.ReplaceAll(s, "_", "")), 10, 64)
	if err != nil {
		support.ValueError("invalid literal for int() with base 10: '%s'", s)
	}
	return n
}

func unpack(row []string, n int) {
	if len(row) != n {
		if len(row) > n {
			support.ValueError("too many values to unpack (expected %d)", n)
		}
		support.ValueError("not enough values to unpack (expected %d, got %d)", n, len(row))
	}
}

// BuildModel converts the query rows into the evidence model and writes model.json.
func BuildModel(rows map[string][][]string, source, out, root string) *jsonval.Obj {
	facts := []any{}
	jobs, capabilities, flows := jsonval.NewObj(), jsonval.NewObj(), jsonval.NewObj()
	hashes := WorkflowHashes(source)
	configSHA := support.SHA256(filepath.Join(Here(root), "queries/ConfigurationFacts.ql"))
	flowSHA := support.SHA256(filepath.Join(Here(root), "queries/ExecutionFlows.ql"))
	for i, row := range rows["ConfigurationFacts"] {
		n := i + 2
		unpack(row, 7)
		kind, file, job, name, value, start, end := row[0], row[1], row[2], row[3], row[4], row[5], row[6]
		if !hashes.Has(file) {
			support.ValueError("CodeQL fact outside snapshot")
		}
		jid := Identity("j", []any{file, job})
		jobs.Set(jid, jsonval.O("file", file, "job", job))
		evidence := jsonval.O("query", "ConfigurationFacts.ql", "query_sha256", configSHA, "csv_row", n, "file", file,
			"start_line", Atoi(start), "end_line", Atoi(end), "file_sha256", support.SHA256(filepath.Join(source, file)))
		fact := jsonval.O("predicate", kind, "job_id", jid, "name", name, "value", value, "evidence", evidence)
		facts = append(facts, fact)
		if kind == "permission" && strings.TrimSpace(value) == "write" {
			cid := Identity("c", []any{jid, "token", name})
			capabilities.Set(cid, jsonval.O("id", cid, "job_id", jid, "kind", "token", "scope", name, "file", file, "job", job, "evidence", evidence))
		}
		if kind == "secret_reference" {
			cid := Identity("c", []any{jid, "secret", name})
			capabilities.Set(cid, jsonval.O("id", cid, "job_id", jid, "kind", "secret", "secret", name, "file", file, "job", job, "evidence", evidence))
		}
	}
	for i, row := range rows["ExecutionFlows"] {
		n := i + 2
		unpack(row, 6)
		kind, file, job, sourceLine, sinkLine, raw := row[0], row[1], row[2], row[3], row[4], row[5]
		if !hashes.Has(file) {
			support.ValueError("CodeQL flow outside snapshot")
		}
		fid := Identity("f", jsonval.Strings(row))
		jid := Identity("j", []any{file, job})
		if !jobs.Has(jid) {
			support.ValueError("flow has no extracted local-job identity")
		}
		flows.Set(fid, jsonval.O("id", fid, "job_id", jid, "kind", kind, "file", file, "job", job,
			"source_line", Atoi(sourceLine), "sink_line", Atoi(sinkLine), "expression", raw,
			"epistemic_status", "potential_codeql_flow_not_confirmed_exploit",
			"evidence", jsonval.O("query", "ExecutionFlows.ql", "query_sha256", flowSHA, "csv_row", n, "file_sha256", support.SHA256(filepath.Join(source, file)))))
	}
	model := jsonval.O("schema", "fritkot.dev/codeql-evidence-prototype-v1", "facts", facts, "jobs", jobs,
		"capabilities", capabilities, "flows", flows, "input_hashes", WorkflowHashes(source))
	support.WriteJSON(filepath.Join(out, "model.json"), model)
	return model
}

// ProofRoutes reads conditional_execution nodes from AttackGraph.txt.
func ProofRoutes(graph string, model *jsonval.Obj) []any {
	routes := []any{}
	goalSeen := false
	flows, caps := jsonval.AsObj(model.V("flows")), jsonval.AsObj(model.V("capabilities"))
	for _, row := range support.ReadCSV(graph) {
		if len(row) != 4 {
			continue
		}
		label := strings.ReplaceAll(row[1], "'", "")
		if strings.HasPrefix(label, "planner_goal(") {
			goalSeen = true
		}
		m := support.FullMatch(`conditional_execution\((f_[a-f0-9]+),(j_[a-f0-9]+),(c_[a-f0-9]+)\)`, label)
		if m != nil {
			fid, jid, cid := m[1], m[2], m[3]
			if !flows.Has(fid) || !caps.Has(cid) ||
				jsonval.AsString(jsonval.Path(flows.V(fid), "job_id")) != jid ||
				jsonval.AsString(jsonval.Path(caps.V(cid), "job_id")) != jid {
				support.ValueError("MulVal proof identity does not match extracted evidence")
			}
			routes = append(routes, jsonval.O("flow_id", fid, "job_id", jid, "capability_id", cid))
		}
	}
	if goalSeen != (len(routes) > 0) {
		support.ValueError("MulVal proof schema mismatch; cannot interpret as goal absence")
	}
	return routes
}

func containsString(list any, s string) bool {
	for _, x := range jsonval.AsList(list) {
		if jsonval.Equal(x, s) {
			return true
		}
	}
	return false
}

// Reason writes the theory and asks MulVAL for the planner goal.
func Reason(model, policy *jsonval.Obj, out string, t Tools) *jsonval.Obj {
	support.Must(os.MkdirAll(out, 0o755))
	var primitives []string
	assumed := []any{}
	assumptions := jsonval.AsObj(policy.V("assumptions"))
	flows := jsonval.AsObj(model.V("flows"))
	for _, fid := range flows.Keys() {
		flow := jsonval.AsObj(flows.V(fid))
		primitives = append(primitives, fmt.Sprintf("codeql_potential_execution(%s,%s).", fid, jsonval.Str(flow.V("job_id"))))
		if jsonval.Truthy(assumptions.V("codeql_flows_feasible")) {
			primitives = append(primitives, fmt.Sprintf("assumed_feasible(%s).", fid))
			assumed = append(assumed, jsonval.O("predicate", "assumed_feasible", "subject", fid))
		}
	}
	caps := jsonval.AsObj(model.V("capabilities"))
	for _, cid := range caps.Keys() {
		capability := jsonval.AsObj(caps.V(cid))
		jid := jsonval.Str(capability.V("job_id"))
		if jsonval.Equal(capability.V("kind"), "token") {
			primitives = append(primitives, fmt.Sprintf("declared_write(%s,%s).", jid, cid))
			if jsonval.Truthy(assumptions.V("declared_token_writes_available")) {
				primitives = append(primitives, fmt.Sprintf("assumed_token_grant(%s,%s).", jid, cid))
				assumed = append(assumed, jsonval.O("predicate", "assumed_token_grant", "subject", cid))
			}
		} else {
			primitives = append(primitives, fmt.Sprintf("secret_reference(%s,%s).", jid, cid))
			// Explicit named assumption; a mere secret reference is not availability.
			key := jsonval.Str(capability.V("file")) + "#" + jsonval.Str(capability.V("job")) + ":" + jsonval.Str(capability.V("secret"))
			if containsString(assumptions.GetOr("available_secrets", []any{}), key) {
				primitives = append(primitives, fmt.Sprintf("assumed_secret_available(%s,%s).", jid, cid))
				assumed = append(assumed, jsonval.O("predicate", "assumed_secret_available", "subject", cid))
			}
		}
	}
	sort.Strings(primitives)
	joined := strings.Join(primitives, "\n")
	support.WriteTextNoParents(filepath.Join(out, "rules.P"), Rules)
	support.WriteTextNoParents(filepath.Join(out, "facts.P"), joined+"\n")
	support.WriteTextNoParents(filepath.Join(out, "input.P"), Rules+"\n"+joined+"\nattackGoal(planner_goal('privileged_untrusted_execution')).\n")
	t.Command([]string{t.Fritkot, "reason", "mulval", "--input", filepath.Join(out, "input.P"), "--out", filepath.Join(out, "proof"), "--docker-image", Image}, filepath.Join(out, "reason.log"), 0, 4)
	graph := filepath.Join(out, "proof/AttackGraph.txt")
	log := support.ReadText(filepath.Join(out, "proof/mulval.log"))
	var routes []any
	if !support.NonEmpty(graph) {
		if !strings.Contains(log, "No attack paths found") {
			support.RuntimeError("MulVal infrastructure failure, not goal absence")
		}
		routes = []any{}
	} else {
		routes = ProofRoutes(graph, model)
	}
	result := jsonval.O("goal", "privileged_untrusted_execution", "conditional_goal_derived", len(routes) > 0, "routes", routes,
		"assumptions", assumed, "interpretation", "Derived only under the stated CodeQL-feasibility and capability assumptions; no proof is not safety.")
	support.WriteJSON(filepath.Join(out, "result.json"), result)
	return result
}

// CandidateActions lists model interventions covering each derived route.
func CandidateActions(model *jsonval.Obj, routes []any) []*jsonval.Obj {
	actions := map[string]*jsonval.Obj{}
	add := func(action *jsonval.Obj, route int) {
		aid := Identity("i", action)
		if _, ok := actions[aid]; !ok {
			a := action.Copy()
			a.Set("id", aid)
			a.Set("covers", []any{})
			actions[aid] = a
		}
		covers := jsonval.AsList(actions[aid].V("covers"))
		for _, c := range covers {
			if jsonval.Equal(c, route) {
				return
			}
		}
		actions[aid].Set("covers", append(covers, int64(route)))
	}
	flows, caps := jsonval.AsObj(model.V("flows")), jsonval.AsObj(model.V("capabilities"))
	for index, r := range routes {
		route := jsonval.AsObj(r)
		flow := jsonval.AsObj(flows.V(jsonval.Str(route.V("flow_id"))))
		capability := jsonval.AsObj(caps.V(jsonval.Str(route.V("capability_id"))))
		common := func(o *jsonval.Obj) *jsonval.Obj { return o.Set("file", flow.V("file")).Set("job", flow.V("job")) }
		if jsonval.Equal(capability.V("kind"), "token") {
			add(common(jsonval.O("kind", "remove_write", "scope", capability.V("scope"))), index)
		} else {
			add(common(jsonval.O("kind", "withhold_secret", "secret", capability.V("secret"))), index)
		}
		add(common(jsonval.O("kind", "disable_sink", "sink_line", flow.V("sink_line"))), index)
		if jsonval.Equal(flow.V("kind"), "code_injection") && jsonval.Truthy(flow.V("expression")) {
			add(common(jsonval.O("kind", "pass_numeric_input_as_data", "sink_line", flow.V("sink_line"), "expression", flow.V("expression"))), index)
		}
	}
	out := make([]*jsonval.Obj, 0, len(actions))
	for _, a := range actions {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return jsonval.Str(out[i].V("id")) < jsonval.Str(out[j].V("id")) })
	return out
}

// combinations yields itertools.combinations(range(n), k) in order.
func combinations(n, k int, f func([]int)) {
	idx := make([]int, k)
	for i := range idx {
		idx[i] = i
	}
	for {
		f(idx)
		i := k - 1
		for i >= 0 && idx[i] == i+n-k {
			i--
		}
		if i < 0 {
			return
		}
		idx[i]++
		for j := i + 1; j < k; j++ {
			idx[j] = idx[j-1] + 1
		}
	}
}

// MinimalCuts returns inclusion-minimal hitting sets over the derived routes.
func MinimalCuts(actions []*jsonval.Obj, routeCount, maxSize int) [][]string {
	if len(actions) > 16 {
		support.ValueError("prototype limits planning to 16 candidate interventions")
	}
	cuts := [][]string{}
	if routeCount == 0 {
		return cuts
	}
	limit := maxSize
	if len(actions) < limit {
		limit = len(actions)
	}
	for size := 1; size <= limit; size++ {
		combinations(len(actions), size, func(group []int) {
			ids := map[string]bool{}
			covered := map[int64]bool{}
			for _, g := range group {
				ids[jsonval.Str(actions[g].V("id"))] = true
				for _, c := range jsonval.AsList(actions[g].V("covers")) {
					covered[jsonval.AsInt(c)] = true
				}
			}
			for _, c := range cuts {
				subset := true
				for _, x := range c {
					if !ids[x] {
						subset = false
						break
					}
				}
				if subset {
					return
				}
			}
			if len(covered) != routeCount {
				return
			}
			for r := 0; r < routeCount; r++ {
				if !covered[int64(r)] {
					return
				}
			}
			cut := make([]string, 0, len(ids))
			for id := range ids {
				cut = append(cut, id)
			}
			sort.Strings(cut)
			cuts = append(cuts, cut)
		})
	}
	return cuts
}

// CheckPolicy validates the explicit assumptions and constraints.
func CheckPolicy(policy *jsonval.Obj) {
	if !jsonval.Equal(policy.V("goal"), "privileged_untrusted_execution") {
		support.ValueError("unsupported prototype goal")
	}
	assumptions, aok := policy.V("assumptions").(*jsonval.Obj)
	constraints, cok := policy.V("constraints").(*jsonval.Obj)
	if !aok || !cok {
		support.ValueError("explicit assumptions and constraints are required")
	}
	for _, name := range []string{"codeql_flows_feasible", "declared_token_writes_available"} {
		if !jsonval.IsBool(assumptions.V(name)) {
			support.ValueError("assumption must be explicitly true or false: " + name)
		}
	}
	secrets, ok := assumptions.GetOr("available_secrets", []any{}).([]any)
	if !ok {
		support.ValueError("available_secrets must be an explicit list")
	}
	for _, s := range secrets {
		if !jsonval.IsString(s) {
			support.ValueError("available_secrets must be an explicit list")
		}
	}
	for _, name := range []string{"preserve_triggers", "preserve_jobs", "preserve_step_guards"} {
		if !jsonval.IsBool(constraints.V(name)) {
			support.ValueError("constraint must be explicit: " + name)
		}
	}
}

// RenderReport writes REPORT.md.
func RenderReport(report *jsonval.Obj, out string) {
	baseline := jsonval.AsObj(report.V("baseline"))
	lines := []string{"# CodeQL-backed Fritkot planning prototype", "", "This is a conditional model and bounded intervention search, not a verified security repair.", "",
		fmt.Sprintf("Potential CodeQL flows: %s. MulVal-derived goal routes: %d.", jsonval.Str(report.V("flow_count")), len(jsonval.AsList(baseline.V("routes")))),
		fmt.Sprintf("Candidate interventions: %d. Inclusion-minimal model cuts: %d.", len(jsonval.AsList(report.V("actions"))), len(jsonval.AsList(report.V("minimal_model_cuts")))), "",
		"## Plans", "", "| Plan | Transformations | Configuration constraints | Re-extracted goal |", "|---|---|---|---|"}
	for _, p := range jsonval.AsList(report.V("plans")) {
		plan := jsonval.AsObj(p)
		var kinds []string
		for _, a := range jsonval.AsList(plan.V("actions")) {
			kinds = append(kinds, jsonval.Str(jsonval.AsObj(a).V("kind")))
		}
		constraints := "pass (declared syntactic checks only)"
		if v := plan.V("violations"); jsonval.Truthy(v) {
			var parts []string
			for _, x := range jsonval.AsList(v) {
				parts = append(parts, jsonval.Str(x))
			}
			constraints = "rejected: " + strings.Join(parts, "; ")
		}
		outcome := jsonval.Str(plan.GetOr("validation_status", "not re-analyzed"))
		lines = append(lines, fmt.Sprintf("| %s | %s | %s | %s |", jsonval.Str(plan.V("id")), strings.Join(kinds, ", "), constraints, outcome))
	}
	lines = append(lines, "", "## Scope", "", "- Flow feasibility and token availability are explicit policy assumptions, not inferred exploitability.",
		"- Secret availability is supplied by exact job/name; references alone do not establish it.",
		"- Goal absence means no derivation under this backend/model, not safety or a positive blocked proof.",
		"- Constraint checks preserve declared YAML structure, guards, permissions and secret references; workflow functionality is not executed or proved.",
		"- Minimality is relative to available transformations and the configured search bound, not global minimal repair.",
		"- Re-extraction may expose new flows or capabilities; plans are checked against the entire new goal, not just old node identities.",
		"- Only the current numeric github-script issue_number adapter supports data rewriting. Other inputs require manual semantics.")
	support.WriteTextNoParents(filepath.Join(out, "REPORT.md"), strings.Join(lines, "\n")+"\n")
}

// RunnerSource returns this file's source, archived with each run.
func RunnerSource() string { return runnerSource }
