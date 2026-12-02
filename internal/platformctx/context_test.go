package platformctx

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Platform-context tests.

func j(s string) any { return jsonval.MustLoads([]byte(s)) }

func fakeAPI(t *testing.T, r *jsonval.Obj) *API {
	api := NewAPI(&Env{}, t.TempDir())
	api.GetFunc = func(kind, endpoint string, headers []string) *jsonval.Obj { return r }
	return api
}

func TestMalformedSuccessIsNotCompleteEmptyInventory(t *testing.T) {
	for _, payload := range []any{jsonval.NewObj(), nil, j(`{"environments":"invalid"}`)} {
		api := fakeAPI(t, jsonval.O("status", int64(200), "payload", payload, "headers", jsonval.NewObj()))
		if jsonval.Truthy(api.Pages("environments", "repos/a/b/environments", "environments").V("complete")) {
			t.Fatalf("payload %v must not be complete", jsonval.Repr(payload))
		}
	}
}

func TestSuccessfulExplicitEmptyListIsComplete(t *testing.T) {
	api := fakeAPI(t, jsonval.O("status", int64(200), "payload", j(`{"environments":[]}`), "headers", jsonval.NewObj()))
	if !jsonval.Truthy(api.Pages("environments", "repos/a/b/environments", "environments").V("complete")) {
		t.Fatal("explicit empty list is complete")
	}
}

func TestForbiddenListDoesNotProveAbsence(t *testing.T) {
	api := fakeAPI(t, jsonval.O("status", int64(403), "payload", jsonval.NewObj(), "headers", jsonval.NewObj()))
	if jsonval.Truthy(api.Pages("environments", "repos/a/b/environments", "environments").V("complete")) {
		t.Fatal("403 is not absence")
	}
}

func fakeMulval(graph string) CommandFunc {
	return func(argv []string, log string, allowed ...int) support.Result {
		for i, a := range argv {
			if a == "--out" {
				folder := argv[i+1]
				support.Must(os.Mkdir(folder, 0o755))
				support.WriteText(filepath.Join(folder, "AttackGraph.txt"), graph)
			}
		}
		return support.Result{}
	}
}

func TestSupportedStateUsesAllSupportedGoalNotUnresolvedGoal(t *testing.T) {
	out := t.TempDir()
	model := j(`{"paths":[{"id":"f_a","flow":{"job_id":"j_a","evidence":{}},"state":"supported_potential","requirements":[{"name":"r","state":"holds"}]}]}`).(*jsonval.Obj)
	e := &Env{Command: fakeMulval("1,\"context_goal(supported,f_a)\",\"OR\",0\n")}
	result := e.Reason(model, out, true)
	if got := jsonval.AsObj(result[0]).V("goal"); got != "context_goal(supported,f_a)" {
		t.Fatal(got)
	}
	theory := support.ReadText(filepath.Join(out, "rules.P"))
	if !strings.Contains(theory, "requirement_holds(f_a,r)") || strings.Contains(theory, "context_goal(supported,f_a) :- codeql_potential_flow(f_a,j_a),requirement_admitted") {
		t.Fatal(theory)
	}
}

func TestWrongEngineRootIsNotAccepted(t *testing.T) {
	model := j(`{"paths":[{"id":"f_a","flow":{"job_id":"j_a","evidence":{}},"state":"unresolved","requirements":[{"name":"r","state":"unknown"}]}]}`).(*jsonval.Obj)
	e := &Env{Command: fakeMulval("1,\"context_goal(supported,f_a)\",\"OR\",0\n")}
	if err := support.Catch(func() { e.Reason(model, t.TempDir(), true) }); err == nil || !strings.HasPrefix(err.Error(), "ValueError") {
		t.Fatalf("expected ValueError, got %v", err)
	}
}

func TestSymbolicAndSiblingPathsAreNotPrefixGuessed(t *testing.T) {
	for in, want := range map[string]string{
		"../artifacts-${{ github.run_id }}": "outside_workspace",
		"${{ runner.temp }}/artifact":       "outside_workspace",
		"${{ github.workspace }}/artifact":  "workspace",
		"/__workspace__-sibling/artifact":   "outside_workspace",
		"${{ inputs.path }}":                "unknown",
		"$HOME/payload":                     "unknown",
	} {
		if got := Destination(in); got != want {
			t.Errorf("%s: got %s want %s", in, got, want)
		}
	}
}

func TestManifestAdapterDoesNotGuessShellOrDirectorySemantics(t *testing.T) {
	wf, job := j(`{"defaults":{}}`).(*jsonval.Obj), j(`{"defaults":{}}`).(*jsonval.Obj)
	step := func(run string) *jsonval.Obj { return jsonval.O("fields", jsonval.O("run", run)) }
	if !ManifestInstall(step("pnpm i"), job, wf) {
		t.Fatal("pnpm i")
	}
	for _, c := range []string{"cd ../artifact && pnpm i", "pnpm i --dir ../artifact", "pnpm i\necho done"} {
		if ManifestInstall(step(c), job, wf) {
			t.Fatal(c)
		}
	}
	if ManifestInstall(step("pnpm i"), j(`{"defaults":{"working-directory":"../artifact"}}`).(*jsonval.Obj), wf) {
		t.Fatal("working directory")
	}
}

func TestSharedYAMLBoundaryMapsToNewStep(t *testing.T) {
	steps := j(`{"a":{"start_line":36,"end_line":52},"b":{"start_line":52,"end_line":61}}`).(*jsonval.Obj)
	got := EnclosingStep(j(`{"steps":["a","b"]}`).(*jsonval.Obj), steps, 52)
	if len(got) != 1 || got[0] != steps.V("b") {
		t.Fatal(got)
	}
}

func TestSnapshotIdentityIsCheckedBeforeJoiningMetadata(t *testing.T) {
	dir := t.TempDir()
	evidence := filepath.Join(dir, "evidence")
	source := filepath.Join(dir, "source")
	support.WriteJSON(filepath.Join(evidence, "model.json"), j(`{"input_hashes":{".github/workflows/a.yml":"x"}}`))
	support.WriteText(filepath.Join(source, ".github/workflows/a.yml"), "on: push\n")
	hashes := jsonval.O(".github/workflows/a.yml", support.SHA256(filepath.Join(source, ".github/workflows/a.yml")))
	support.WriteJSON(filepath.Join(evidence, "model.json"), jsonval.O("input_hashes", hashes))
	c := jsonval.O("repository", "a/b", "commit", "c", "source", source, "evidence", evidence, "workflow_hashes", hashes)
	err := support.Catch(func() {
		(&Env{}).Normalize(c, nil, jsonval.O("repository", "other/repo", "source_revision", "c"), filepath.Join(dir, "not-written"), nil, nil, false, false)
	})
	if err == nil || !strings.Contains(err.Error(), "different repository") {
		t.Fatalf("got %v", err)
	}
}

// ---- Settings rules (fork approval, default token, repository secrets) ----

type atom struct {
	pred string
	args string // comma-joined
}

func parseAtom(text string) atom {
	m := support.FullMatch(`\s*([a-z_][a-z0-9_]*)\((.*)\)\s*`, text)
	parts := strings.Split(m[2], ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return atom{m[1], strings.Join(parts, ",")}
}

// derive is a naive bottom-up evaluation of the Horn rules, used only to check
// rule logic in tests; MulVal stays the engine.
func derive(rulesText string, facts []string) map[atom]bool {
	type rule struct {
		head atom
		body []atom
	}
	var rules []rule
	for _, m := range support.FindAll(`interaction_rule\(\((.+?) :- (.+?)\),rule_desc`, rulesText) {
		var body []atom
		for _, p := range support.FindAll(`[a-z_][a-z0-9_]*\([^()]*\)`, m[2]) {
			body = append(body, parseAtom(p[0]))
		}
		rules = append(rules, rule{parseAtom(m[1]), body})
	}
	known := map[atom]bool{}
	for _, f := range facts {
		known[parseAtom(strings.TrimRight(f, "."))] = true
	}
	unify := func(pattern, fact atom, env map[string]string) map[string]string {
		pa, fa := strings.Split(pattern.args, ","), strings.Split(fact.args, ",")
		if pattern.pred != fact.pred || len(pa) != len(fa) {
			return nil
		}
		out := map[string]string{}
		for k, v := range env {
			out[k] = v
		}
		for i, p := range pa {
			v := fa[i]
			if p[0] >= 'A' && p[0] <= 'Z' {
				if prev, ok := out[p]; ok && prev != v {
					return nil
				}
				out[p] = v
			} else if p != v {
				return nil
			}
		}
		return out
	}
	for changed := true; changed; {
		changed = false
		for _, r := range rules {
			envs := []map[string]string{{}}
			for _, a := range r.body {
				var next []map[string]string
				for _, e := range envs {
					for f := range known {
						if e2 := unify(a, f, e); e2 != nil {
							next = append(next, e2)
						}
					}
				}
				envs = next
			}
			for _, e := range envs {
				args := strings.Split(r.head.args, ",")
				for i, a := range args {
					if v, ok := e[a]; ok {
						args[i] = v
					}
				}
				n := atom{r.head.pred, strings.Join(args, ",")}
				if !known[n] {
					known[n] = true
					changed = true
				}
			}
		}
	}
	return known
}

var baseFacts = []string{"codeql_flow(f,j,d,s).", "job_event(j,workflow_run).", "platform_event_semantics(workflow_run,base_context).",
	"platform_event_semantics(pull_request,pr_definition).", "flow_in_workflow(f,wc).", "workflow_selects_name(wc,n).",
	"job_workflow(p,wp).", "workflow_name(wp,n).", "upload_named_artifact(p,u,a).", "download_named_artifact(f,d,a).",
	"download_trigger_run(f,d).", "job_event(p,pull_request).", "handoff_review_pending(f).", "credential_scope_review(f).",
	"overlay_review_pending(f).", "guard_observations(f,g).", "historical_policy_unavailable(f).",
	"runtime_unresolved(f,producer_eligibility).", "runtime_unresolved(f,execution_feasibility).", "runtime_unresolved(f,effective_authority)."}

var settings = []string{"source_policy_compatible(f).", "job_source_aligned(p).", "attacker_profile(outsider_without_merged_contribution).",
	"fork_approval_semantics(first_time_contributors_new_to_github,outsider_without_merged_contribution,no_approval).",
	"fork_approval_semantics(first_time_contributors,outsider_without_merged_contribution,approval_required).",
	"fork_approval_semantics(all_external_contributors,outsider_without_merged_contribution,approval_required).",
	"default_token_semantics(write,write).", "default_token_semantics(read,read_only)."}

func cat(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	return out
}

func deriveBase(extra ...string) map[atom]bool { return derive(RelationsRules, cat(baseFacts, extra)) }

func anyPred(k map[atom]bool, pred string) bool {
	for a := range k {
		if a.pred == pred {
			return true
		}
	}
	return false
}

func TestRuleCountAndExplanationUsesReviewedDimensions(t *testing.T) {
	if n := strings.Count(RelationsRules, "interaction_rule(("); n != 48 {
		t.Fatal(n)
	}
	for _, l := range strings.Split(RelationsRules, "\n") {
		if strings.HasPrefix(l, "interaction_rule((platform_explanation(F)") {
			for _, s := range []string{"producer_eligibility_reviewed(F)", "authority_reviewed(F)", "runtime_unresolved(F,execution_feasibility)"} {
				if !strings.Contains(l, s) {
					t.Fatal(s)
				}
			}
			return
		}
	}
	t.Fatal("no root rule")
}

func TestHistoricalExplanationStillDerivesWithoutSettings(t *testing.T) {
	if !deriveBase()[atom{"platform_explanation", "f"}] {
		t.Fatal("missing explanation")
	}
}

func TestApprovalPoliciesBlockOrAllowProducer(t *testing.T) {
	for _, c := range [][2]string{{"first_time_contributors", "fails"}, {"all_external_contributors", "fails"}, {"first_time_contributors_new_to_github", "holds"}} {
		k := deriveBase(cat(settings, []string{"observed_repository_visibility(public).", "observed_fork_approval_policy(" + c[0] + ").", "execution_policy_permits(p,pull_request)."})...)
		other := map[string]string{"fails": "holds", "holds": "fails"}[c[1]]
		if !k[atom{"producer_run_condition", "f,p," + c[1]}] || k[atom{"producer_run_condition", "f,p," + other}] {
			t.Fatal(c)
		}
	}
}

func TestApprovalNotAppliedToPrivateUnalignedOrNonPRProducer(t *testing.T) {
	k := deriveBase(cat(settings, []string{"observed_repository_visibility(private).", "observed_fork_approval_policy(all_external_contributors)."})...)
	if anyPred(k, "producer_run_condition") {
		t.Fatal("private")
	}
	var unaligned []string
	for _, x := range settings {
		if x != "job_source_aligned(p)." {
			unaligned = append(unaligned, x)
		}
	}
	k = derive(RelationsRules, cat(baseFacts, unaligned, []string{"observed_repository_visibility(public).", "observed_fork_approval_policy(all_external_contributors)."}))
	if anyPred(k, "producer_run_condition") {
		t.Fatal("unaligned")
	}
	var facts []string
	for _, x := range baseFacts {
		if x != "job_event(p,pull_request)." {
			facts = append(facts, x)
		}
	}
	facts = append(facts, "job_event(p,pull_request_target).")
	k = derive(RelationsRules, cat(facts, settings, []string{"observed_repository_visibility(public).", "observed_fork_approval_policy(all_external_contributors)."}))
	if anyPred(k, "producer_run_condition") {
		t.Fatal("non-PR producer")
	}
}

func TestDefaultTokenOnlyForUndeclaredPermissions(t *testing.T) {
	if !deriveBase(cat(settings, []string{"job_default_token_permissions(f).", "observed_default_token_permissions(write)."})...)[atom{"token_authority", "f,write"}] {
		t.Fatal("write")
	}
	if !deriveBase(cat(settings, []string{"job_default_token_permissions(f).", "observed_default_token_permissions(read)."})...)[atom{"token_authority", "f,read_only"}] {
		t.Fatal("read")
	}
	if anyPred(deriveBase(cat(settings, []string{"observed_default_token_permissions(write)."})...), "token_authority") {
		t.Fatal("declared permissions")
	}
}

func TestConfiguredRepositorySecretAtSink(t *testing.T) {
	if !deriveBase(cat(settings, []string{"sink_secret_reference(f,s,v_x).", "configured_repository_secret(v_x)."})...)[atom{"secret_availability", "f,v_x,holds"}] {
		t.Fatal("configured")
	}
	if anyPred(deriveBase(cat(settings, []string{"sink_secret_reference(f,s,v_x).", "configured_repository_secret(v_y)."})...), "secret_availability") {
		t.Fatal("other secret")
	}
}

func TestSettingsObservationsReadOnlySuccessfulValues(t *testing.T) {
	snap := j(`{"repository_metadata":{"status":200,"endpoint":"repo","payload":{"visibility":"public"}},
		"fork_approval":{"status":200,"endpoint":"fork","payload":{"approval_policy":"all_external_contributors"}},
		"defaults":{"status":200,"endpoint":"defaults","payload":{"default_workflow_permissions":"write"}},
		"secret_metadata":{"status":200,"endpoint":"secrets","payload":{"secrets":[{"name":"DEPLOY_KEY"}]}}}`).(*jsonval.Obj)
	var got []string
	for _, o := range SettingsObservations(snap, "w.yml", "platform_default", support.StringSet{"DEPLOY_KEY": true, "OTHER": true}) {
		got = append(got, o.Predicate+jsonval.Dumps(o.Args))
	}
	sort.Strings(got)
	want := []string{`configured_repository_secret["DEPLOY_KEY"]`, `job_default_token_permissions[]`, `observed_default_token_permissions["write"]`,
		`observed_fork_approval_policy["all_external_contributors"]`, `observed_repository_visibility["public"]`}
	if !reflect.DeepEqual(got, want) {
		t.Fatal(got)
	}
	for _, o := range SettingsObservations(snap, "w.yml", "job", support.StringSet{}) {
		if o.Predicate == "observed_default_token_permissions" {
			t.Fatal("declared permissions")
		}
	}
	forbidden := jsonval.NewObj()
	for _, k := range snap.Keys() {
		forbidden.Set(k, jsonval.O("status", int64(403), "endpoint", k, "payload", jsonval.O("message", "Must have admin rights")))
	}
	if got := SettingsObservations(forbidden, "w.yml", "platform_default", support.StringSet{"DEPLOY_KEY": true}); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestInventoryReadsDerivedLabels(t *testing.T) {
	model := func() *jsonval.Obj {
		return j(`{"paths":[{"id":"f_a","requirements":[{"name":"producer_eligibility","state":"unknown"},{"name":"effective_sensitive_capability","state":"unknown"},{"name":"x","state":"holds"}]}]}`).(*jsonval.Obj)
	}
	state := func(m *jsonval.Obj) any { return jsonval.AsObj(jsonval.AsList(m.V("paths"))[0]).V("state") }
	m := ApplyPlatformConclusions(model(), []any{j(`{"flow":"f_a","conclusions":["producer_run_condition(f_a,j_p,fails)"]}`)})
	if state(m) != "blocked_current_context" {
		t.Fatal(state(m))
	}
	m = ApplyPlatformConclusions(model(), []any{j(`{"flow":"f_a","conclusions":["producer_run_condition(f_a,j_p,holds)","token_authority(f_a,write)"]}`)})
	for _, r := range jsonval.AsList(jsonval.AsObj(jsonval.AsList(m.V("paths"))[0]).V("requirements")) {
		if jsonval.AsObj(r).V("state") != "holds" {
			t.Fatal(jsonval.Dumps(r))
		}
	}
	if state(m) != "supported_potential" {
		t.Fatal(state(m))
	}
	m = ApplyPlatformConclusions(model(), []any{j(`{"flow":"f_a","conclusions":["token_authority(f_a,read_only)"]}`)})
	if state(m) != "unresolved" {
		t.Fatal(state(m))
	}
}

const sem = "actor_allowlist_semantics(named_actors_only,outsider_without_merged_contribution,excluded)."

var f2 = []string{"observed_repository_visibility(public).", "observed_fork_approval_policy(first_time_contributors_new_to_github)."}

func TestOpenApprovalWithoutPermitDoesNotAllowProducer(t *testing.T) {
	if anyPred(deriveBase(cat(settings, f2)...), "producer_run_condition") {
		t.Fatal("no permit")
	}
}

func TestEventOrActorProtectionBlocksProducer(t *testing.T) {
	if !deriveBase(cat(settings, f2, []string{"execution_event_disallowed(p,pull_request)."})...)[atom{"producer_run_condition", "f,p,fails"}] {
		t.Fatal("event")
	}
	k := deriveBase(cat(settings, f2, []string{"execution_actor_allowlist(p,named_actors_only).", sem})...)
	if !k[atom{"producer_run_condition", "f,p,fails"}] || k[atom{"producer_run_condition", "f,p,holds"}] {
		t.Fatal("actor")
	}
}

func TestConsumerEventProtection(t *testing.T) {
	if !deriveBase(cat(settings, []string{"execution_event_disallowed(j,workflow_run)."})...)[atom{"current_control_condition", "f,execution_protection,fails"}] {
		t.Fatal("disallowed")
	}
	if !deriveBase(cat(settings, []string{"execution_policy_permits(j,workflow_run)."})...)[atom{"current_control_condition", "f,execution_protection,holds"}] {
		t.Fatal("permits")
	}
}

func snapOf(policies []*jsonval.Obj, complete bool, status int64) *jsonval.Obj {
	items := []any{}
	details := jsonval.NewObj()
	for i, p := range policies {
		items = append(items, jsonval.O("id", int64(i)))
		details.Set(jsonval.Str(int64(i)), jsonval.O("status", status, "endpoint", "policy/"+jsonval.Str(int64(i)), "payload", p))
	}
	return jsonval.O("execution_policies", jsonval.O("items", items, "complete", complete), "execution_policy_details", details)
}

func TestPolicyViewInterpretation(t *testing.T) {
	wf := ".github/workflows/pr-build.yml"
	events := func() *jsonval.Obj {
		return j(`{"enforcement":"active","conditions":{"workflow_path":{"include":["` + wf + `"],"exclude":[]}},"rules":[{"type":"restrict_action_events","parameters":{"allowed_events":["push"]}}]}`).(*jsonval.Obj)
	}
	obs := func(snap *jsonval.Obj, file, event string) string {
		var out []string
		for _, o := range ExecutionObservations(ExecutionPolicyView(snap, "o/r", file), event) {
			out = append(out, o.Predicate)
		}
		sort.Strings(out)
		return strings.Join(out, ",")
	}
	with := func(o *jsonval.Obj, k string, v any) *jsonval.Obj { return o.Copy().Set(k, v) }
	cases := []struct {
		snap *jsonval.Obj
		file string
		want string
	}{
		{snapOf(nil, true, 200), wf, "execution_policy_permits"},
		{snapOf([]*jsonval.Obj{events()}, true, 200), wf, "execution_event_disallowed"},
		{snapOf([]*jsonval.Obj{events()}, true, 200), ".github/workflows/other.yml", "execution_policy_permits"},
		{snapOf([]*jsonval.Obj{with(events(), "enforcement", "evaluate")}, true, 200), wf, "execution_policy_permits"},
		{snapOf([]*jsonval.Obj{with(events(), "enforcement", "disabled")}, true, 200), wf, "execution_policy_permits"},
		{snapOf([]*jsonval.Obj{j(`{"enforcement":"active","rules":[{"type":"restrict_actions_actors","parameters":{"allowed_actors":[{"id":1,"type":"User"}]}}]}`).(*jsonval.Obj)}, true, 200), wf, "execution_actor_allowlist"},
		{snapOf([]*jsonval.Obj{j(`{"enforcement":"active","rules":[{"type":"restrict_actions_actors","parameters":{"allowed_actors":[{"id":1,"type":"RepositoryRole"}]}}]}`).(*jsonval.Obj)}, true, 200), wf, ""},
		{snapOf([]*jsonval.Obj{events()}, false, 200), wf, ""},
		{snapOf([]*jsonval.Obj{events()}, true, 403), wf, ""},
		{snapOf([]*jsonval.Obj{with(events(), "conditions", j(`{"repository_property":{"include":["x"],"exclude":[]}}`))}, true, 200), wf, ""},
		{snapOf([]*jsonval.Obj{j(`{"enforcement":"active","rules":[{"type":"future_rule","parameters":{}}]}`).(*jsonval.Obj)}, true, 200), wf, ""},
	}
	for i, c := range cases {
		if got := obs(c.snap, c.file, "pull_request"); got != c.want {
			t.Errorf("case %d: got %q want %q", i, got, c.want)
		}
	}
}
