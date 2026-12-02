package platformctx

// Workflow relations: how producer and consumer workflows connect.
//
// Typed source/platform relations around existing CodeQL candidates.
// The extractor emits observations, not attack verdicts. MulVal composes them.
// This module never consumes advisory IDs, reference labels, or case-specific rules.

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

const (
	EventDoc            = "https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#workflow_run"
	PermissionDoc       = "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#how-permissions-are-calculated-for-a-workflow-job"
	DownloadDoc         = "https://github.com/dawidd6/action-download-artifact/tree/v6"
	OfficialDownloadDoc = "https://github.com/actions/download-artifact"
	WorkdirDoc          = "https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax#defaultsrunworking-directory"
	SettingsDoc         = "https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/enabling-features-for-your-repository/managing-github-actions-settings-for-a-repository"
	ApprovalDoc         = "https://docs.github.com/en/actions/how-tos/manage-workflow-runs/approve-runs-from-forks"
	// Attacker is the fixed profile: an outside contributor with an established
	// GitHub account and no merged commit or pull request in the target repository.
	Attacker        = "outsider_without_merged_contribution"
	ExecutionDoc    = "https://docs.github.com/en/actions/concepts/about-actions-policies"
	ExecutionAPIDoc = "https://docs.github.com/en/rest/actions/policies"
	environmentDoc  = "https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments#creating-an-environment"
)

// ForkPolicies maps documented approval policies to the attacker outcome (ordered).
var ForkPolicies = [][2]string{
	{"first_time_contributors_new_to_github", "no_approval"},
	{"first_time_contributors", "approval_required"},
	{"all_external_contributors", "approval_required"},
}

func forkPolicyKnown(v any) bool {
	for _, p := range ForkPolicies {
		if jsonval.Equal(v, p[0]) {
			return true
		}
	}
	return false
}

func matches(value string, patterns any) bool {
	for _, p := range support.Iter(patterns) {
		if jsonval.Equal(p, "~ALL") {
			return true
		}
		if s, ok := p.(string); ok && support.FnmatchCase(value, s) {
			return true
		}
	}
	return false
}

// PolicyView is the applicable active workflow execution protections.
type PolicyView struct {
	EventAllowlists [][]any
	ActorAllowlists [][]any
	Evidence        []any
}

// ExecutionPolicyView returns nil when the inventory is incomplete, a detail is
// unreadable, or a policy uses a condition or rule this model does not interpret.
func ExecutionPolicyView(snap *jsonval.Obj, repository, workflowFile string) *PolicyView {
	listing := jsonval.AsObj(snap.V("execution_policies"))
	if listing == nil || !jsonval.Truthy(listing.V("complete")) {
		return nil
	}
	details := jsonval.AsObj(snap.V("execution_policy_details"))
	if details == nil {
		details = jsonval.NewObj()
	}
	owner, name, _ := strings.Cut(repository, "/")
	view := &PolicyView{EventAllowlists: [][]any{}, ActorAllowlists: [][]any{}, Evidence: []any{}}
	for _, item := range support.Iter(listing.GetOr("items", []any{})) {
		r := jsonval.AsObj(details.V(jsonval.Str(support.Get(item, "id", nil))))
		if r == nil || r.Len() == 0 || !jsonval.Equal(r.V("status"), 200) || jsonval.AsObj(r.V("payload")) == nil {
			return nil
		}
		policy := jsonval.AsObj(r.V("payload"))
		if !jsonval.Equal(policy.V("enforcement"), "active") {
			continue
		}
		applies := true
		conditions := policy.V("conditions")
		if !jsonval.Truthy(conditions) {
			conditions = jsonval.NewObj()
		}
		for _, key := range jsonval.AsObj(conditions).Keys() {
			value, ok := jsonval.AsObj(conditions).V(key).(*jsonval.Obj)
			if !ok {
				return nil
			}
			include := value.GetOr("include", []any{})
			exclude := value.GetOr("exclude", []any{})
			var subject string
			switch key {
			case "workflow_path":
				subject = workflowFile
			case "repository_name":
				subject = name
			case "organization_name":
				subject = owner
			default:
				return nil
			}
			if matches(subject, exclude) || (jsonval.Truthy(include) && !matches(subject, include)) {
				applies = false
			}
		}
		if !applies {
			continue
		}
		for _, rule := range support.Iter(policy.GetOr("rules", []any{})) {
			kind := support.Get(rule, "type", nil)
			params := support.Get(rule, "parameters", nil)
			if !jsonval.Truthy(params) {
				params = jsonval.NewObj()
			}
			events, eventsOK := support.Get(params, "allowed_events", nil).([]any)
			actors, actorsOK := support.Get(params, "allowed_actors", nil).([]any)
			switch {
			case jsonval.Equal(kind, "restrict_action_events") && eventsOK:
				view.EventAllowlists = append(view.EventAllowlists, events)
			case jsonval.Equal(kind, "restrict_actions_actors") && actorsOK:
				types := []any{}
				for _, a := range actors {
					if o, ok := a.(*jsonval.Obj); ok {
						types = append(types, o.V("type"))
					}
				}
				view.ActorAllowlists = append(view.ActorAllowlists, types)
			default:
				return nil
			}
		}
		view.Evidence = append(view.Evidence, r.V("endpoint"))
	}
	return view
}

func containsAny(list []any, x any) bool {
	for _, v := range list {
		if jsonval.Equal(v, x) {
			return true
		}
	}
	return false
}

// Observation is a (predicate, value) pair.
type Observation struct{ Predicate, Value string }

// ExecutionObservations returns the observations for one job event.
func ExecutionObservations(view *PolicyView, event string) []Observation {
	if view == nil {
		return nil
	}
	var out []Observation
	for _, allowed := range view.EventAllowlists {
		if !containsAny(allowed, event) {
			out = append(out, Observation{"execution_event_disallowed", event})
			break
		}
	}
	if len(view.ActorAllowlists) > 0 {
		named := true
		for _, types := range view.ActorAllowlists {
			if containsAny(types, "RepositoryRole") {
				named = false
			}
		}
		if named {
			out = append(out, Observation{"execution_actor_allowlist", "named_actors_only"})
		}
	}
	if len(view.ActorAllowlists) == 0 {
		permits := true
		for _, allowed := range view.EventAllowlists {
			if !containsAny(allowed, event) {
				permits = false
			}
		}
		if permits {
			out = append(out, Observation{"execution_policy_permits", event})
		}
	}
	return out
}

// SettingObservation is (predicate, args or nil, evidence).
type SettingObservation struct {
	Predicate string
	Args      []any // nil means "[fid]"
	Evidence  any
}

// SettingsObservations returns documented, successfully read current settings.
func SettingsObservations(snap *jsonval.Obj, flowFile string, permissionMode any, secretRefs support.StringSet) []SettingObservation {
	var out []SettingObservation
	ok := func(key string) *jsonval.Obj {
		r := jsonval.AsObj(snap.V(key))
		if r == nil || !jsonval.Equal(r.V("status"), 200) || jsonval.AsObj(r.V("payload")) == nil {
			return nil
		}
		return r
	}
	if meta := ok("repository_metadata"); meta != nil {
		v := jsonval.AsObj(meta.V("payload")).V("visibility")
		if jsonval.Equal(v, "public") || jsonval.Equal(v, "private") || jsonval.Equal(v, "internal") {
			out = append(out, SettingObservation{"observed_repository_visibility", []any{v}, meta.V("endpoint")})
		}
	}
	if fork := ok("fork_approval"); fork != nil {
		v := jsonval.AsObj(fork.V("payload")).V("approval_policy")
		if forkPolicyKnown(v) {
			out = append(out, SettingObservation{"observed_fork_approval_policy", []any{v}, fork.V("endpoint")})
		}
	}
	if defaults := ok("defaults"); defaults != nil && jsonval.Equal(permissionMode, "platform_default") {
		v := jsonval.AsObj(defaults.V("payload")).V("default_workflow_permissions")
		if jsonval.Equal(v, "read") || jsonval.Equal(v, "write") {
			out = append(out, SettingObservation{"job_default_token_permissions", nil, jsonval.O("query", "PlatformContext.ql", "file", flowFile, "permission_mode", permissionMode)})
			out = append(out, SettingObservation{"observed_default_token_permissions", []any{v}, defaults.V("endpoint")})
		}
	}
	if secrets := ok("secret_metadata"); secrets != nil {
		names := map[string]bool{}
		for _, x := range support.Iter(jsonval.AsObj(secrets.V("payload")).GetOr("secrets", []any{})) {
			if o, isObj := x.(*jsonval.Obj); isObj {
				if s, isStr := o.V("name").(string); isStr {
					names[s] = true
				}
			}
		}
		for _, name := range secretRefs.Sorted() {
			if names[name] {
				out = append(out, SettingObservation{"configured_repository_secret", []any{name}, secrets.V("endpoint")})
			}
		}
	}
	return out
}

// SID is sid(prefix, value): prefix_<sha256(sorted json)[:20]>.
func SID(prefix string, value any) string { return support.Identity(prefix, value, 20) }

// Compact removes all whitespace (re.sub(r'\s+',”,value or ”)).
func Compact(value any) string {
	s, _ := value.(string)
	return support.Sub(`\s+`, "", s)
}

// Destination classifies a documented download path lexically.
func Destination(path any) string {
	value, _ := path.(string)
	if value == "" {
		value = "."
	}
	value = support.Strip(value)
	value = support.Sub(`\$\{\{\s*github\.workspace\s*\}\}`, "/__workspace__", value)
	value = support.Sub(`\$\{\{\s*runner\.temp\s*\}\}`, "/__runner_temp__", value)
	value = support.Sub(`\$\{\{\s*github\.run_id\s*\}\}`, "123456789", value)
	if strings.ContainsAny(value, "$\\\n~") {
		return "unknown"
	}
	norm := support.NormPath(support.PosixJoin("/__workspace__", value))
	if norm == "/__workspace__" || strings.HasPrefix(norm, "/__workspace__/") {
		return "workspace"
	}
	return "outside_workspace"
}

func fields(o *jsonval.Obj, key string) *jsonval.Obj { return jsonval.AsObj(o.V(key)) }

// ManifestInstall recognizes a single dependency-install command in the workspace root.
func ManifestInstall(step, job, workflow *jsonval.Obj) bool {
	command := support.Strip(jsonval.AsString(fields(step, "fields").GetOr("run", "")))
	if support.FullMatch(`(?:pnpm (?:i|install)|npm (?:ci|install)|yarn(?: install)?)`, command) == nil {
		return false
	}
	cwd := fields(step, "fields").GetOr("working-directory",
		fields(job, "defaults").GetOr("working-directory", fields(workflow, "defaults").GetOr("working-directory", ".")))
	s, _ := cwd.(string)
	if s == "" {
		s = "."
	}
	n := support.NormPath(s)
	return Destination(cwd) == "workspace" && (n == "." || n == "./")
}

// EnclosingStep selects the mapping(s) containing line with the latest start.
func EnclosingStep(job *jsonval.Obj, steps *jsonval.Obj, line int64) []*jsonval.Obj {
	var candidates []*jsonval.Obj
	for _, s := range jsonval.AsList(job.V("steps")) {
		step := jsonval.AsObj(steps.V(jsonval.Str(s)))
		if jsonval.AsInt(step.V("start_line")) <= line && line <= jsonval.AsInt(step.V("end_line")) {
			candidates = append(candidates, step)
		}
	}
	if len(candidates) == 0 {
		return nil
	}
	start := jsonval.AsInt(candidates[0].V("start_line"))
	for _, c := range candidates {
		if v := jsonval.AsInt(c.V("start_line")); v > start {
			start = v
		}
	}
	var out []*jsonval.Obj
	for _, c := range candidates {
		if jsonval.AsInt(c.V("start_line")) == start {
			out = append(out, c)
		}
	}
	return out
}

func appendTo(o *jsonval.Obj, key string, v any) { o.Set(key, append(jsonval.AsList(o.V(key)), v)) }

// ObservedWorkflows groups WorkflowRelations rows into workflows, jobs and steps.
func ObservedWorkflows(rows [][]string, baseline *jsonval.Obj, querySHA string) (workflows, jobs, steps *jsonval.Obj) {
	workflows, jobs, steps = jsonval.NewObj(), jsonval.NewObj(), jsonval.NewObj()
	hashes := jsonval.AsObj(baseline.V("input_hashes"))
	for i, row := range rows {
		n := i + 2
		if len(row) != 10 {
			support.ValueError("Unexpected WorkflowRelations CSV schema")
		}
		kind, file, job, index, key, value, start, end, cstart, cend := row[0], row[1], row[2], row[3], row[4], row[5], row[6], row[7], row[8], row[9]
		if !hashes.Has(file) {
			support.ValueError("Relation outside exact source snapshot")
		}
		ev := jsonval.O("query", "WorkflowRelations.ql", "query_sha256", querySHA, "csv_row", n, "file", file,
			"start_line", planner.Atoi(start), "end_line", planner.Atoi(end), "file_sha256", hashes.V(file))
		if !workflows.Has(file) {
			workflows.Set(file, jsonval.O("id", SID("w", file), "file", file, "fields", jsonval.NewObj(), "defaults", jsonval.NewObj(),
				"selectors", []any{}, "activities", []any{}, "evidence", []any{}))
		}
		w := jsonval.AsObj(workflows.V(file))
		appendTo(w, "evidence", ev)
		switch {
		case kind == "workflow_field":
			fields(w, "fields").Set(key, value)
		case kind == "workflow_default":
			fields(w, "defaults").Set(key, value)
		case kind == "workflow_run":
			if key == "workflows" {
				appendTo(w, "selectors", value)
			}
			if key == "types" {
				appendTo(w, "activities", value)
			}
		case strings.HasPrefix(kind, "job_") || strings.HasPrefix(kind, "step_"):
			jid := SID("j", []any{file, job})
			if !jsonval.AsObj(baseline.V("jobs")).Has(jid) {
				support.ValueError("Relation job outside CodeQL job identities")
			}
			if !jobs.Has(jid) {
				jobs.Set(jid, jsonval.O("id", jid, "file", file, "job", job, "fields", jsonval.NewObj(), "defaults", jsonval.NewObj(), "steps", []any{}, "evidence", []any{}))
			}
			j := jsonval.AsObj(jobs.V(jid))
			switch kind {
			case "job_field":
				fields(j, "fields").Set(key, value)
			case "job_default":
				fields(j, "defaults").Set(key, value)
			default:
				idx := planner.Atoi(index)
				identity := SID("s", []any{file, job, idx})
				if !steps.Has(identity) {
					steps.Set(identity, jsonval.O("id", identity, "job_id", jid, "index", idx, "fields", jsonval.NewObj(), "with_inputs", jsonval.NewObj(),
						"env", jsonval.NewObj(), "start_line", planner.Atoi(cstart), "end_line", planner.Atoi(cend), "evidence", []any{}))
				}
				s := jsonval.AsObj(steps.V(identity))
				if !containsAny(jsonval.AsList(j.V("steps")), identity) {
					appendTo(j, "steps", identity)
				}
				target := map[string]string{"step_field": "fields", "step_with": "with_inputs", "step_env": "env"}[kind]
				if target == "" {
					support.ValueError("Unexpected relation kind")
				}
				fields(s, target).Set(key, value)
				appendTo(s, "evidence", ev)
			}
		default:
			support.ValueError("Unexpected workflow relation kind")
		}
	}
	for _, jid := range jobs.Keys() {
		list := jsonval.AsList(jsonval.AsObj(jobs.V(jid)).V("steps"))
		sort.SliceStable(list, func(a, b int) bool {
			return jsonval.AsInt(jsonval.AsObj(steps.V(jsonval.Str(list[a]))).V("index")) < jsonval.AsInt(jsonval.AsObj(steps.V(jsonval.Str(list[b]))).V("index"))
		})
	}
	return workflows, jobs, steps
}

// RelationsQuerySHA hashes WorkflowRelations.ql (passed to Build by normalize).
func analysisScope(c *jsonval.Obj) string {
	return jsonval.Str(c.GetOr("analysis_scope", "prospective"))
}

func triggerEvents(baseline *jsonval.Obj, jid string) []string {
	var events []string
	for _, f := range jsonval.AsList(baseline.V("facts")) {
		fo := jsonval.AsObj(f)
		if jsonval.Equal(fo.V("job_id"), jid) && jsonval.Equal(fo.V("predicate"), "trigger") {
			events = append(events, jsonval.Str(fo.V("name")))
		}
	}
	return events
}

func hasString(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func alignmentState(snap *jsonval.Obj, file string) any {
	return jsonval.Path(snap.GetOr("alignment", jsonval.NewObj()), file, "state")
}

// Build composes the typed source/platform relation facts.
func Build(c, baseline *jsonval.Obj, rows [][]string, context *jsonval.Obj, querySHA string, endpointRows [][]string, endpointRowsGiven bool, snapshot *jsonval.Obj) *jsonval.Obj {
	workflows, jobs, steps := ObservedWorkflows(rows, baseline, querySHA)
	facts := []any{}
	symbols := jsonval.NewObj()
	seen := map[string]*jsonval.Obj{}
	paths := []any{}
	atom := func(value any) string {
		s := jsonval.Str(value)
		if support.FullMatch(`[a-z][a-z0-9_]*`, s) != nil {
			return s
		}
		identity := SID("v", s)
		if prev, ok := symbols.Get(identity); ok && !jsonval.Equal(prev, s) {
			support.ValueError("Symbol collision")
		}
		symbols.Set(identity, s)
		return identity
	}
	add := func(predicate string, args []any, evidence any) {
		atoms := make([]string, len(args))
		for i, a := range args {
			atoms[i] = atom(a)
		}
		text := predicate + "(" + strings.Join(atoms, ",") + ")."
		if item, ok := seen[text]; ok {
			if !containsAny(jsonval.AsList(item.V("evidence")), evidence) {
				appendTo(item, "evidence", evidence)
			}
			return
		}
		item := jsonval.O("predicate", predicate, "args", jsonval.Strings(atoms), "fact", text, "evidence", []any{evidence})
		facts = append(facts, item)
		seen[text] = item
	}
	orEvidence := func(a, b any) any {
		if jsonval.Truthy(a) {
			return a
		}
		return b
	}
	for _, jid := range jobs.Keys() {
		job := jsonval.AsObj(jobs.V(jid))
		w := jsonval.AsObj(workflows.V(jsonval.Str(job.V("file"))))
		add("job_workflow", []any{job.V("id"), w.V("id")}, orEvidence(job.V("evidence"), w.V("evidence")))
		for _, f := range jsonval.AsList(baseline.V("facts")) {
			fo := jsonval.AsObj(f)
			if jsonval.Equal(fo.V("job_id"), job.V("id")) && jsonval.Equal(fo.V("predicate"), "trigger") {
				add("job_event", []any{job.V("id"), fo.V("name")}, fo.V("evidence"))
			}
		}
		if name := fields(w, "fields").V("name"); jsonval.Truthy(name) {
			add("workflow_name", []any{w.V("id"), name}, w.V("evidence"))
		}
		for _, selector := range jsonval.AsList(w.V("selectors")) {
			if !strings.Contains(jsonval.Str(selector), "${{") {
				add("workflow_selects_name", []any{w.V("id"), selector}, w.V("evidence"))
			}
		}
		for _, identity := range jsonval.AsList(job.V("steps")) {
			s := jsonval.AsObj(steps.V(jsonval.Str(identity)))
			uses := jsonval.AsString(fields(s, "fields").GetOr("uses", ""))
			callee := strings.SplitN(uses, "@", 2)[0]
			if callee == "actions/upload-artifact" {
				name := jsonval.Str(fields(s, "with_inputs").GetOr("name", "artifact"))
				if !strings.Contains(name, "${{") {
					add("upload_named_artifact", []any{job.V("id"), s.V("id"), name}, s.V("evidence"))
				}
			}
		}
	}
	endpoints := map[string]support.StringSet{}
	for _, row := range endpointRows {
		if len(row) != 7 {
			support.ValueError("Unexpected endpoint schema")
		}
		fid := SID("f", jsonval.Strings(row[:6]))
		if endpoints[fid] == nil {
			endpoints[fid] = support.StringSet{}
		}
		endpoints[fid].Add(row[6])
	}
	baseFlows := jsonval.AsObj(baseline.V("flows"))
	if endpointRowsGiven {
		same := len(endpoints) == baseFlows.Len()
		for fid := range endpoints {
			same = same && baseFlows.Has(fid)
		}
		if !same {
			support.ValueError("Endpoint query changed the baseline finding set")
		}
	}
	contexts := map[string]*jsonval.Obj{}
	for _, p := range jsonval.AsList(context.V("paths")) {
		contexts[jsonval.Str(jsonval.AsObj(p).V("id"))] = jsonval.AsObj(p)
	}
	snap := snapshot
	if snap == nil {
		snap = jsonval.NewObj()
	}
	repository := jsonval.Str(c.V("repository"))
	if analysisScope(c) != "historical" {
		for _, jid := range jobs.Keys() {
			job := jsonval.AsObj(jobs.V(jid))
			file := jsonval.Str(job.V("file"))
			if jsonval.Equal(alignmentState(snap, file), "same") {
				add("job_source_aligned", []any{job.V("id")}, jsonval.Path(snap, "alignment", file))
			}
		}
		add("attacker_profile", []any{Attacker}, jsonval.O("profile", "Outside contributor with an established GitHub account and no merged commit or pull request in the repository"))
		for _, p := range ForkPolicies {
			add("fork_approval_semantics", []any{p[0], Attacker, p[1]}, jsonval.O("rule", SettingsDoc, "approval", ApprovalDoc))
		}
		add("default_token_semantics", []any{"write", "write"}, jsonval.O("rule", SettingsDoc, "meaning", "Permissive default: read and write access for all scopes"))
		add("default_token_semantics", []any{"read", "read_only"}, jsonval.O("rule", SettingsDoc, "meaning", "Restricted default: read access to contents and packages"))
		add("actor_allowlist_semantics", []any{"named_actors_only", Attacker, "excluded"}, jsonval.O("rule", ExecutionDoc, "assumption", "The attacker profile is not among the users, teams, bots or apps that maintainers name in an allowlist"))
		for _, jid := range jobs.Keys() {
			job := jsonval.AsObj(jobs.V(jid))
			file := jsonval.Str(job.V("file"))
			if !jsonval.Equal(alignmentState(snap, file), "same") {
				continue
			}
			view := ExecutionPolicyView(snap, repository, file)
			for _, event := range triggerEvents(baseline, jid) {
				for _, o := range ExecutionObservations(view, event) {
					endpoints := []any{ExecutionAPIDoc}
					if len(view.Evidence) > 0 {
						endpoints = view.Evidence
					}
					add(o.Predicate, []any{job.V("id"), o.Value}, jsonval.O("endpoints", endpoints, "workflow", file, "event", event))
				}
			}
		}
	}
	fids := baseFlows.Keys()
	sort.Strings(fids)
	for _, fid := range fids {
		flow := jsonval.AsObj(baseFlows.V(fid))
		jid := jsonval.Str(flow.V("job_id"))
		job := jsonval.AsObj(jobs.V(jid))
		if job == nil {
			support.ValueError("Missing complete source relations for candidate job")
		}
		flowFile := jsonval.Str(flow.V("file"))
		workflow := jsonval.AsObj(support.Item(workflows, flowFile))
		sourceFiles := endpoints[fid]
		if sourceFiles == nil {
			sourceFiles = support.StringSet{}
		}
		sourceLine := jsonval.AsInt(flow.V("source_line"))
		var sourceCandidates []*jsonval.Obj
		if len(sourceFiles) == 1 {
			sourceFile := sourceFiles.Sorted()[0]
			for _, sjid := range jobs.Keys() {
				sourceJob := jsonval.AsObj(jobs.V(sjid))
				if !jsonval.Equal(sourceJob.V("file"), sourceFile) {
					continue
				}
				for _, s := range EnclosingStep(sourceJob, steps, sourceLine) {
					ok := jsonval.AsInt(s.V("start_line")) == sourceLine
					for _, ev := range jsonval.AsList(s.V("evidence")) {
						e := jsonval.AsObj(ev)
						if jsonval.AsInt(e.V("start_line")) <= sourceLine && sourceLine <= jsonval.AsInt(e.V("end_line")) {
							ok = true
						}
					}
					if ok {
						sourceCandidates = append(sourceCandidates, s)
					}
				}
			}
		}
		sinks := EnclosingStep(job, steps, jsonval.AsInt(flow.V("sink_line")))
		if len(sinks) != 1 {
			support.ValueError("CodeQL sink does not map to one source step")
		}
		sink := sinks[0]
		var source *jsonval.Obj
		if len(sourceCandidates) == 1 {
			source = sourceCandidates[0]
		} else {
			source = jsonval.O("id", SID("unresolved_source", fid), "fields", jsonval.NewObj(), "with_inputs", jsonval.NewObj(), "env", jsonval.NewObj(),
				"evidence", []any{jsonval.O("source_files", jsonval.Strings(sourceFiles.Sorted()), "source_line", flow.V("source_line"), "reason", "Endpoint is not uniquely located in a supported local step")})
		}
		flowEvidence := jsonval.AsObj(flow.V("evidence")).Copy()
		if flowEvidence.Has("file") {
			panic(&support.Error{Kind: "TypeError", Msg: "dict() got multiple values for keyword argument 'file'"})
		}
		flowEvidence.Set("file", flow.V("file")).Set("source_files", jsonval.Strings(sourceFiles.Sorted())).Set("source_line", flow.V("source_line")).Set("sink_line", flow.V("sink_line"))
		add("codeql_flow", []any{fid, jid, source.V("id"), sink.V("id")}, flowEvidence)
		add("flow_in_workflow", []any{fid, workflow.V("id")}, workflow.V("evidence"))
		events := triggerEvents(baseline, jid)
		if !hasString(events, "workflow_run") {
			add("non_workflow_run_context", []any{fid}, jsonval.O("events", jsonval.Strings(events)))
		}
		sourceFields, inputs := fields(source, "fields"), fields(source, "with_inputs")
		download := strings.SplitN(jsonval.AsString(sourceFields.GetOr("uses", "")), "@", 2)[0]
		recognized := download == "actions/download-artifact" || download == "dawidd6/action-download-artifact"
		runKey, repoKey := "run_id", "repo"
		if download == "actions/download-artifact" {
			runKey, repoKey = "run-id", "repository"
		}
		runInput, repoInput := inputs.V(runKey), inputs.V(repoKey)
		sameRepo := repoInput == nil || Compact(repoInput) == "${{github.repository}}"
		knownName := inputs.V("name")
		// Exact syntax and named adapters only. This is a selection declaration,
		// not proof of a historical download, action integrity, or run existence.
		if recognized && sameRepo && (!jsonval.Truthy(knownName) || !strings.Contains(jsonval.Str(knownName), "${{")) {
			if jsonval.Truthy(knownName) {
				add("download_named_artifact", []any{fid, source.V("id"), knownName}, source.V("evidence"))
			} else {
				add("download_all_artifacts", []any{fid, source.V("id")}, source.V("evidence"))
			}
			adapter := OfficialDownloadDoc
			if strings.HasPrefix(download, "dawidd6") {
				adapter = DownloadDoc
			}
			switch {
			case Compact(runInput) == "${{github.event.workflow_run.id}}":
				add("download_trigger_run", []any{fid, source.V("id")}, jsonval.O("source", source.V("evidence"), "adapter", adapter))
			case runInput == nil && strings.HasPrefix(download, "dawidd6") && Compact(inputs.V("workflow")) == "${{github.event.workflow_run.workflow_id}}":
				add("download_workflow_search", []any{fid, source.V("id")}, jsonval.O("source", source.V("evidence"), "adapter", DownloadDoc))
			default:
				add("download_run_unresolved", []any{fid}, source.V("evidence"))
			}
		}
		// Keep an explicit unresolved alternative when source matching cannot
		// establish one exact producer. It does not establish attack absence.
		add("handoff_review_pending", []any{fid}, jsonval.O("reason", "Producer name/artifact/run selectors may yield candidates, not observed execution", "source", source.V("evidence")))
		add("platform_event_semantics", []any{"workflow_run", "base_context"}, jsonval.O("rule", EventDoc))
		add("platform_event_semantics", []any{"pull_request", "pr_definition"}, jsonval.O("rule", EventDoc))
		add("platform_event_semantics", []any{"pull_request_review", "pr_definition"}, jsonval.O("rule", EventDoc))
		credentials := []any{}
		caps := jsonval.AsObj(baseline.V("capabilities"))
		for _, cid := range caps.Keys() {
			capability := jsonval.AsObj(caps.V(cid))
			if jsonval.Equal(capability.V("job_id"), jid) && jsonval.Equal(capability.V("kind"), "token") {
				add("declared_write", []any{fid, capability.V("scope")}, capability.V("evidence"))
				credentials = append(credentials, capability.V("id"))
			}
		}
		secretRefs := support.StringSet{}
		var values []any
		sinkFields := fields(sink, "fields")
		values = append(values, valuesOf(fields(sink, "with_inputs"))...)
		values = append(values, valuesOf(fields(sink, "env"))...)
		values = append(values, sinkFields.GetOr("run", ""))
		for _, value := range values {
			secretRefs.Add(support.FindAllGroup(`\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`, jsonval.AsString(value))...)
		}
		sinkSecrets := secretRefs.Minus("GITHUB_TOKEN").Sorted()
		for _, name := range sinkSecrets {
			add("sink_secret_reference", []any{fid, sink.V("id"), name}, sink.V("evidence"))
		}
		var otherRefs []*jsonval.Obj
		for _, cid := range caps.Keys() {
			capability := jsonval.AsObj(caps.V(cid))
			if jsonval.Equal(capability.V("job_id"), jid) && jsonval.Equal(capability.V("kind"), "secret") && !secretRefs[jsonval.Str(capability.V("secret"))] {
				otherRefs = append(otherRefs, capability)
			}
		}
		for _, capability := range otherRefs {
			add("other_step_secret_reference", []any{fid, capability.V("secret")}, jsonval.O("source", capability.V("evidence"), "qualification", "Reference in job does not establish availability at this sink"))
		}
		otherNames := []any{}
		for _, capability := range otherRefs {
			otherNames = append(otherNames, capability.V("secret"))
		}
		add("credential_scope_review", []any{fid}, jsonval.O("sink_secret_references", jsonval.Strings(secretRefs.Sorted()), "declared_token_capabilities", credentials, "other_job_references", otherNames))
		var path any
		dest := "unknown"
		if recognized {
			path = inputs.GetOr("path", ".")
			dest = Destination(path)
			add("extraction_destination", []any{fid, source.V("id"), dest}, jsonval.O("source", source.V("evidence"), "path", path, "scope", "Documented lexical destination, not archive-entry containment"))
		}
		if ManifestInstall(sink, job, workflow) {
			add("workspace_manifest_install", []any{fid, sink.V("id")}, jsonval.O("source", sink.V("evidence"), "platform_rule", WorkdirDoc))
		}
		add("overlay_review_pending", []any{fid}, jsonval.O("reason", "Only documented destination versus a single manifest-install command is refined; archive escapes, symlinks and other writes remain outside this bounded relation"))
		guards := []any{}
		if v := fields(job, "fields").V("if"); jsonval.Truthy(v) {
			guards = append(guards, jsonval.O("scope", "consumer_job", "expression", v))
		}
		for _, pair := range []struct {
			label string
			s     *jsonval.Obj
		}{{"download", source}, {"sink", sink}} {
			if v := fields(pair.s, "fields").V("if"); jsonval.Truthy(v) {
				guards = append(guards, jsonval.O("scope", pair.label, "expression", v, "evidence", pair.s.V("evidence")))
			}
		}
		add("guard_observations", []any{fid, SID("g", guards)}, jsonval.O("guards", guards, "meaning", "Retained conditions; arbitrary guards not assumed satisfied"))
		for _, dimension := range []string{"producer_eligibility", "execution_feasibility", "effective_authority"} {
			add("runtime_unresolved", []any{fid, dimension}, jsonval.O("scope", analysisScope(c), "reason", "Not established by source declarations; current API observations are not historical evidence"))
		}
		// Emit setting observations, not computed supported/blocked conclusions.
		// The rules below interpret these in MulVal.
		if analysisScope(c) != "historical" {
			aligned := jsonval.Equal(alignmentState(snap, flowFile), "same")
			known := support.StringSet{}
			staticJob := support.Obj(support.Item(context, "static_jobs"), jid)
			if aligned {
				add("source_policy_compatible", []any{fid}, jsonval.Path(snap, "alignment", flowFile))
				var w *jsonval.Obj
				for _, x := range support.Iter(support.Get(snap.GetOr("workflows", jsonval.NewObj()), "items", []any{})) {
					if jsonval.Equal(support.Item(x, "path"), flowFile) {
						w = jsonval.AsObj(x)
						break
					}
				}
				if w != nil {
					st := w.V("state")
					for _, s := range []string{"active", "disabled_manually", "disabled_inactivity", "disabled_fork"} {
						if jsonval.Equal(st, s) {
							add("observed_workflow_state", []any{fid, st}, jsonval.O("endpoint", "workflows API", "observation", w))
							known.Add("workflow_enabled")
							break
						}
					}
				}
				policy := jsonval.AsObj(snap.GetOr("policy", jsonval.NewObj()))
				if jsonval.Equal(policy.V("status"), 200) && jsonval.AsObj(policy.V("payload")) != nil {
					payload := jsonval.AsObj(policy.V("payload"))
					if enabled, ok := payload.V("enabled").(bool); ok {
						state := "disabled"
						if enabled {
							state = "enabled"
						}
						add("observed_actions_setting", []any{fid, state}, policy.V("endpoint"))
						known.Add("repository_actions_enabled")
					}
					if jsonval.Equal(payload.V("allowed_actions"), "all") {
						add("observed_allowed_actions", []any{fid, "all"}, policy.V("endpoint"))
						known.Add("actions_allowed")
					}
				}
				for _, o := range SettingsObservations(snap, flowFile, staticJob.V("permission_mode"), secretRefs.Minus("GITHUB_TOKEN")) {
					args := o.Args
					if args == nil {
						args = []any{fid}
					}
					add(o.Predicate, args, o.Evidence)
				}
			}
			env := support.Item(staticJob, "environment")
			if env == nil {
				add("job_without_environment", []any{fid}, jsonval.O("query", "PlatformContext.ql", "file", flowFile))
				known.Add("environment_gate")
			} else if envName := jsonval.Str(env); aligned && !strings.Contains(envName, "${{") {
				for _, obs := range jsonval.AsList(context.V("external_facts")) {
					observation := jsonval.AsObj(obs)
					args := jsonval.AsList(observation.V("args"))
					if jsonval.Equal(observation.V("predicate"), "referenced_environment_absent") && jsonval.Equal(args[0], jid) && support.Casefold(jsonval.Str(args[1])) == support.Casefold(envName) {
						add("referenced_environment_absent_observation", []any{fid, env}, observation.V("evidence"))
						add("platform_environment_creation", []any{"unprotected"}, jsonval.O("rule", environmentDoc))
						known.Add("environment_gate")
					}
					if jsonval.Equal(observation.V("predicate"), "environment_has_no_configured_protection") && support.Casefold(jsonval.Str(args[1])) == support.Casefold(envName) {
						add("observed_environment_unprotected", []any{fid, env}, observation.V("evidence"))
						known.Add("environment_gate")
					}
				}
			}
			if aligned && hasString(events, "workflow_run") {
				view := ExecutionPolicyView(snap, repository, flowFile)
				for _, o := range ExecutionObservations(view, "workflow_run") {
					if o.Predicate == "execution_event_disallowed" || o.Predicate == "execution_policy_permits" {
						known.Add("execution_protection")
					}
				}
			}
			for _, condition := range []string{"repository_actions_enabled", "actions_allowed", "workflow_enabled", "environment_gate", "execution_protection"} {
				if known[condition] {
					continue
				}
				var r *jsonval.Obj
				for _, x := range jsonval.AsList(contexts[fid].V("requirements")) {
					if jsonval.Equal(jsonval.AsObj(x).V("name"), condition) {
						r = jsonval.AsObj(x)
						break
					}
				}
				if r == nil {
					panic(&support.Error{Kind: "StopIteration", Msg: ""})
				}
				add("current_control_unresolved", []any{fid, condition}, jsonval.O("reason", r.V("reason"), "evidence", r.V("evidence")))
			}
		} else {
			add("historical_policy_unavailable", []any{fid}, jsonval.O("reason", "Current settings cannot establish policy at this historical revision"))
		}
		otherNamesList := []any{}
		for _, capability := range otherRefs {
			otherNamesList = append(otherNamesList, capability.V("secret"))
		}
		paths = append(paths, jsonval.O("id", fid, "flow", flow, "source_files", jsonval.Strings(sourceFiles.Sorted()),
			"source_endpoint_mapped", !strings.HasPrefix(jsonval.Str(source.V("id")), "unresolved_source_"),
			"source_job_id", source.V("job_id"), "download_step", source.V("id"), "sink_step", sink.V("id"), "lexical_destination", dest,
			"source_guards", guards, "sink_secret_references", jsonval.Strings(sinkSecrets), "other_job_secret_references", otherNamesList))
	}
	return jsonval.O("schema", "fritkot.platform-relations.v0.2", "repository", c.V("repository"), "revision", c.V("commit"),
		"analysis_scope", analysisScope(c), "workflows", workflows, "jobs", jobs, "steps", steps,
		"facts", facts, "symbols", symbols, "paths", paths,
		"limitations", []any{"Source-level candidate handoffs, not observed historical transfers",
			"No historical platform settings inferred from current APIs", "No assumed runtime grants or feasible attack payloads",
			"Lexical extraction-destination separation is not an archive-containment or global safety proof"})
}

func valuesOf(o *jsonval.Obj) []any {
	var out []any
	for _, k := range o.Keys() {
		out = append(out, o.V(k))
	}
	return out
}

// RelationsRules is the MulVAL interpretation theory (relations.RULES).
const RelationsRules = `% Source/platform interpretation around fixed CodeQL candidates, not exploit proofs.
derived(consumer_base_context(_)).
derived(candidate_artifact_handoff(_,_,_)).
derived(exact_run_candidate(_,_,_)).
derived(searched_run_candidate(_,_,_)).
derived(pr_definition_candidate(_,_)).
derived(potential_privilege_boundary(_,_)).
derived(handoff_reviewed(_)).
derived(credential_context(_,_)).
derived(overlay_condition(_,_)).
derived(platform_explanation(_)).
derived(current_control_condition(_,_,_)).
derived(current_controls_reviewed(_)).
derived(producer_run_condition(_,_,_)).
derived(token_authority(_,_)).
derived(secret_availability(_,_,_)).
derived(producer_eligibility_reviewed(_)).
derived(authority_reviewed(_)).
:- table consumer_base_context/1.
:- table candidate_artifact_handoff/3.
:- table exact_run_candidate/3.
:- table searched_run_candidate/3.
:- table pr_definition_candidate/2.
:- table potential_privilege_boundary/2.
:- table handoff_reviewed/1.
:- table credential_context/2.
:- table overlay_condition/2.
:- table platform_explanation/1.
:- table current_control_condition/3.
:- table current_controls_reviewed/1.
:- table producer_run_condition/3.
:- table token_authority/2.
:- table secret_availability/3.
:- table producer_eligibility_reviewed/1.
:- table authority_reviewed/1.
interaction_rule((consumer_base_context(F) :- codeql_flow(F,J,D,S),job_event(J,workflow_run),platform_event_semantics(workflow_run,base_context)),rule_desc('WORKFLOW_RUN_USES_BASE_REPOSITORY_CONTEXT_NOT_PRODUCER_TOKEN',1)).
interaction_rule((candidate_artifact_handoff(F,P,D) :- flow_in_workflow(F,W),workflow_selects_name(W,N),job_workflow(P,PW),workflow_name(PW,N),upload_named_artifact(P,U,A),download_named_artifact(F,D,A)),rule_desc('MATCH_PRODUCER_NAME_AND_ARTIFACT_NAME_NOT_PROOF_OF_TRANSFER',1)).
interaction_rule((candidate_artifact_handoff(F,P,D) :- flow_in_workflow(F,W),workflow_selects_name(W,N),job_workflow(P,PW),workflow_name(PW,N),upload_named_artifact(P,U,A),download_all_artifacts(F,D)),rule_desc('DOWNLOAD_ALL_INCLUDES_MATCHING_PRODUCER_ARTIFACT_CANDIDATE',1)).
interaction_rule((exact_run_candidate(F,P,D) :- candidate_artifact_handoff(F,P,D),download_trigger_run(F,D)),rule_desc('DOWNLOAD_SELECTS_TRIGGERING_RUN_BY_DECLARATION',1)).
interaction_rule((searched_run_candidate(F,P,D) :- candidate_artifact_handoff(F,P,D),download_workflow_search(F,D)),rule_desc('WORKFLOW_SEARCH_DOES_NOT_ESTABLISH_TRIGGERING_RUN_IDENTITY',1)).
interaction_rule((pr_definition_candidate(F,P) :- candidate_artifact_handoff(F,P,D),job_event(P,pull_request),platform_event_semantics(pull_request,pr_definition)),rule_desc('PR_PRODUCER_DEFINITION_CAN_CHANGE_SUBJECT_TO_RUN_ELIGIBILITY',1)).
interaction_rule((pr_definition_candidate(F,P) :- candidate_artifact_handoff(F,P,D),job_event(P,pull_request_review),platform_event_semantics(pull_request_review,pr_definition)),rule_desc('PR_REVIEW_PRODUCER_DEFINITION_CAN_CHANGE_SUBJECT_TO_RUN_ELIGIBILITY',1)).
interaction_rule((potential_privilege_boundary(F,P) :- pr_definition_candidate(F,P),consumer_base_context(F),declared_write(F,Scope)),rule_desc('PR_PRODUCER_TO_BASE_CONSUMER_WITH_DECLARED_WRITE_SCOPE',1)).
interaction_rule((potential_privilege_boundary(F,P) :- pr_definition_candidate(F,P),consumer_base_context(F),sink_secret_reference(F,S,Name)),rule_desc('PR_PRODUCER_TO_BASE_CONSUMER_WITH_SINK_SECRET_REFERENCE',1)).
interaction_rule((handoff_reviewed(F) :- potential_privilege_boundary(F,P),exact_run_candidate(F,P,D)),rule_desc('EXACT_RUN_CANDIDATE_BOUNDARY_WITH_RUNTIME_CONDITIONS_OPEN',1)).
interaction_rule((handoff_reviewed(F) :- potential_privilege_boundary(F,P),searched_run_candidate(F,P,D)),rule_desc('SEARCHED_RUN_BOUNDARY_WITH_ADDITIONAL_SELECTION_UNCERTAINTY',1)).
interaction_rule((handoff_reviewed(F) :- exact_run_candidate(F,P,D),pr_definition_candidate(F,P),consumer_base_context(F)),rule_desc('CANDIDATE_HANDOFF_WITHOUT_ASSUMING_A_SINK_CAPABILITY',1)).
interaction_rule((handoff_reviewed(F) :- searched_run_candidate(F,P,D),pr_definition_candidate(F,P),consumer_base_context(F)),rule_desc('SEARCHED_HANDOFF_WITHOUT_ASSUMING_A_SINK_CAPABILITY',1)).
interaction_rule((handoff_reviewed(F) :- handoff_review_pending(F)),rule_desc('UNRESOLVED_HANDOFF_REMAINS_VISIBLE',1)).
interaction_rule((credential_context(F,sink_secret_reference) :- sink_secret_reference(F,S,N)),rule_desc('SECRET_REFERENCE_IS_LOCAL_TO_SINK_AVAILABILITY_UNRESOLVED',1)).
interaction_rule((credential_context(F,declared_token_write) :- declared_write(F,Scope)),rule_desc('DECLARED_SCOPE_IS_NOT_OBSERVED_HISTORICAL_AUTHORITY',1)).
interaction_rule((credential_context(F,other_step_secret_only) :- other_step_secret_reference(F,N)),rule_desc('OTHER_STEP_SECRET_REFERENCE_DOES_NOT_ESTABLISH_SINK_EXPOSURE',1)).
interaction_rule((credential_context(F,unresolved) :- credential_scope_review(F)),rule_desc('CREDENTIAL_SCOPE_REVIEW_RETAINS_UNKNOWN_AUTHORITY',1)).
interaction_rule((overlay_condition(F,destination_consistent) :- extraction_destination(F,D,workspace),workspace_manifest_install(F,S)),rule_desc('DOWNLOAD_DESTINATION_AND_MANIFEST_INSTALL_SHARE_WORKSPACE',1)).
interaction_rule((overlay_condition(F,destination_separated) :- extraction_destination(F,D,outside_workspace),workspace_manifest_install(F,S)),rule_desc('DOCUMENTED_EXTRACTION_DESTINATION_SEPARATED_FROM_MANIFEST_INSTALL_NOT_ARCHIVE_CONTAINMENT_PROOF',1)).
interaction_rule((overlay_condition(F,unresolved) :- overlay_review_pending(F)),rule_desc('OTHER_FILESYSTEM_AND_EXECUTION_EFFECTS_REMAIN_UNRESOLVED',1)).
interaction_rule((current_control_condition(F,workflow_enabled,holds) :- source_policy_compatible(F),observed_workflow_state(F,active)),rule_desc('ALIGNED_WORKFLOW_OBSERVED_ACTIVE',1)).
interaction_rule((current_control_condition(F,workflow_enabled,fails) :- source_policy_compatible(F),observed_workflow_state(F,disabled_manually)),rule_desc('ALIGNED_WORKFLOW_OBSERVED_DISABLED_MANUALLY',1)).
interaction_rule((current_control_condition(F,workflow_enabled,fails) :- source_policy_compatible(F),observed_workflow_state(F,disabled_inactivity)),rule_desc('ALIGNED_WORKFLOW_OBSERVED_DISABLED_INACTIVITY',1)).
interaction_rule((current_control_condition(F,workflow_enabled,fails) :- source_policy_compatible(F),observed_workflow_state(F,disabled_fork)),rule_desc('ALIGNED_WORKFLOW_OBSERVED_DISABLED_FORK',1)).
interaction_rule((current_control_condition(F,repository_actions_enabled,holds) :- source_policy_compatible(F),observed_actions_setting(F,enabled)),rule_desc('ALIGNED_REPOSITORY_ACTIONS_OBSERVED_ENABLED',1)).
interaction_rule((current_control_condition(F,repository_actions_enabled,fails) :- source_policy_compatible(F),observed_actions_setting(F,disabled)),rule_desc('ALIGNED_REPOSITORY_ACTIONS_OBSERVED_DISABLED',1)).
interaction_rule((current_control_condition(F,actions_allowed,holds) :- source_policy_compatible(F),observed_allowed_actions(F,all)),rule_desc('ALIGNED_POLICY_ALLOWS_ALL_ACTIONS',1)).
interaction_rule((current_control_condition(F,environment_gate,holds) :- job_without_environment(F)),rule_desc('JOB_HAS_NO_ENVIRONMENT_GATE_REFERENCE',1)).
interaction_rule((current_control_condition(F,environment_gate,holds) :- source_policy_compatible(F),observed_environment_unprotected(F,E)),rule_desc('REFERENCED_ENVIRONMENT_HAS_NO_CONFIGURED_PROTECTION',1)).
interaction_rule((current_control_condition(F,environment_gate,holds) :- source_policy_compatible(F),referenced_environment_absent_observation(F,E),platform_environment_creation(unprotected)),rule_desc('ABSENT_LITERAL_ENVIRONMENT_AUTO_CREATES_WITHOUT_CONFIGURED_PROTECTION',1)).
interaction_rule((current_control_condition(F,R,unknown) :- current_control_unresolved(F,R)),rule_desc('UNAVAILABLE_OR_UNSUPPORTED_CURRENT_CONTROL_REMAINS_UNKNOWN',1)).
interaction_rule((current_controls_reviewed(F) :- historical_policy_unavailable(F)),rule_desc('HISTORICAL_POLICY_REMAINS_UNKNOWN_NO_SUBSTITUTION_WITH_CURRENT_SETTINGS',1)).
interaction_rule((current_controls_reviewed(F) :- current_control_condition(F,repository_actions_enabled,A),current_control_condition(F,actions_allowed,B),current_control_condition(F,workflow_enabled,C),current_control_condition(F,environment_gate,D),current_control_condition(F,execution_protection,E)),rule_desc('CURRENT_CONTROL_STATES_RECORDED_INCLUDING_UNKNOWN',1)).
interaction_rule((producer_run_condition(F,P,fails) :- pr_definition_candidate(F,P),job_event(P,pull_request),job_source_aligned(P),source_policy_compatible(F),observed_repository_visibility(public),observed_fork_approval_policy(Pol),attacker_profile(A),fork_approval_semantics(Pol,A,approval_required)),rule_desc('FORK_PR_PRODUCER_RUN_NEEDS_MAINTAINER_APPROVAL_FOR_ATTACKER_PROFILE',1)).
interaction_rule((producer_run_condition(F,P,holds) :- pr_definition_candidate(F,P),job_event(P,pull_request),job_source_aligned(P),source_policy_compatible(F),observed_repository_visibility(public),observed_fork_approval_policy(Pol),attacker_profile(A),fork_approval_semantics(Pol,A,no_approval),execution_policy_permits(P,pull_request)),rule_desc('FORK_PR_PRODUCER_RUNS_WITHOUT_APPROVAL_FOR_ATTACKER_PROFILE',1)).
interaction_rule((token_authority(F,A) :- consumer_base_context(F),source_policy_compatible(F),job_default_token_permissions(F),observed_default_token_permissions(D),default_token_semantics(D,A)),rule_desc('UNDECLARED_JOB_PERMISSIONS_TAKE_REPOSITORY_DEFAULT_TOKEN',1)).
interaction_rule((secret_availability(F,N,holds) :- consumer_base_context(F),source_policy_compatible(F),sink_secret_reference(F,S,N),configured_repository_secret(N)),rule_desc('SINK_SECRET_IS_A_CONFIGURED_REPOSITORY_SECRET_IN_BASE_CONTEXT',1)).
interaction_rule((producer_eligibility_reviewed(F) :- producer_run_condition(F,P,State)),rule_desc('PRODUCER_ELIGIBILITY_FROM_CURRENT_FORK_APPROVAL_POLICY',1)).
interaction_rule((producer_eligibility_reviewed(F) :- runtime_unresolved(F,producer_eligibility)),rule_desc('UNRESOLVED_PRODUCER_ELIGIBILITY_REMAINS_VISIBLE',1)).
interaction_rule((authority_reviewed(F) :- token_authority(F,A)),rule_desc('AUTHORITY_FROM_CURRENT_DEFAULT_TOKEN_SETTING',1)).
interaction_rule((authority_reviewed(F) :- secret_availability(F,N,State)),rule_desc('AUTHORITY_FROM_CONFIGURED_REPOSITORY_SECRET',1)).
interaction_rule((authority_reviewed(F) :- runtime_unresolved(F,effective_authority)),rule_desc('UNRESOLVED_EFFECTIVE_AUTHORITY_REMAINS_VISIBLE',1)).
interaction_rule((platform_explanation(F) :- codeql_flow(F,J,D,S),handoff_reviewed(F),credential_context(F,C),overlay_condition(F,O),guard_observations(F,G),current_controls_reviewed(F),producer_eligibility_reviewed(F),runtime_unresolved(F,execution_feasibility),authority_reviewed(F)),rule_desc('PLATFORM_EXPLANATION_WITH_EXPLICIT_OPEN_RUNTIME_REQUIREMENTS_NOT_AN_ATTACK_PROOF',1)).
interaction_rule((producer_run_condition(F,P,fails) :- pr_definition_candidate(F,P),job_event(P,pull_request),job_source_aligned(P),source_policy_compatible(F),execution_event_disallowed(P,pull_request)),rule_desc('EXECUTION_PROTECTION_DISALLOWS_PULL_REQUEST_EVENT_FOR_PRODUCER',1)).
interaction_rule((producer_run_condition(F,P,fails) :- pr_definition_candidate(F,P),job_event(P,pull_request),job_source_aligned(P),source_policy_compatible(F),execution_actor_allowlist(P,named_actors_only),attacker_profile(A),actor_allowlist_semantics(named_actors_only,A,excluded)),rule_desc('EXECUTION_PROTECTION_ACTOR_ALLOWLIST_EXCLUDES_ATTACKER_PROFILE',1)).
interaction_rule((current_control_condition(F,execution_protection,fails) :- source_policy_compatible(F),codeql_flow(F,J,D,S),job_event(J,workflow_run),execution_event_disallowed(J,workflow_run)),rule_desc('EXECUTION_PROTECTION_DISALLOWS_WORKFLOW_RUN_EVENT_FOR_CONSUMER',1)).
interaction_rule((current_control_condition(F,execution_protection,holds) :- source_policy_compatible(F),codeql_flow(F,J,D,S),job_event(J,workflow_run),execution_policy_permits(J,workflow_run)),rule_desc('EXECUTION_PROTECTIONS_PERMIT_WORKFLOW_RUN_EVENT_FOR_CONSUMER',1)).
`

// requiredPrimitives lists primitives the rules reference even without instances (ordered).
var requiredPrimitives = []struct {
	name  string
	arity int
}{
	{"job_workflow", 2}, {"job_event", 2}, {"workflow_name", 2}, {"workflow_selects_name", 2}, {"upload_named_artifact", 3},
	{"codeql_flow", 4}, {"flow_in_workflow", 2}, {"non_workflow_run_context", 1}, {"download_named_artifact", 3}, {"download_all_artifacts", 2},
	{"download_trigger_run", 2}, {"download_workflow_search", 2}, {"download_run_unresolved", 1}, {"handoff_review_pending", 1},
	{"platform_event_semantics", 2}, {"declared_write", 2}, {"sink_secret_reference", 3}, {"other_step_secret_reference", 2},
	{"credential_scope_review", 1}, {"extraction_destination", 3}, {"workspace_manifest_install", 2}, {"overlay_review_pending", 1},
	{"guard_observations", 2}, {"runtime_unresolved", 2}, {"historical_policy_unavailable", 1}, {"source_policy_compatible", 1},
	{"observed_workflow_state", 2}, {"observed_actions_setting", 2}, {"observed_allowed_actions", 2}, {"job_without_environment", 1},
	{"referenced_environment_absent_observation", 2}, {"platform_environment_creation", 1}, {"observed_environment_unprotected", 2}, {"current_control_unresolved", 2},
	{"job_source_aligned", 1}, {"observed_repository_visibility", 1}, {"observed_fork_approval_policy", 1}, {"attacker_profile", 1}, {"fork_approval_semantics", 3},
	{"job_default_token_permissions", 1}, {"observed_default_token_permissions", 1}, {"default_token_semantics", 2}, {"configured_repository_secret", 1},
	{"execution_event_disallowed", 2}, {"execution_actor_allowlist", 2}, {"execution_policy_permits", 2}, {"actor_allowlist_semantics", 3},
}

func underscores(n int) string {
	parts := make([]string, n)
	for i := range parts {
		parts[i] = "_"
	}
	return strings.Join(parts, ",")
}

var conclusionPrefixes = []string{"consumer_base_context", "candidate_artifact_handoff", "exact_run_candidate", "searched_run_candidate", "pr_definition_candidate",
	"potential_privilege_boundary", "credential_context", "overlay_condition", "current_control_condition", "producer_run_condition", "token_authority", "secret_availability"}

// CommandFunc runs one MulVAL invocation (replaceable in tests).
type CommandFunc func(argv []string, log string, allowed ...int) support.Result

// RelationsTheory writes rules.P/facts.P/fact-evidence.json/symbols.json and returns the theory.
func RelationsTheory(model *jsonval.Obj, out string) string {
	support.Must(os.MkdirAll(out, 0o755))
	arities := map[string]int{}
	for _, f := range jsonval.AsList(model.V("facts")) {
		fo := jsonval.AsObj(f)
		pred := jsonval.Str(fo.V("predicate"))
		arity := len(jsonval.AsList(fo.V("args")))
		if prev, ok := arities[pred]; ok && prev != arity {
			support.ValueError("Inconsistent predicate arity")
		}
		arities[pred] = arity
	}
	preds := make([]string, 0, len(arities))
	for p := range arities {
		preds = append(preds, p)
	}
	sort.Strings(preds)
	lines := make([]string, len(preds))
	for i, p := range preds {
		lines[i] = "primitive(" + p + "(" + underscores(arities[p]) + "))."
	}
	primitives := strings.Join(lines, "\n")
	// Rules may reference a primitive with no observed instance in this repo.
	for _, r := range requiredPrimitives {
		if _, ok := arities[r.name]; !ok {
			primitives += "\nprimitive(" + r.name + "(" + underscores(r.arity) + "))."
		}
	}
	theory := primitives + "\n" + RelationsRules
	support.WriteTextNoParents(filepath.Join(out, "rules.P"), theory)
	var factLines []string
	for _, f := range jsonval.AsList(model.V("facts")) {
		factLines = append(factLines, jsonval.Str(jsonval.AsObj(f).V("fact")))
	}
	support.WriteTextNoParents(filepath.Join(out, "facts.P"), strings.Join(factLines, "\n")+"\n")
	support.WriteTextNoParents(filepath.Join(out, "fact-evidence.json"), jsonval.DumpsIndent(model.V("facts"), 2)+"\n")
	support.WriteTextNoParents(filepath.Join(out, "symbols.json"), jsonval.DumpsIndent(model.V("symbols"), 2)+"\n")
	return theory
}

// GraphLabels returns column 2 of 4-column AttackGraph.txt rows.
func GraphLabels(graph string) []string {
	var labels []string
	for _, row := range support.ReadCSV(graph) {
		if len(row) == 4 {
			labels = append(labels, row[1])
		}
	}
	return labels
}

// RelationsReason asks MulVAL for platform_explanation(F) for every path.
func RelationsReason(model *jsonval.Obj, out string, command CommandFunc, cli, image string) []any {
	theory := RelationsTheory(model, out)
	results := []any{}
	for _, p := range jsonval.AsList(model.V("paths")) {
		fid := jsonval.Str(jsonval.AsObj(p).V("id"))
		folder := filepath.Join(out, fid)
		support.Must(os.MkdirAll(folder, 0o755))
		goal := fmt.Sprintf("platform_explanation(%s)", fid)
		support.WriteTextNoParents(filepath.Join(folder, "input.P"), theory+"\n"+support.ReadText(filepath.Join(out, "facts.P"))+"\nattackGoal("+goal+").\n")
		command([]string{cli, "reason", "mulval", "--input", filepath.Join(folder, "input.P"), "--out", filepath.Join(folder, "proof"), "--docker-image", image}, filepath.Join(folder, "command.log"), 0, 4)
		graph := filepath.Join(folder, "proof/AttackGraph.txt")
		if !support.NonEmpty(graph) {
			support.RuntimeError("Missing platform explanation proof")
		}
		labels := GraphLabels(graph)
		if !hasString(labels, goal) {
			support.ValueError("Platform explanation root mismatch")
		}
		set := support.StringSet{}
		for _, label := range labels {
			for _, prefix := range conclusionPrefixes {
				if strings.HasPrefix(label, prefix+"(") {
					set.Add(label)
				}
			}
		}
		results = append(results, jsonval.O("flow", fid, "goal", goal, "proof", graph, "conclusions", jsonval.Strings(set.Sorted()), "attack_confirmed", false))
	}
	support.WriteTextNoParents(filepath.Join(out, "proof-results.json"), jsonval.DumpsIndent(results, 2)+"\n")
	return results
}
