// Package platformctx is the platform-context pipeline: CodeQL evidence + read-only GitHub platform snapshots -> contextual
// MulVal LAGs.
//
// No repository code, workflow, artifact payload, or generated repair is executed.
// No manually populated case facts or synthetic event profiles are accepted.
package platformctx

import (
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Env holds the project paths and pinned tools the pipeline uses.
type Env struct {
	Root   string
	Here   string
	CodeQL string
	Cache  string
	CLI    string // .cache/fritkot-ui
	Image  string
	// Command runs a MulVAL/CodeQL command; tests replace it.
	Command CommandFunc
	// GH runs `gh api`; tests replace it.
	GH func(argv []string) (support.Result, error)
	// Sleep is time.Sleep; tests replace it.
	Sleep func(time.Duration)
}

// NewEnv returns the default paths under the project root.
func NewEnv() *Env {
	root := support.Root()
	e := &Env{
		Root:   root,
		Here:   filepath.Join(root, "prototypes", "platform-context"),
		CodeQL: filepath.Join(root, ".cache/codeql-comparison/cli-v2.27.3/codeql/codeql"),
		Cache:  filepath.Join(root, ".cache/codeql-comparison/common-cache"),
		CLI:    filepath.Join(root, ".cache/fritkot-ui"),
		Image:  planner.Image,
		Sleep:  time.Sleep,
	}
	e.Command = func(argv []string, log string, allowed ...int) support.Result {
		return support.Command(root, argv, log, allowed...)
	}
	e.GH = func(argv []string) (support.Result, error) { return support.Run("", argv, "", 90*time.Second) }
	return e
}

// Now is datetime.now(timezone.utc).isoformat().
func Now() string { return support.NowISO() }

// Emit prints a timestamped progress line.
func Emit(x any) { fmt.Println(Now(), jsonval.Str(x)) }

// Ident is ident(prefix,*args): prefix_<sha256(sorted json of args)[:18]>.
func Ident(prefix string, args ...any) string { return support.Identity(prefix, args, 18) }

// API caches read-only GitHub API responses under out/api.
type API struct {
	env     *Env
	Out     string
	Records []any
	// Get can be replaced in tests (patch.object(api,'get')).
	GetFunc func(kind, endpoint string, headers []string) *jsonval.Obj
}

// NewAPI is API(out).
func NewAPI(env *Env, out string) *API {
	a := &API{env: env, Out: out, Records: []any{}}
	a.GetFunc = a.get
	return a
}

var keptHeaders = map[string]bool{"etag": true, "link": true, "x-ratelimit-remaining": true, "x-ratelimit-reset": true, "x-github-request-id": true}

// Get fetches (or replays) one endpoint.
func (a *API) Get(kind, endpoint string, headers ...string) *jsonval.Obj {
	return a.GetFunc(kind, endpoint, headers)
}

func (a *API) get(kind, endpoint string, requestHeaders []string) *jsonval.Obj {
	f := filepath.Join(a.Out, "api", Ident("response", endpoint)+".json")
	var r *jsonval.Obj
	if support.Exists(f) {
		r = support.ReadObj(f)
	} else {
		started := Now()
		attempts := []any{}
		body, status, errText := "", int64(0), ""
		// Kept as evaluated, so API ledgers stay comparable across runs: the
		// first attempt sends no -H options and retries send the previous
		// response's header *names*. The requested API-version header is never
		// sent.
		var responseHeaders *jsonval.Obj = jsonval.NewObj()
		_ = requestHeaders
		for attempt := 0; attempt < 3; attempt++ {
			argv := []string{"gh", "api", "--include", "-X", "GET", endpoint}
			for _, h := range responseHeaders.Keys() {
				argv = append(argv, "-H", h)
			}
			proc, err := a.env.GH(argv)
			if err != nil {
				panic(err)
			}
			raw := strings.ReplaceAll(proc.Stdout, "\r\n", "\n")
			head, rest, found := strings.Cut(raw, "\n\n")
			body = ""
			if found {
				body = rest
			}
			status = 0
			if m := support.Search(`^HTTP/\S+\s+(\d+)`, head); m != nil {
				status = planner.Atoi(m[1])
			}
			responseHeaders = jsonval.NewObj()
			lines := support.SplitLines(head)
			if len(lines) > 0 {
				for _, line := range lines[1:] {
					if !strings.Contains(line, ":") {
						continue
					}
					k, v, _ := strings.Cut(line, ":")
					key := strings.ToLower(support.Strip(k))
					if keptHeaders[key] {
						responseHeaders.Set(key, support.Strip(v))
					}
				}
			}
			errText = support.LastRunes(proc.Stderr, 1000)
			attempts = append(attempts, jsonval.O("status", status, "exit_code", int64(proc.ReturnCode)))
			if status != 0 && status != 429 && status != 500 && status != 502 && status != 503 && status != 504 {
				break
			}
			if attempt < 2 {
				a.env.Sleep(time.Duration(attempt+1) * time.Second)
			}
		}
		payload, err := jsonval.Loads([]byte(body))
		if err != nil {
			payload = nil
		}
		var errValue any
		if status < 200 || status >= 300 {
			errValue = errText
		}
		r = jsonval.O("kind", kind, "endpoint", endpoint, "method", "GET", "status", status, "observed_at", started, "completed_at", Now(),
			"headers", responseHeaders, "body_sha256", support.SHA256Bytes([]byte(body)), "payload", payload, "attempts", attempts, "error", errValue)
		support.WriteJSON(f, r)
	}
	a.Records = append(a.Records, jsonval.O("kind", kind, "endpoint", endpoint, "file", f, "status", r.V("status"), "observed_at", r.V("observed_at"), "body_sha256", r.V("body_sha256")))
	return r
}

// Pages follows rel="next" up to maxPages (3); key selects the list field.
func (a *API) Pages(kind, endpoint, key string, headers ...string) *jsonval.Obj {
	items, records := []any{}, []any{}
	complete := false
	sep := "?"
	if strings.Contains(endpoint, "?") {
		sep = "&"
	}
	for page := 1; page <= 3; page++ {
		r := a.Get(kind, fmt.Sprintf("%s%sper_page=100&page=%d", endpoint, sep, page), headers...)
		records = append(records, r)
		if !jsonval.Equal(r.V("status"), 200) {
			break
		}
		// A successful HTTP code with a malformed/missing list is not a
		// complete empty inventory; absence-based reasoning needs both.
		payload := r.V("payload")
		if key != "" && (jsonval.AsObj(payload) == nil || !jsonval.AsObj(payload).Has(key)) {
			break
		}
		value := payload
		if key != "" {
			value = jsonval.AsObj(payload).V(key)
		}
		list, ok := value.([]any)
		if !ok {
			break
		}
		items = append(items, list...)
		if !strings.Contains(jsonval.Str(support.Get(r.V("headers"), "link", "")), `rel="next"`) {
			complete = true
			break
		}
	}
	return jsonval.O("items", items, "complete", complete, "records", records)
}

func (e *Env) query(evidence, out, name, csvName, stampName, queryLog, decodeLog string) [][]string {
	support.Must(os.MkdirAll(out, 0o755))
	target := filepath.Join(out, csvName)
	query := filepath.Join(e.Here, "queries", name+".ql")
	fingerprint := jsonval.O("query_sha256", support.SHA256(query), "model_sha256", support.SHA256(filepath.Join(evidence, "model.json")))
	stamp := filepath.Join(out, stampName)
	if !support.Exists(target) || !support.Exists(stamp) || !jsonval.Equal(support.ReadJSON(stamp), fingerprint) {
		bqrs := filepath.Join(out, name+".bqrs")
		e.Command([]string{e.CodeQL, "query", "run", query, "--database=" + filepath.Join(evidence, "codeql-db"), "--output=" + bqrs, "--threads=2", "--ram=2048", "--common-caches=" + e.Cache}, filepath.Join(out, queryLog))
		e.Command([]string{e.CodeQL, "bqrs", "decode", bqrs, "--format=csv", "--output=" + target}, filepath.Join(out, decodeLog))
		support.WriteJSON(stamp, fingerprint)
	}
	return support.ReadCSVBody(target)
}

// ContextQuery runs PlatformContext.ql (cached by query/model fingerprint).
func (e *Env) ContextQuery(evidence, out string) [][]string {
	return e.query(evidence, out, "PlatformContext", "PlatformContext.csv", "query-fingerprint.json", "query.log", "decode.log")
}

// RelationsQuery runs WorkflowRelations.ql.
func (e *Env) RelationsQuery(evidence, out string) [][]string {
	return e.query(evidence, out, "WorkflowRelations", "WorkflowRelations.csv", "relations-fingerprint.json", "relations-query.log", "relations-decode.log")
}

// EndpointQuery runs FlowEndpoints.ql.
func (e *Env) EndpointQuery(evidence, out string) [][]string {
	return e.query(evidence, out, "FlowEndpoints", "FlowEndpoints.csv", "endpoints-fingerprint.json", "endpoints-query.log", "endpoints-decode.log")
}

func payloadGet(r *jsonval.Obj, key string, def any) any {
	return support.Get(r.V("payload"), key, def)
}

// b64decode is base64.b64decode (non-alphabet characters discarded).
func b64decode(s string) []byte {
	var clean strings.Builder
	for _, c := range s {
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' {
			clean.WriteRune(c)
		}
	}
	data, err := base64.StdEncoding.DecodeString(clean.String())
	if err != nil {
		panic(&support.Error{Kind: "binascii.Error", Msg: "Incorrect padding"})
	}
	return data
}

var repoPattern = `[\w.-]+/[\w.-]+`

// Collect takes the read-only GitHub platform snapshot.
func (e *Env) Collect(c *jsonval.Obj, out string) *jsonval.Obj {
	repo := jsonval.Str(c.V("repository"))
	if support.FullMatch(repoPattern, repo) == nil {
		support.ValueError("Invalid repository identity")
	}
	api := NewAPI(e, out)
	base := "repos/" + repo
	metadata := api.Get("repository", base)
	var def any
	if jsonval.Equal(metadata.V("status"), 200) {
		def = support.Get(metadata.GetOr("payload", jsonval.NewObj()), "default_branch", nil)
	}
	policy := api.Get("actions_policy", base+"/actions/permissions")
	defaults := api.Get("token_defaults", base+"/actions/permissions/workflow")
	fork := api.Get("fork_approval", base+"/actions/permissions/fork-pr-contributor-approval")
	secrets := api.Get("secret_metadata", base+"/actions/secrets?per_page=100")
	envs := api.Pages("environments", base+"/environments", "environments")
	envDetails := jsonval.NewObj()
	for _, item := range support.Head(jsonval.AsList(envs.V("items")), 100) {
		name := jsonval.Str(support.Item(item, "name"))
		r := api.Get("environment_detail", base+"/environments/"+support.Quote(name, ""))
		envDetails.Set(name, r)
		// GET branch-policy metadata only; no deployment, approval, or mutation.
		if jsonval.Equal(r.V("status"), 200) && jsonval.Truthy(payloadGet(r, "deployment_branch_policy", jsonval.NewObj())) {
			api.Pages("environment_branches", base+"/environments/"+support.Quote(name, "")+"/deployment-branch-policies", "branch_policies")
		}
	}
	rules := api.Pages("rulesets", base+"/rulesets?includes_parents=true", "")
	// Workflow execution protections (Actions policies), including inherited ones.
	version := "X-GitHub-Api-Version: 2026-03-10"
	execution := api.Pages("execution_policies", base+"/actions/policies", "policies", version)
	executionDetails := jsonval.NewObj()
	for _, x := range support.Head(jsonval.AsList(execution.V("items")), 50) {
		if o, ok := x.(*jsonval.Obj); ok {
			id := jsonval.Str(o.V("id"))
			executionDetails.Set(id, api.Get("execution_policy_detail", base+"/actions/policies/"+id, version))
		}
	}
	if len(jsonval.AsList(execution.V("items"))) > 50 {
		execution.Set("complete", false)
	}
	for _, rule := range support.Head(jsonval.AsList(rules.V("items")), 20) {
		api.Get("ruleset_detail", base+"/rulesets/"+jsonval.Str(support.Item(rule, "id")))
	}
	if jsonval.Truthy(def) {
		api.Get("branch_protection", base+"/branches/"+support.Quote(jsonval.Str(def), "")+"/protection")
	}
	workflows := api.Pages("workflows", base+"/actions/workflows", "workflows")
	runs := api.Get("runs", base+"/actions/runs?per_page=20")
	artifacts := api.Get("artifacts", base+"/actions/artifacts?per_page=20")
	if jsonval.Equal(runs.V("status"), 200) {
		for _, run := range support.Head(support.Iter(payloadGet(runs, "workflow_runs", []any{})), 3) {
			id := jsonval.Str(support.Item(run, "id"))
			api.Get("run_approvals", base+"/actions/runs/"+id+"/approvals")
			api.Get("pending_deployments", base+"/actions/runs/"+id+"/pending_deployments")
		}
	}
	// Align flow-containing workflow bytes with current default-branch source.
	// This does not assert that any observed run executed those exact bytes.
	_ = support.ReadJSON(filepath.Join(jsonval.Str(c.V("evidence")), "model.json"))
	alignment := jsonval.NewObj()
	hashes := jsonval.AsObj(c.V("workflow_hashes"))
	if jsonval.Truthy(def) {
		head := api.Get("default_head", base+"/commits/"+support.Quote(jsonval.Str(def), ""))
		var current any
		if jsonval.Equal(head.V("status"), 200) {
			current = payloadGet(head, "sha", nil)
		}
		// Every workflow file, not only flow files: producer eligibility uses
		// the producer's own alignment.
		files := hashes.Keys()
		sort.Strings(files)
		for _, file := range files {
			switch {
			case jsonval.Equal(current, c.V("commit")):
				alignment.Set(file, jsonval.O("state", "same", "evidence", head.V("endpoint"), "current_commit", current, "sha256", hashes.V(file)))
			case jsonval.Truthy(current):
				r := api.Get("current_workflow_source", base+"/contents/"+support.Quote(file, "/")+"?ref="+jsonval.Str(current))
				if jsonval.Equal(r.V("status"), 200) && jsonval.Equal(payloadGet(r, "encoding", nil), "base64") && jsonval.Equal(payloadGet(r, "type", nil), "file") {
					content := b64decode(jsonval.Str(payloadGet(r, "content", nil)))
					digest := support.SHA256Bytes(content)
					if !jsonval.Equal(payloadGet(r, "sha", nil), support.GitBlobSHA1(content)) {
						support.ValueError("API content blob mismatch")
					}
					state := "changed"
					if digest == jsonval.Str(hashes.V(file)) {
						state = "same"
					}
					alignment.Set(file, jsonval.O("state", state, "evidence", r.V("endpoint"), "current_commit", current, "sha256", digest))
				} else {
					alignment.Set(file, jsonval.O("state", "unknown", "evidence", r.V("endpoint"), "current_commit", current))
				}
			}
		}
	}
	snapshot := jsonval.O("repository", repo, "repository_metadata", metadata, "source_revision", c.V("commit"),
		"temporal_scope", "Current platform snapshot for prospective analysis; no historical settings or executed workflow bytes inferred",
		"policy", policy, "defaults", defaults, "fork_approval", fork, "secret_metadata", secrets, "environments", envs,
		"environment_details", envDetails, "rulesets", rules, "execution_policies", execution, "execution_policy_details", executionDetails,
		"workflows", workflows, "runs", runs, "artifacts", artifacts, "alignment", alignment)
	support.WriteJSON(filepath.Join(out, "api-index.json"), api.Records)
	support.WriteJSON(filepath.Join(out, "platform-snapshot.json"), snapshot)
	return snapshot
}

func isSetting(v any) bool {
	switch v.(type) {
	case string, bool, int64, int:
		return true
	}
	return jsonval.IsInt(v)
}

// Normalize joins static CodeQL context, platform observations and requirements.
func (e *Env) Normalize(c *jsonval.Obj, static [][]string, snapshot *jsonval.Obj, out string, relationRows, endpointRows [][]string, withRelations, withEndpoints bool) *jsonval.Obj {
	model := support.ReadObj(filepath.Join(jsonval.Str(c.V("evidence")), "model.json"))
	hashes := jsonval.AsObj(c.V("workflow_hashes"))
	if !jsonval.Equal(model.V("input_hashes"), hashes) || !jsonval.Equal(planner.WorkflowHashes(jsonval.Str(c.V("source"))), hashes) {
		support.ValueError("CodeQL evidence/source snapshot mismatch")
	}
	if !jsonval.Equal(snapshot.V("repository"), c.V("repository")) || !jsonval.Equal(snapshot.V("source_revision"), c.V("commit")) {
		support.ValueError("Platform snapshot belongs to a different repository or source revision")
	}
	repo := c.V("repository")
	jobs := jsonval.NewObj()
	facts := []any{}
	factIDs := map[string]bool{}
	fact := func(pred string, args []any, evidence any, kind string) {
		id := Ident("fact", pred, args)
		if factIDs[id] {
			return
		}
		factIDs[id] = true
		facts = append(facts, jsonval.O("id", id, "predicate", pred, "args", args, "evidence", evidence, "kind", kind))
	}
	modelJobs := jsonval.AsObj(model.V("jobs"))
	for _, row := range static {
		if len(row) != 7 {
			support.ValueError("not enough values to unpack (expected 7, got %d)", len(row))
		}
		kind, file, job, name, value, start := row[0], row[1], row[2], row[3], row[4], row[5]
		jid := planner.Identity("j", []any{file, job})
		if !modelJobs.Has(jid) || !hashes.Has(file) {
			support.ValueError("Static join outside exact CodeQL model")
		}
		if !jobs.Has(jid) {
			jobs.Set(jid, jsonval.O("file", file, "job", job, "environment", "${{ unresolved_environment }}", "permission_mode", nil))
		}
		item := jsonval.AsObj(jobs.V(jid))
		ev := jsonval.O("query", "PlatformContext.ql", "file", file, "start_line", planner.Atoi(start), "file_sha256", hashes.V(file))
		fact("static_"+kind, []any{jid, name, value}, ev, "codeql")
		if kind == "environment" {
			if name == "absent" {
				item.Set("environment", nil)
			} else {
				item.Set("environment", value)
			}
		}
		if kind == "permission_mode" {
			item.Set("permission_mode", value)
		}
	}
	// The facts inventory includes collected data even if it does not constrain
	// a CodeQL flow. Linkage metrics below distinguish inventory from use.
	for _, key := range []string{"policy", "defaults", "fork_approval"} {
		r := jsonval.AsObj(snapshot.V(key))
		if jsonval.Equal(r.V("status"), 200) {
			payload := r.V("payload")
			if jsonval.AsObj(payload) == nil {
				support.Get(payload, "items", nil) // raises on a non-object payload
			}
			for _, name := range jsonval.AsObj(payload).Keys() {
				value := jsonval.AsObj(payload).V(name)
				if isSetting(value) {
					fact("platform_setting", []any{repo, key, name, value}, r.V("endpoint"), "external")
				}
			}
		} else {
			fact("unavailable_evidence", []any{repo, key, r.V("status")}, r.V("endpoint"), "external")
		}
	}
	envDetails := jsonval.AsObj(snapshot.V("environment_details"))
	for _, name := range envDetails.Keys() {
		r := jsonval.AsObj(envDetails.V(name))
		if !jsonval.Equal(r.V("status"), 200) {
			continue
		}
		ep := r.V("payload")
		fact("observed_environment", []any{repo, name, support.Get(ep, "can_admins_bypass", "unknown")}, r.V("endpoint"), "external")
		for _, rule := range support.Iter(support.Get(ep, "protection_rules", []any{})) {
			fact("environment_rule", []any{repo, name, support.Item(rule, "type"), jsonval.DumpsSorted(rule)}, r.V("endpoint"), "external")
		}
		if !jsonval.Truthy(support.Get(ep, "protection_rules", nil)) && support.Get(ep, "deployment_branch_policy", nil) == nil {
			fact("environment_has_no_configured_protection", []any{repo, name}, r.V("endpoint"), "external")
		}
	}
	for _, r := range jsonval.AsList(jsonval.Path(snapshot, "rulesets", "items")) {
		href := support.Get(support.Get(support.Get(r, "_links", jsonval.NewObj()), "self", jsonval.NewObj()), "href", "rulesets API")
		fact("observed_ruleset", []any{repo, support.Item(r, "id"), support.Get(r, "name", ""), support.Get(r, "enforcement", "unknown")}, href, "external")
	}
	runs := jsonval.AsObj(snapshot.V("runs"))
	if jsonval.Equal(runs.V("status"), 200) {
		for _, r := range support.Iter(support.Get(runs.V("payload"), "workflow_runs", []any{})) {
			fact("observed_run", []any{support.Item(r, "id"), support.Get(r, "path", ""), support.Item(r, "event"), support.Get(r, "head_sha", ""), support.Item(r, "status"), support.Get(r, "conclusion", nil)}, runs.V("endpoint"), "external")
		}
	}
	artifacts := jsonval.AsObj(snapshot.V("artifacts"))
	if jsonval.Equal(artifacts.V("status"), 200) {
		for _, a := range support.Iter(support.Get(artifacts.V("payload"), "artifacts", []any{})) {
			fact("observed_artifact", []any{support.Item(a, "id"), support.Item(a, "name"), support.Get(support.Get(a, "workflow_run", jsonval.NewObj()), "id", nil), support.Get(a, "digest", nil), support.Get(a, "expired", nil)}, artifacts.V("endpoint"), "external")
		}
	}
	// Preserve approval and pending-deployment observations in normalized form.
	for _, rec := range jsonval.AsList(support.ReadJSON(filepath.Join(out, "api-index.json"))) {
		kind := jsonval.Str(support.Item(rec, "kind"))
		if kind != "run_approvals" && kind != "pending_deployments" && kind != "branch_protection" && kind != "secret_metadata" {
			continue
		}
		r := support.ReadObj(jsonval.Str(support.Item(rec, "file")))
		if jsonval.Equal(r.V("status"), 200) {
			fact("observed_"+kind, []any{repo, jsonval.DumpsSorted(r.V("payload"))}, r.V("endpoint"), "external")
		}
	}
	paths := []any{}
	workflowByPath := jsonval.NewObj()
	for _, w := range jsonval.AsList(jsonval.Path(snapshot, "workflows", "items")) {
		workflowByPath.Set(jsonval.Str(support.Item(w, "path")), w)
	}
	flows := jsonval.AsObj(model.V("flows"))
	fids := flows.Keys()
	sort.Strings(fids)
	historical := jsonval.Str(c.GetOr("analysis_scope", "prospective")) == "historical"
	for _, fid := range fids {
		flow := jsonval.AsObj(flows.V(fid))
		jid := jsonval.Str(flow.V("job_id"))
		j := jsonval.AsObj(jobs.V(jid))
		if j == nil {
			support.ValueError("Missing extracted job for CodeQL flow")
		}
		requirements, annotations := []any{}, []any{}
		req := func(name, state, reason string, evidence any, baseline ...string) {
			b := "unknown"
			if len(baseline) > 0 {
				b = baseline[0]
			}
			requirements = append(requirements, jsonval.O("name", name, "state", state, "baseline", b, "reason", reason, "evidence", evidence))
		}
		flowFile := jsonval.Str(flow.V("file"))
		align := jsonval.AsObj(jsonval.AsObj(snapshot.V("alignment")).GetOr(flowFile, jsonval.NewObj()))
		// Byte agreement today never makes present policy historical evidence.
		aligned := jsonval.Equal(align.V("state"), "same") && !historical
		if aligned {
			req("current_workflow_alignment", "holds", "Exact workflow bytes match current default-branch file", align.V("evidence"))
		} else {
			req("current_workflow_alignment", "unknown", "Current source differs or cannot be aligned; no historical policy inference", align.V("evidence"))
		}
		var wstate any
		if w := workflowByPath.V(flowFile); w != nil {
			wstate = support.Get(w, "state", nil)
		}
		switch {
		case aligned && jsonval.Equal(wstate, "active"):
			req("workflow_enabled", "holds", "GitHub lists workflow as active", "workflows API")
		case aligned && (jsonval.Equal(wstate, "disabled_manually") || jsonval.Equal(wstate, "disabled_inactivity") || jsonval.Equal(wstate, "disabled_fork")):
			req("workflow_enabled", "fails", "Workflow is disabled at collection time; re-enabling is outside this snapshot", "workflows API")
		default:
			req("workflow_enabled", "unknown", "Workflow state unavailable, unmatched or not aligned", "workflows API")
		}
		pol := jsonval.AsObj(snapshot.V("policy"))
		polEnabled, enabledIsBool := false, false
		if aligned && jsonval.Equal(pol.V("status"), 200) {
			polEnabled, enabledIsBool = support.Get(pol.V("payload"), "enabled", nil).(bool)
		}
		if enabledIsBool {
			state := "fails"
			if polEnabled {
				state = "holds"
			}
			req("repository_actions_enabled", state, "Observed repository Actions enabled setting", pol.V("endpoint"))
			allowed := "unknown"
			if jsonval.Equal(support.Get(pol.V("payload"), "allowed_actions", nil), "all") {
				allowed = "holds"
			}
			req("actions_allowed", allowed, "Selected-action policies require checking every called action", pol.V("endpoint"))
		} else {
			req("repository_actions_enabled", "unknown", "Actions policy unavailable or source not aligned", pol.V("endpoint"))
			req("actions_allowed", "unknown", "Allowed-action policy unavailable or source not aligned", pol.V("endpoint"))
		}
		env := j.V("environment")
		switch {
		case env == nil:
			req("environment_gate", "holds", "CodeQL job has no environment reference", flow.V("evidence"), "holds")
		case strings.Contains(jsonval.Str(env), "${{") || support.Strip(jsonval.Str(env)) == "":
			req("environment_gate", "unknown", "Dynamic/unresolved environment name; no guessed environment selected", "PlatformContext.ql")
		default:
			envName := jsonval.Str(env)
			var r *jsonval.Obj
			for _, k := range envDetails.Keys() {
				if support.Casefold(k) == support.Casefold(envName) {
					r = jsonval.AsObj(envDetails.V(k))
					break
				}
			}
			envs := jsonval.AsObj(snapshot.V("environments"))
			absent := func() bool {
				for _, x := range jsonval.AsList(envs.V("items")) {
					if support.Casefold(jsonval.Str(support.Item(x, "name"))) == support.Casefold(envName) {
						return false
					}
				}
				return true
			}
			switch {
			case aligned && r != nil && r.Len() > 0 && jsonval.Equal(r.V("status"), 200):
				ep := r.V("payload")
				rules := support.Get(ep, "protection_rules", []any{})
				branch := support.Get(ep, "deployment_branch_policy", nil)
				for _, rule := range support.Iter(rules) {
					annotations = append(annotations, jsonval.O("kind", "environment_protection", "environment", env, "rule", rule, "evidence", r.V("endpoint")))
				}
				if jsonval.Truthy(branch) {
					annotations = append(annotations, jsonval.O("kind", "environment_branch_policy", "environment", env, "policy", branch, "evidence", r.V("endpoint")))
				}
				if !jsonval.Truthy(rules) && branch == nil {
					req("environment_gate", "holds", "API environment has no configured protection rules or branch restriction", r.V("endpoint"))
				} else {
					req("environment_gate", "unknown", "Protection configured; no matching approval/bypass/branch decision established for this prospective path", r.V("endpoint"))
				}
			case aligned && jsonval.Truthy(envs.V("complete")) && absent():
				// Closed-world absence is justified only by a successful full
				// environment listing. An inaccessible/404 detail is not absence.
				ev := support.Item(jsonval.AsList(envs.V("records"))[0], "endpoint")
				fact("referenced_environment_absent", []any{jid, env}, jsonval.O("endpoint", ev, "complete_inventory", true, "platform_rule", environmentDoc), "external")
				annotations = append(annotations, jsonval.O("kind", "environment_not_configured", "environment", env, "evidence", ev, "platform_rule", environmentDoc))
				req("environment_gate", "holds", "Literal environment absent from complete inventory; ordinary workflow auto-creation supplies no configured protection rules", jsonval.O("endpoint", ev, "platform_rule", environmentDoc))
			default:
				req("environment_gate", "unknown", "Referenced environment configuration inaccessible, incomplete or source not aligned", "environments API")
			}
		}
		events := triggerEvents(model, jid)
		var view *PolicyView
		if aligned {
			view = ExecutionPolicyView(snapshot, jsonval.Str(repo), flowFile)
		}
		observed := map[string]bool{}
		if hasString(events, "workflow_run") {
			for _, o := range ExecutionObservations(view, "workflow_run") {
				observed[o.Predicate] = true
			}
		}
		switch {
		case observed["execution_event_disallowed"]:
			req("execution_protection", "fails", "An active workflow execution protection disallows the workflow_run event for this workflow", view.Evidence)
		case observed["execution_policy_permits"]:
			var ev any = "actions policies API"
			if len(view.Evidence) > 0 {
				ev = view.Evidence
			}
			req("execution_protection", "holds", "The complete list of workflow execution protections permits the workflow_run event for this workflow", ev)
		default:
			req("execution_protection", "unknown", "Execution protections unavailable, not aligned, not interpreted, or restricting actors of a workflow_run run", "actions policies API")
		}
		// Baseline source scope and credentials remain separate from settings.
		// No fabricated runtime grants, approvals, feasible payloads or effects.
		req("producer_eligibility", "unknown", "Not derived from a current fork-approval policy for a pull-request producer; see platform LAG", "fork_approval")
		req("flow_feasibility", "unknown", "CodeQL reports a potential flow; attacker input constraints, guards and script reachability are not independently established", flow.V("evidence"))
		caps := []any{}
		capIDs := []any{}
		modelCaps := jsonval.AsObj(model.V("capabilities"))
		for _, cid := range modelCaps.Keys() {
			capability := jsonval.AsObj(modelCaps.V(cid))
			if jsonval.Equal(capability.V("job_id"), jid) {
				caps = append(caps, capability)
				capIDs = append(capIDs, capability.V("id"))
			}
		}
		req("effective_sensitive_capability", "unknown", "Declared scopes/referenced secrets are not proof of effective runtime authority", jsonval.O("declared_capabilities", capIDs, "permission_mode", j.V("permission_mode")))
		defaults := jsonval.AsObj(snapshot.V("defaults"))
		if jsonval.Equal(j.V("permission_mode"), "platform_default") && aligned && jsonval.Equal(defaults.V("status"), 200) {
			annotations = append(annotations, jsonval.O("kind", "token_default", "value", defaults.V("payload"), "evidence", defaults.V("endpoint")))
		}
		req("goal_effect", "holds", "Scoped goal concerns potential execution at the CodeQL execution sink, not an inferred resource write or confirmed API effect", flow.V("evidence"), "holds")
		resolved := int64(0)
		for _, r := range requirements {
			ro := jsonval.AsObj(r)
			if jsonval.Equal(ro.V("baseline"), "unknown") && jsonval.Equal(ro.V("state"), "holds") {
				resolved++
			}
		}
		paths = append(paths, jsonval.O("id", fid, "flow", flow, "job", j, "requirements", requirements, "annotations", annotations,
			"declared_capabilities", caps, "state", pathState(requirements), "external_requirements_resolved", resolved,
			"scope", "Current platform / source-aligned prospective context; no exploitation or historical execution assertion"))
	}
	result := jsonval.O("schema", "fritkot.platform-context.v0.1", "repository", repo, "source_revision", c.V("commit"), "static_jobs", jobs,
		"external_facts", facts, "paths", paths, "api_requests", len(jsonval.AsList(support.ReadJSON(filepath.Join(out, "api-index.json")))),
		"limitations", []any{"No arbitrary verifier summaries or synthetic case facts used", "Settings inaccessible through API remain unknown",
			"Actual run/artifact observations do not prove consumption or execution of this source snapshot",
			"Goal is a potential execution consequence; effective authority and effects not confirmed"})
	if withRelations {
		result.Set("platform_model", Build(c, model, relationRows, result, support.SHA256(filepath.Join(e.Here, "queries/WorkflowRelations.ql")), endpointRows, withEndpoints, snapshot))
	}
	support.WriteJSON(filepath.Join(out, "model.json"), result)
	return result
}

func pathState(requirements []any) string {
	allHold := true
	for _, r := range requirements {
		state := jsonval.AsObj(r).V("state")
		if jsonval.Equal(state, "fails") {
			return "blocked_current_context"
		}
		allHold = allHold && jsonval.Equal(state, "holds")
	}
	if allHold {
		return "supported_potential"
	}
	return "unresolved"
}

// ContextRules are the MulVAL interaction rules of the platform context.
const ContextRules = `% Automatically collected contextual requirements, not attack-found inputs.
primitive(codeql_potential_flow(_,_)).
primitive(requirement_holds(_,_)).
primitive(requirement_unknown(_,_)).
primitive(requirement_fails(_,_)).
derived(requirement_admitted(_,_)).
derived(context_dependencies(_)).
derived(context_goal(_,_)).
:- table requirement_admitted/2.
:- table context_dependencies/1.
:- table context_goal/2.
interaction_rule((requirement_admitted(F,R) :- requirement_holds(F,R)),rule_desc('REQUIREMENT_SUPPORTED_BY_EVIDENCE',1)).
interaction_rule((requirement_admitted(F,R) :- requirement_unknown(F,R)),rule_desc('UNRESOLVED_PREMISE_RETAINED_EXPLICITLY_NOT_ASSUMED_TRUE',1)).
interaction_rule((context_goal(unresolved,F) :- context_dependencies(F),requirement_unknown(F,R)),rule_desc('CONTEXT_INCOMPLETE_NOT_A_CONFIRMED_ATTACK',1)).
interaction_rule((context_goal(blocked,F) :- codeql_potential_flow(F,J),requirement_fails(F,R)),rule_desc('PATH_BLOCKED_IN_CURRENT_CONTEXT_ONLY',1)).
`

// ApplyPlatformConclusions copies MulVal-derived settings conclusions into the
// requirement inventory. Go does not decide these states: it only reads labels.
func ApplyPlatformConclusions(model *jsonval.Obj, proofs []any) *jsonval.Obj {
	byFlow := map[string][]any{}
	for _, p := range proofs {
		po := jsonval.AsObj(p)
		byFlow[jsonval.Str(po.V("flow"))] = jsonval.AsList(po.GetOr("conclusions", []any{}))
	}
	for _, p := range jsonval.AsList(model.V("paths")) {
		path := jsonval.AsObj(p)
		fid := jsonval.Str(path.V("id"))
		labels := byFlow[fid]
		q := regexp.QuoteMeta(fid)
		producer := map[string]bool{}
		token := map[string]bool{}
		secret := false
		for _, l := range labels {
			label := jsonval.Str(l)
			if m := support.FullMatch(`producer_run_condition\(`+q+`,[^,]+,(holds|fails)\)`, label); m != nil {
				producer[m[1]] = true
			}
			if m := support.FullMatch(`token_authority\(`+q+`,(\w+)\)`, label); m != nil {
				token[m[1]] = true
			}
			if support.FullMatch(`secret_availability\(`+q+`,[^,]+,holds\)`, label) != nil {
				secret = true
			}
		}
		for _, r := range jsonval.AsList(path.V("requirements")) {
			req := jsonval.AsObj(r)
			if jsonval.Equal(req.V("name"), "producer_eligibility") && len(producer) > 0 {
				if producer["fails"] {
					req.Set("state", "fails")
					req.Set("reason", "Current fork-approval policy or workflow execution protection prevents the attacker profile from running the pull-request producer")
				} else {
					req.Set("state", "holds")
					req.Set("reason", "Current fork-approval policy and execution protections let the attacker profile run the pull-request producer without approval")
				}
				req.Set("evidence", "platform-lag producer_run_condition")
			}
			if jsonval.Equal(req.V("name"), "effective_sensitive_capability") && (token["write"] || secret) {
				req.Set("state", "holds")
				var parts []string
				if token["write"] {
					parts = append(parts, "Undeclared job permissions take the write-capable repository default token")
				}
				if secret {
					parts = append(parts, "A secret referenced at the sink is a configured repository secret")
				}
				req.Set("reason", strings.Join(parts, "; "))
				req.Set("evidence", "platform-lag token_authority/secret_availability")
			}
		}
		path.Set("state", pathState(jsonval.AsList(path.V("requirements"))))
	}
	return model
}

// Reason writes the context theory and proves each path's goal.
func (e *Env) Reason(model *jsonval.Obj, out string, enabled bool) []any {
	if enabled && model.Has("platform_model") {
		// The platform model runs first so that its derived settings
		// conclusions can be reported in the requirement inventory.
		proofs := RelationsReason(jsonval.AsObj(model.V("platform_model")), filepath.Join(filepath.Dir(out), "platform-lag"), e.Command, e.CLI, e.Image)
		ApplyPlatformConclusions(model, proofs)
		support.WriteJSON(filepath.Join(filepath.Dir(out), "model.json"), model)
	}
	support.Must(os.MkdirAll(out, 0o755))
	var facts []string
	provenance := []any{}
	rules := ContextRules
	add := func(text string, ev any) {
		facts = append(facts, text)
		provenance = append(provenance, jsonval.O("fact", text, "evidence", ev))
	}
	results := []any{}
	predicates := map[string]string{"holds": "requirement_holds", "unknown": "requirement_unknown", "fails": "requirement_fails"}
	for _, p := range jsonval.AsList(model.V("paths")) {
		path := jsonval.AsObj(p)
		fid := jsonval.Str(path.V("id"))
		flow := jsonval.AsObj(path.V("flow"))
		jid := jsonval.Str(flow.V("job_id"))
		add(fmt.Sprintf("codeql_potential_flow(%s,%s).", fid, jid), flow.V("evidence"))
		var ids []string
		for _, r := range jsonval.AsList(path.V("requirements")) {
			req := jsonval.AsObj(r)
			rid := jsonval.Str(req.V("name"))
			ids = append(ids, rid)
			pred, ok := predicates[jsonval.Str(req.V("state"))]
			if !ok {
				panic(&support.Error{Kind: "KeyError", Msg: "'" + jsonval.Str(req.V("state")) + "'"})
			}
			add(fmt.Sprintf("%s(%s,%s).", pred, fid, rid), req)
		}
		body := []string{fmt.Sprintf("codeql_potential_flow(%s,%s)", fid, jid)}
		supported := []string{fmt.Sprintf("codeql_potential_flow(%s,%s)", fid, jid)}
		for _, r := range ids {
			body = append(body, fmt.Sprintf("requirement_admitted(%s,%s)", fid, r))
			supported = append(supported, fmt.Sprintf("requirement_holds(%s,%s)", fid, r))
		}
		rules += fmt.Sprintf("interaction_rule((context_dependencies(%s) :- %s),rule_desc('ALL_REQUIREMENTS_FOR_THIS_FLOW_RECORDED',1)).\n", fid, strings.Join(body, ","))
		// Distinct all-supported rule: an unknown premise cannot establish it.
		rules += fmt.Sprintf("interaction_rule((context_goal(supported,%s) :- %s),rule_desc('ALL_MODELED_REQUIREMENTS_SUPPORTED_NOT_A_CONFIRMED_EXPLOIT',1)).\n", fid, strings.Join(supported, ","))
	}
	joined := strings.Join(facts, "\n")
	support.WriteTextNoParents(filepath.Join(out, "facts.P"), joined+"\n")
	support.WriteTextNoParents(filepath.Join(out, "rules.P"), rules)
	support.WriteJSON(filepath.Join(out, "fact-evidence.json"), provenance)
	if enabled {
		kinds := map[string]string{"blocked_current_context": "blocked", "supported_potential": "supported", "unresolved": "unresolved"}
		for _, p := range jsonval.AsList(model.V("paths")) {
			path := jsonval.AsObj(p)
			fid := jsonval.Str(path.V("id"))
			folder := filepath.Join(out, fid)
			support.Must(os.MkdirAll(folder, 0o755))
			goal := fmt.Sprintf("context_goal(%s,%s)", kinds[jsonval.Str(path.V("state"))], fid)
			support.WriteTextNoParents(filepath.Join(folder, "input.P"), rules+"\n"+joined+"\nattackGoal("+goal+").\n")
			e.Command([]string{e.CLI, "reason", "mulval", "--input", filepath.Join(folder, "input.P"), "--out", filepath.Join(folder, "proof"), "--docker-image", e.Image}, filepath.Join(folder, "command.log"), 0, 4)
			graph := filepath.Join(folder, "proof/AttackGraph.txt")
			if !support.NonEmpty(graph) {
				support.RuntimeError("Expected contextual proof not generated")
			}
			if !hasString(GraphLabels(graph), goal) {
				support.ValueError("Unexpected MulVal goal")
			}
			results = append(results, jsonval.O("flow", fid, "goal", goal, "proof", graph, "attack_confirmed", false))
		}
	}
	support.WriteJSON(filepath.Join(out, "proof-results.json"), results)
	return results
}

// Case builds the case dict used by main() and gui.
func Case(repository, root, revision, evidence, scope string) *jsonval.Obj {
	return jsonval.O("repository", repository, "source", support.Resolve(root), "commit", revision, "evidence", support.Resolve(evidence),
		"workflow_hashes", planner.WorkflowHashes(root), "analysis_scope", scope)
}

const runDoc = `CodeQL evidence + read-only GitHub platform snapshots -> contextual MulVal LAGs.

No repository code, workflow, artifact payload, or generated repair is executed.
No manually populated case facts or synthetic event profiles are accepted.`

// MainRun implements `fritkot-research context run`.
func MainRun(argv []string) {
	a := support.NewArgs("context run", runDoc).Required("repository", "").Required("root", "").Required("revision", "").
		Required("evidence", "").Required("out", "").Choice("analysis-scope", "prospective", []string{"historical", "prospective"}, "").
		Flag("no-reason", "").Parse(argv)
	e := NewEnv()
	c := Case(a.Get("repository"), a.Get("root"), a.Get("revision"), a.Get("evidence"), a.Get("analysis-scope"))
	out := a.Get("out")
	support.MkdirExclusive(out)
	support.WriteJSON(filepath.Join(out, "input.json"), c)
	evidence := a.Get("evidence")
	rows := e.ContextQuery(evidence, filepath.Join(out, "static"))
	rrows := e.RelationsQuery(evidence, filepath.Join(out, "static"))
	erows := e.EndpointQuery(evidence, filepath.Join(out, "static"))
	snap := e.Collect(c, out)
	model := e.Normalize(c, rows, snap, out, rrows, erows, true, true)
	e.Reason(model, filepath.Join(out, "lag"), !a.Bool("no-reason"))
	Emit(filepath.Join(out, "model.json"))
}
