package platformctx

// The explorer entry point (`fritkot-research context gui`).
//
// Workflow snapshot -> CodeQL evidence (codeql-planner extract) -> read-only
// GitHub platform snapshot -> contextual MulVal graphs -> one explorer case per
// CodeQL flow. Repository code and workflows are never executed.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Goals maps context states to explorer goal identifiers.
var Goals = map[string]string{"supported_potential": "context_supported", "blocked_current_context": "context_blocked", "unresolved": "context_unresolved"}

func isIntOrBool(v any) bool { return jsonval.IsInt(v) || jsonval.IsBool(v) }

// EvidenceRefs flattens prototype evidence records into explorer EvidenceRef objects.
func EvidenceRefs(value any) []any {
	refs := []any{}
	var walk func(item any)
	walk = func(item any) {
		switch t := item.(type) {
		case []any:
			for _, x := range t {
				walk(x)
			}
		case *jsonval.Obj:
			switch {
			case jsonval.Truthy(t.V("file")):
				start := t.GetOr("start_line", t.V("source_line"))
				end := t.GetOr("end_line", t.GetOr("sink_line", start))
				source := jsonval.O("file", t.V("file"))
				if isIntOrBool(start) {
					source.Set("start_line", start)
				}
				if isIntOrBool(end) {
					source.Set("end_line", end)
				}
				refs = append(refs, jsonval.O("kind", "codeql", "source", source, "detail", t.GetOr("query", "CodeQL observation")))
			case jsonval.Truthy(t.V("endpoint")):
				refs = append(refs, jsonval.O("kind", "github_api", "detail", "GET "+jsonval.Str(t.V("endpoint"))))
			default:
				refs = append(refs, jsonval.O("kind", "model", "detail", jsonval.DumpsSorted(t)))
			}
		case nil:
		default:
			text := jsonval.Str(item)
			kind := "model"
			if strings.HasPrefix(text, "repos/") {
				kind = "github_api"
			}
			refs = append(refs, jsonval.O("kind", kind, "detail", text))
		}
	}
	walk(value)
	return refs
}

// ManifestFor builds the explorer manifest from a platform-lag directory.
func ManifestFor(lagDir string) *jsonval.Obj {
	symbols := support.ReadObj(filepath.Join(lagDir, "symbols.json"))
	facts := []any{}
	for _, f := range jsonval.AsList(support.ReadJSON(filepath.Join(lagDir, "fact-evidence.json"))) {
		fo := jsonval.AsObj(f)
		args := []any{}
		for _, a := range jsonval.AsList(fo.V("args")) {
			args = append(args, symbols.GetOr(jsonval.Str(a), a))
		}
		facts = append(facts, jsonval.O("fact_id", "fact:sha256:"+support.SHA256Bytes([]byte(jsonval.Str(fo.V("fact")))),
			"predicate", fo.V("predicate"), "arguments", args, "evidence", EvidenceRefs(fo.V("evidence"))))
	}
	return jsonval.O("schema_version", "fritkot.explorer-manifest.platform-context.v1", "model_version", "codeql-platform-context",
		"rules_version", "platform-context-relations", "symbols", symbols, "facts", facts)
}

// SummaryText renders assessment-summary.txt.
func SummaryText(c, model, path *jsonval.Obj) string {
	lines := []string{"Engine: CodeQL + GitHub platform context (prototypes/platform-context)",
		fmt.Sprintf("Repository: %s @ %s", jsonval.Str(c.V("repository")), jsonval.Str(c.V("commit"))),
		fmt.Sprintf("Analysis scope: %s", jsonval.Str(c.V("analysis_scope"))),
		fmt.Sprintf("GitHub API requests: %s", jsonval.Str(model.V("api_requests"))), ""}
	paths := jsonval.AsList(model.V("paths"))
	if path == nil {
		lines = append(lines, fmt.Sprintf("CodeQL flows: %d", len(paths)))
		if len(paths) == 0 {
			lines = append(lines, "No CodeQL execution flow was found, so no MulVal goal was queried. This is not a safety verdict.")
		}
	} else {
		flow := jsonval.AsObj(path.V("flow"))
		lines = append(lines, fmt.Sprintf("Flow: %s · job %s · %s", jsonval.Str(flow.V("file")), jsonval.Str(flow.V("job")), jsonval.Str(flow.V("kind"))),
			fmt.Sprintf("Source line %s -> sink line %s: %s", jsonval.Str(flow.V("source_line")), jsonval.Str(flow.V("sink_line")), jsonval.Str(flow.V("expression"))),
			fmt.Sprintf("Context state: %s", jsonval.Str(path.V("state"))), fmt.Sprintf("Scope: %s", jsonval.Str(path.V("scope"))), "", "Requirements:")
		for _, r := range jsonval.AsList(path.V("requirements")) {
			req := jsonval.AsObj(r)
			lines = append(lines, fmt.Sprintf("  [%s] %s: %s", jsonval.Str(req.V("state")), jsonval.Str(req.V("name")), jsonval.Str(req.V("reason"))))
		}
	}
	lines = append(lines, "", "Limitations:")
	for _, x := range jsonval.AsList(model.V("limitations")) {
		lines = append(lines, "  - "+jsonval.Str(x))
	}
	lines = append(lines, "  - A context explanation is not a confirmed exploit; unknown requirements remain open, not assumed true.")
	return strings.Join(lines, "\n") + "\n"
}

// CaseDetails is structured case metadata for the explorer's case browser.
func CaseDetails(c *jsonval.Obj, run string, path *jsonval.Obj, flows int) *jsonval.Obj {
	details := jsonval.O("engine", "codeql-platform-context", "revision", c.V("commit"), "scope", c.V("analysis_scope"), "run", run,
		"analyzed_at", Now(), "flows", flows)
	if path != nil {
		flow := jsonval.AsObj(path.V("flow"))
		reqs := []any{}
		for _, r := range jsonval.AsList(path.V("requirements")) {
			req := jsonval.AsObj(r)
			reqs = append(reqs, jsonval.O("name", req.V("name"), "state", req.V("state"), "reason", req.V("reason")))
		}
		details.Set("flow_id", path.V("id")).Set("workflow", flow.V("file")).Set("job", flow.V("job")).Set("kind", flow.V("kind")).
			Set("source_line", flow.V("source_line")).Set("sink_line", flow.V("sink_line")).Set("state", path.V("state")).Set("requirements", reqs)
	}
	return details
}

// Package writes one explorer case directory per CodeQL flow.
func Package(c, model *jsonval.Obj, context, casesDir, label string) []any {
	written := []any{}
	platform, legacy := filepath.Join(context, "platform-lag"), filepath.Join(context, "lag")
	usePlatform := support.Exists(filepath.Join(platform, "symbols.json"))
	var manifest *jsonval.Obj
	if usePlatform {
		manifest = ManifestFor(platform)
	}
	paths := jsonval.AsList(model.V("paths"))
	for _, p := range paths {
		path := jsonval.AsObj(p)
		fid := jsonval.Str(path.V("id"))
		base := legacy
		if usePlatform {
			base = platform
		}
		graph := filepath.Join(base, fid, "proof", "AttackGraph.dot")
		if !support.NonEmpty(graph) {
			support.RuntimeError("Missing MulVal graph for flow %s", fid)
		}
		target := filepath.Join(casesDir, fid)
		support.MkdirExclusive(target)
		support.CopyFile(graph, filepath.Join(target, "AttackGraph.dot"))
		m := manifest
		if m == nil {
			m = jsonval.O("schema_version", "fritkot.explorer-manifest.platform-context.v1", "model_version", "codeql-platform-context",
				"rules_version", "context-requirements", "symbols", jsonval.NewObj(), "facts", []any{})
		}
		support.WriteTextNoParents(filepath.Join(target, "manifest.json"), jsonval.DumpsIndent(m, 2)+"\n")
		flow := jsonval.AsObj(path.V("flow"))
		file := jsonval.Str(flow.V("file"))
		meta := jsonval.O("variant", fmt.Sprintf("%s · %s · %s", label, file[strings.LastIndex(file, "/")+1:], jsonval.Str(flow.V("job"))),
			"goal", Goals[jsonval.Str(path.V("state"))], "engine", "codeql-platform-context", "flow", fid, "repository", c.V("repository"),
			"details", CaseDetails(c, filepath.Base(filepath.Dir(filepath.Dir(context))), path, len(paths)))
		support.WriteTextNoParents(filepath.Join(target, "case.json"), jsonval.DumpsIndent(meta, 2)+"\n")
		support.WriteTextNoParents(filepath.Join(target, "assessment-summary.txt"), SummaryText(c, model, path))
		written = append(written, jsonval.O("flow", fid, "dir", target, "goal", meta.V("goal")))
	}
	return written
}

const guiDoc = `Explorer entry point for the CodeQL + platform-context pipeline.

Each case directory under OUT/cases/<flow-id>/ contains AttackGraph.dot,
manifest.json, case.json and assessment-summary.txt in the explorer format.
A JSON summary is printed on the last stdout line.`

// MainGUI implements `fritkot-research context gui`; errors are reported as a single line for the explorer.
func MainGUI(argv []string) {
	a := support.NewArgs("context gui", guiDoc).Required("root", "").Required("repository", "").Required("revision", "").Required("out", "").
		String("label", "CodeQL + platform context", "").Choice("analysis-scope", "prospective", []string{"historical", "prospective"}, "").Parse(argv)
	e := NewEnv()
	for _, tool := range []string{e.CodeQL, e.CLI} {
		if !support.Exists(tool) {
			fmt.Fprintf(os.Stderr, "Required tool missing: %s\n", tool)
			os.Exit(1)
		}
	}
	err := support.Catch(func() {
		root, out := support.Resolve(a.Get("root")), support.Resolve(a.Get("out"))
		Emit("extracting CodeQL evidence")
		evidence := filepath.Join(out, "evidence")
		tools := planner.DefaultTools(e.Root)
		tools.CodeQL, tools.Cache = e.CodeQL, e.Cache
		planner.Extract(root, evidence, tools)
		c := jsonval.O("repository", a.Get("repository"), "source", root, "commit", a.Get("revision"), "evidence", evidence,
			"workflow_hashes", planner.WorkflowHashes(root), "analysis_scope", a.Get("analysis-scope"))
		context := filepath.Join(out, "context")
		support.MkdirExclusive(context)
		support.WriteJSON(filepath.Join(context, "input.json"), c)
		Emit("running platform-context queries")
		rows := e.ContextQuery(evidence, filepath.Join(context, "static"))
		rrows := e.RelationsQuery(evidence, filepath.Join(context, "static"))
		erows := e.EndpointQuery(evidence, filepath.Join(context, "static"))
		Emit("collecting read-only GitHub platform snapshot")
		snapshot := e.Collect(c, context)
		model := e.Normalize(c, rows, snapshot, context, rrows, erows, true, true)
		Emit(fmt.Sprintf("reasoning over %d CodeQL flow(s) with MulVal", len(jsonval.AsList(model.V("paths")))))
		e.Reason(model, filepath.Join(context, "lag"), true)
		cases := Package(c, model, context, filepath.Join(out, "cases"), a.Get("label"))
		support.WriteText(filepath.Join(out, "assessment-summary.txt"), SummaryText(c, model, nil))
		support.WriteText(filepath.Join(out, "case-details.json"), jsonval.DumpsIndent(CaseDetails(c, filepath.Base(filepath.Dir(out)), nil, len(jsonval.AsList(model.V("paths")))), 2)+"\n")
		fmt.Println(jsonval.Dumps(jsonval.O("flows", len(jsonval.AsList(model.V("paths"))), "cases", cases)))
	})
	if err != nil {
		// Surface a single readable line to the explorer.
		kind := "Exception"
		if pe, ok := err.(*support.Error); ok {
			kind = pe.Kind
		}
		fmt.Fprintf(os.Stderr, "%s: %s\n", kind, support.ErrorMessage(err))
		os.Exit(1)
	}
}
