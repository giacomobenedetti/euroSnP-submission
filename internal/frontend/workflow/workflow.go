// Package workflow parses a deliberately bounded GitHub Actions subset and
// emits evidence-backed FRITKOT facts. Unsupported semantics remain absent so
// the open-world reasoner reports an unresolved obligation rather than safety.
package workflow

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/ids"
	"github.com/fritkot/fritkot-v2/internal/model"
	"gopkg.in/yaml.v3"
)

const profileID = "external-fork-pr-v1"

var secretPattern = regexp.MustCompile(`secrets\.([A-Za-z_][A-Za-z0-9_]*)`)

type Loaded struct {
	Document    model.Document
	InputDigest string
	Store       *evidence.Store
}

type parsedWorkflow struct {
	model       model.Workflow
	root        *yaml.Node
	on          *yaml.Node
	jobs        []*parsedJob
	uploads     []upload
	downloads   []download
	runNames    []string
	pullRequest bool
	diagnostics []model.Diagnostic
}

type parsedJob struct {
	model       model.Job
	node        *yaml.Node
	permissions *yaml.Node
	steps       []*parsedStep
}

type parsedStep struct {
	model model.Step
	node  *yaml.Node
	with  *yaml.Node
}

type upload struct {
	workflowID string
	jobID      string
	artifactID string
	name       string
	node       *yaml.Node
	job        *parsedJob
	step       *parsedStep
}

type download struct {
	workflowID string
	jobID      string
	name       string
	exactRun   bool
	node       *yaml.Node
	step       *parsedStep
	job        *parsedJob
}

// Load parses workflow files from root and applies the explicit public-fork
// attacker profile used by the A2 module.
func Load(root, repositoryID, revision string) (Loaded, error) {
	if root == "" || repositoryID == "" {
		return Loaded{}, fmt.Errorf("repository root and repository ID are required")
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return Loaded{}, err
	}
	patterns := []string{
		filepath.Join(absRoot, ".github", "workflows", "*.yml"),
		filepath.Join(absRoot, ".github", "workflows", "*.yaml"),
	}
	var paths []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return Loaded{}, err
		}
		paths = append(paths, matches...)
	}
	sort.Strings(paths)
	if len(paths) == 0 {
		return Loaded{}, fmt.Errorf("no GitHub Actions workflows found under %s", absRoot)
	}

	repoID := strings.TrimPrefix(repositoryID, "repo:")
	repoEntity := "repo:" + repoID
	store := evidence.NewStore()
	add(store, evidence.Primitive, "repository", []string{repoEntity}, nil, "workflow-extractor", "repository selected for local analysis")

	var workflows []*parsedWorkflow
	var digestMaterial strings.Builder
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return Loaded{}, err
		}
		rel, err := filepath.Rel(absRoot, path)
		if err != nil {
			return Loaded{}, err
		}
		rel = filepath.ToSlash(rel)
		digestMaterial.WriteString(rel)
		digestMaterial.WriteByte(0)
		digestMaterial.Write(data)
		digestMaterial.WriteByte(0)
		wf, err := parseWorkflow(rel, data)
		if err != nil {
			return Loaded{}, fmt.Errorf("%s: %w", rel, err)
		}
		workflows = append(workflows, wf)
		emitWorkflowFacts(store, repoEntity, wf)
	}

	for i := range workflows {
		for j := i + 1; j < len(workflows); j++ {
			add(store, evidence.Primitive, "distinct_workflows", []string{workflows[i].model.ID, workflows[j].model.ID}, nil, "workflow-extractor", "different workflow files")
			add(store, evidence.Primitive, "distinct_workflows", []string{workflows[j].model.ID, workflows[i].model.ID}, nil, "workflow-extractor", "different workflow files")
		}
	}

	attacker := "attacker:external-fork-pr"
	add(store, evidence.Assumption, "attacker_profile", []string{attacker, profileID}, nil, "profile:"+profileID, "selected attacker profile")
	add(store, evidence.Assumption, "attacker_can_open_fork_pr", []string{attacker, repoEntity}, nil, "profile:"+profileID, "public repository permits external fork pull requests")
	for _, wf := range workflows {
		if !wf.pullRequest {
			continue
		}
		add(store, evidence.Assumption, "event_source", []string{wf.model.ID, "fork_pull_request"}, ref(wf.model.Source), "profile:"+profileID, "pull_request workflow can be triggered from a public fork")
		for _, up := range wf.uploads {
			status := possibleGuardStatus(true, up.job.model.If.Raw, up.step.model.If.Raw)
			add(store, evidence.Assumption, "attacker_trigger_status", []string{attacker, up.jobID, status}, sourceRef(wf.model.Path, up.job.node, "jobs."+up.job.model.Key), "profile:fork-pr-guard-context-v1", "producer and upload guards evaluated under explicit fork-PR success/failure contexts")
			if status == "unknown" {
				wf.diagnostic("unknown_producer_guard", "producer or upload guard is outside the supported guard semantics", ref(up.job.model.Source))
			}
			add(store, evidence.Assumption, "artifact_content_control", []string{attacker, up.jobID, up.artifactID, "established"}, sourceRef(wf.model.Path, up.node, "jobs.*.steps"), "semantics:fork-pr-workflow-definition-v1", "fork contributor can modify the producer workflow and choose the uploaded bytes")
		}
	}

	emitCrossWorkflowFacts(store, workflows)

	workflowModels := make([]model.Workflow, 0, len(workflows))
	for _, wf := range workflows {
		workflowModels = append(workflowModels, wf.model)
	}
	inputDigest := ids.Digest([]byte(digestMaterial.String()))
	doc := model.Document{
		SchemaVersion: model.SchemaVersion, ToolVersion: model.ToolVersion, ModelVersion: model.ModelVersion,
		AttackModuleVersions: map[string]string{"A2_ARTIFACT_POISONING": "1.0.0"}, InputDigest: inputDigest,
		Repository:  model.Repository{ID: repoEntity, Root: absRoot, Workflows: workflowModels, Source: model.SourceRevision{Kind: "git_commit", Revision: revision}},
		Assumptions: map[string]any{"profile_id": profileID, "repository_visibility": "public", "fork_pr_workflows": "allowed"},
		Diagnostics: []model.Diagnostic{},
	}
	for _, wf := range workflows {
		doc.Diagnostics = append(doc.Diagnostics, wf.diagnostics...)
	}
	return Loaded{Document: doc, InputDigest: inputDigest, Store: store}, nil
}

func parseWorkflow(path string, data []byte) (*parsedWorkflow, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("workflow root must be a mapping")
	}
	root := doc.Content[0]
	wfID := "workflow:" + path
	wf := &parsedWorkflow{root: root, on: field(root, "on")}
	wf.model = model.Workflow{ID: wfID, Path: path, Name: value(field(root, "name")), Source: *sourceRef(path, root, "")}
	wf.model.Permissions = permissionDeclaration(field(root, "permissions"))
	wf.pullRequest = hasEvent(wf.on, "pull_request")
	wf.runNames = workflowRunNames(wf.on)
	for _, event := range eventNames(wf.on) {
		wf.model.Triggers = append(wf.model.Triggers, model.Trigger{Event: event})
	}

	jobs := field(root, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return wf, nil
	}
	stem := strings.TrimSuffix(strings.TrimSuffix(filepath.Base(path), ".yml"), ".yaml")
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		key, node := jobs.Content[i].Value, jobs.Content[i+1]
		jobID := "job:" + stem + ":" + key
		job := &parsedJob{node: node, permissions: field(node, "permissions")}
		job.model = model.Job{ID: jobID, Key: key, If: value(field(node, "if")), Permissions: permissionDeclaration(job.permissions), Environment: value(field(node, "environment")), Source: *sourceRef(path, node, "jobs."+key)}
		steps := field(node, "steps")
		if steps != nil && steps.Kind == yaml.SequenceNode {
			for index, stepNode := range steps.Content {
				stepName := scalar(field(stepNode, "id"))
				if stepName == "" {
					stepName = slug(scalar(field(stepNode, "name")))
				}
				if stepName == "" {
					stepName = fmt.Sprintf("step-%d", index+1)
				}
				stepID := "step:" + stem + ":" + stepName
				step := &parsedStep{node: stepNode, with: field(stepNode, "with")}
				step.model = model.Step{ID: stepID, Index: index, Name: value(field(stepNode, "name")), If: value(field(stepNode, "if")), Uses: value(field(stepNode, "uses")), Run: value(field(stepNode, "run")), With: valueMap(step.with), Env: valueMap(field(stepNode, "env")), WorkingDirectory: value(field(stepNode, "working-directory")), Source: *sourceRef(path, stepNode, fmt.Sprintf("jobs.%s.steps[%d]", key, index))}
				job.steps = append(job.steps, step)
				job.model.Steps = append(job.model.Steps, step.model)
				uses := strings.ToLower(step.model.Uses.Raw)
				if actionContract(uses, "actions/upload-artifact", "3", "4") {
					name := scalar(field(step.with, "name"))
					if name == "" {
						name = "artifact"
					}
					if literal(name) {
						wf.uploads = append(wf.uploads, upload{workflowID: wfID, jobID: jobID, artifactID: "artifact-symbol:" + wfID + ":" + name, name: name, node: stepNode, job: job, step: step})
					} else {
						wf.diagnostic("unknown_artifact_identity", "dynamic upload name cannot establish an artifact identity", ref(step.model.Source))
					}
				}
				if strings.HasPrefix(uses, "actions/download-artifact@") || strings.HasPrefix(uses, "dawidd6/action-download-artifact@") {
					runKey := "run-id"
					if strings.HasPrefix(uses, "dawidd6/") {
						runKey = "run_id"
					}
					runID := scalar(field(step.with, runKey))
					exact := regexp.MustCompile(`^\$\{\{\s*github\.event\.workflow_run\.id\s*\}\}$`).MatchString(strings.TrimSpace(runID))
					wf.downloads = append(wf.downloads, download{workflowID: wfID, jobID: jobID, name: scalar(field(step.with, "name")), exactRun: exact, node: stepNode, step: step, job: job})
				}
			}
		}
		wf.jobs = append(wf.jobs, job)
		wf.model.Jobs = append(wf.model.Jobs, job.model)
	}
	return wf, nil
}

func emitWorkflowFacts(store *evidence.Store, repoID string, wf *parsedWorkflow) {
	add(store, evidence.Primitive, "workflow", []string{repoID, wf.model.ID}, ref(wf.model.Source), "workflow-extractor", "workflow file")
	if wf.model.Name.Raw != "" {
		add(store, evidence.Primitive, "workflow_name", []string{wf.model.ID, wf.model.Name.Raw}, sourceRef(wf.model.Path, field(wf.root, "name"), "name"), "workflow-extractor", "literal workflow display name")
	}
	if len(wf.runNames) > 0 {
		for _, name := range wf.runNames {
			for _, activity := range workflowRunActivities(wf.on) {
				add(store, evidence.Primitive, "workflow_run_selects", []string{wf.model.ID, name, activity}, sourceRef(wf.model.Path, field(wf.on, "workflow_run"), "on.workflow_run"), "workflow-extractor", "consumer workflow name and activity read from workflow_run configuration")
			}
		}
	}
	for _, job := range wf.jobs {
		add(store, evidence.Primitive, "job", []string{wf.model.ID, job.model.ID}, ref(job.model.Source), "workflow-extractor", "workflow job")
		permissions := wf.model.Permissions
		permissionNode := field(wf.root, "permissions")
		if job.permissions != nil {
			permissions = job.model.Permissions
			permissionNode = job.permissions
		}
		for scope, level := range permissions.Scopes {
			// Under the selected external-fork profile, declared write scopes in
			// pull_request producers are downgraded by the platform. The
			// workflow_run consumer is evaluated separately and retains its
			// explicit permissions.
			if wf.pullRequest && len(wf.runNames) == 0 {
				continue
			}
			if level == "write" {
				add(store, evidence.Assumption, "effective_permission", []string{job.model.ID, scope, "write", "established"}, sourceRef(wf.model.Path, permissionNode, "permissions"), "permissions:explicit-v1", "explicit workflow or job permission applies to the sink job")
			}
		}
		if len(wf.runNames) == 0 {
			continue
		}
		for _, step := range job.steps {
			for _, secret := range secretPattern.FindAllStringSubmatch(stepText(step), -1) {
				if secret[1] == "GITHUB_TOKEN" {
					continue
				}
				add(store, evidence.Assumption, "secret_availability", []string{job.model.ID, secret[1], "available"}, ref(step.model.Source), "secrets:explicit-reference-v1", "workflow_run consumer explicitly references a repository secret")
			}
		}
	}
	for _, up := range wf.uploads {
		add(store, evidence.Primitive, "produces_artifact", []string{up.workflowID, up.jobID, up.artifactID}, sourceRef(wf.model.Path, up.node, "jobs.*.steps"), "contract:actions/upload-artifact-v1", "upload-artifact emits the named artifact")
	}
}

func emitCrossWorkflowFacts(store *evidence.Store, workflows []*parsedWorkflow) {
	byName := map[string][]*parsedWorkflow{}
	for _, wf := range workflows {
		byName[wf.model.Name.Raw] = append(byName[wf.model.Name.Raw], wf)
	}
	for _, consumer := range workflows {
		if !containsString(workflowRunActivities(consumer.on), "completed") {
			continue
		}
		for _, selectedName := range consumer.runNames {
			for _, producer := range byName[selectedName] {
				for _, dl := range consumer.downloads {
					if !dl.exactRun || !supportedDownload(dl, consumer) {
						consumer.diagnostic("unknown_artifact_binding", "download contract or exact triggering run selection is not established", ref(dl.step.model.Source))
						continue
					}
					for _, up := range producer.uploads {
						if dl.name != "" && dl.name != up.name {
							continue
						}
						if actionContract(dl.step.model.Uses.Raw, "actions/download-artifact", "4") && !actionContract(up.step.model.Uses.Raw, "actions/upload-artifact", "4") {
							consumer.diagnostic("incompatible_artifact_backend", "download-artifact v4 cannot consume artifacts uploaded with v3", ref(dl.step.model.Source))
							continue
						}
						if possibleGuardStatus(false, dl.job.model.If.Raw, dl.step.model.If.Raw) != "allowed" {
							consumer.diagnostic("unestablished_download_guard", "download job or step is disabled or has an unsupported guard", ref(dl.step.model.Source))
							continue
						}
						add(store, evidence.Primitive, "consumes_artifact", []string{consumer.model.ID, dl.jobID, up.artifactID}, sourceRef(consumer.model.Path, dl.node, "jobs.*.steps"), "contract:artifact-download-v1", "download is bound to the triggering workflow run")
						add(store, evidence.Semantic, "cross_run_artifact_binding", []string{up.artifactID, producer.model.ID, consumer.model.ID, dl.jobID}, sourceRef(consumer.model.Path, dl.node, "jobs.*.steps"), "semantics:workflow-run-id-binding-v1", "run_id selects github.event.workflow_run.id")
						emitSensitiveUses(store, consumer, dl, up)
					}
				}
			}
		}
	}
}

func emitSensitiveUses(store *evidence.Store, consumer *parsedWorkflow, dl download, up upload) {
	jobID := dl.jobID
	for _, job := range consumer.jobs {
		if job.model.ID != jobID {
			continue
		}
		for _, reader := range job.steps {
			if !actionContract(reader.model.Uses.Raw, "juliangruber/read-file-action", "1") {
				if strings.Contains(reader.model.Uses.Raw, "read-file-action") {
					consumer.diagnostic("unknown_reader_contract", "reader action identity or ref has no supported contract", ref(reader.model.Source))
				}
				continue
			}
			if reader.model.Index <= dl.step.model.Index || !artifactContains(dl, up, scalar(field(reader.with, "path"))) {
				consumer.diagnostic("unknown_artifact_read", "reader must follow download and read inside its resolved artifact directory", ref(reader.model.Source))
				continue
			}
			readerID := strings.TrimPrefix(reader.model.ID, "step:"+strings.TrimSuffix(strings.TrimSuffix(filepath.Base(consumer.model.Path), ".yml"), ".yaml")+":")
			needle := "${{ steps." + readerID + ".outputs.content }}"
			for _, sink := range job.steps {
				if !actionContract(sink.model.Uses.Raw, "actions/github-script", "6", "7", "8") {
					continue
				}
				script := scalar(field(sink.with, "script"))
				if !strings.Contains(script, needle) {
					continue
				}
				if sink.model.Index <= reader.model.Index || !feasibleChain(up, dl, reader, sink) || !transparentInterval(job, dl.step, reader, sink) {
					consumer.diagnostic("unknown_execution_transition", "execution requires download/read/sink order, compatible guards, and an unmodified supported flow interval", ref(sink.model.Source))
					continue
				}
				refs := []evidence.EvidenceRef{}
				for _, step := range []*parsedStep{dl.step, reader, sink} {
					refs = append(refs, evidence.EvidenceRef{Kind: "source", Source: ref(step.model.Source), ProducerID: "semantics:ordered-artifact-output-v2", Detail: "ordered download, exact artifact-path read, and output interpolation under compatible supported guards"})
				}
				store.Add(evidence.MustNew(evidence.Semantic, "artifact_sensitive_use", []string{up.artifactID, jobID, sink.model.ID, "code_execution", "javascript_expression:github_script"}, "established", refs, nil))
				store.Add(evidence.MustNew(evidence.Semantic, "validation_status", []string{up.artifactID, jobID, sink.model.ID, "absent"}, "established", refs, nil))
			}
		}
	}
}

func add(store *evidence.Store, layer evidence.Layer, predicate string, args []string, source *model.SourceRef, producer, detail string) {
	ref := evidence.EvidenceRef{Kind: "source", Source: source, ProducerID: producer, Detail: detail}
	if source == nil {
		ref.Kind = "assumption"
		ref.ProfileID = profileID
	}
	store.Add(evidence.MustNew(layer, predicate, args, "established", []evidence.EvidenceRef{ref}, nil))
}

func field(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func scalar(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}

func value(node *yaml.Node) model.Value {
	raw := scalar(node)
	resolution := "literal"
	if raw == "" {
		resolution = "absent"
	} else if strings.Contains(raw, "${{") {
		resolution = "expression"
	}
	return model.Value{Raw: raw, Resolution: resolution}
}

func valueMap(node *yaml.Node) map[string]model.Value {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	out := map[string]model.Value{}
	for i := 0; i+1 < len(node.Content); i += 2 {
		out[node.Content[i].Value] = value(node.Content[i+1])
	}
	return out
}

func permissionDeclaration(node *yaml.Node) model.PermissionDeclaration {
	out := model.PermissionDeclaration{Scopes: map[string]string{}}
	if node == nil {
		return out
	}
	if node.Kind == yaml.ScalarNode && node.Value == "write-all" {
		for _, scope := range []string{"actions", "checks", "contents", "deployments", "id-token", "issues", "packages", "pull-requests", "security-events", "statuses"} {
			out.Scopes[scope] = "write"
		}
		return out
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			out.Scopes[node.Content[i].Value] = node.Content[i+1].Value
		}
	}
	return out
}

func eventNames(on *yaml.Node) []string {
	if on == nil {
		return nil
	}
	if on.Kind == yaml.ScalarNode {
		return []string{on.Value}
	}
	if on.Kind == yaml.SequenceNode {
		var out []string
		for _, item := range on.Content {
			out = append(out, item.Value)
		}
		return out
	}
	var out []string
	for i := 0; i+1 < len(on.Content); i += 2 {
		out = append(out, on.Content[i].Value)
	}
	return out
}

func hasEvent(on *yaml.Node, name string) bool {
	for _, event := range eventNames(on) {
		if event == name {
			return true
		}
	}
	return false
}

func workflowRunNames(on *yaml.Node) []string {
	workflowRun := field(on, "workflow_run")
	names := field(workflowRun, "workflows")
	if names == nil {
		return nil
	}
	if names.Kind == yaml.ScalarNode {
		return []string{names.Value}
	}
	var out []string
	for _, item := range names.Content {
		out = append(out, item.Value)
	}
	return out
}

func sourceRef(path string, node *yaml.Node, yamlPath string) *model.SourceRef {
	if node == nil {
		return nil
	}
	return &model.SourceRef{File: path, StartLine: node.Line, EndLine: maxLine(node), YAMLPath: yamlPath, SnippetHash: snippetHash(node)}
}

func ref(source model.SourceRef) *model.SourceRef { copy := source; return &copy }

func maxLine(node *yaml.Node) int {
	if node == nil {
		return 0
	}
	max := node.Line
	for _, child := range node.Content {
		if line := maxLine(child); line > max {
			max = line
		}
	}
	return max
}

func snippetHash(node *yaml.Node) string {
	if node == nil {
		return ""
	}
	encoded, err := yaml.Marshal(node)
	if err != nil {
		return ""
	}
	return ids.Digest(encoded)
}

func slug(value string) string {
	value = strings.ToLower(value)
	var b strings.Builder
	lastDash := false
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			lastDash = false
		} else if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	return strings.Trim(b.String(), "-")
}

func stepText(step *parsedStep) string {
	var b strings.Builder
	b.WriteString(step.model.Run.Raw)
	b.WriteByte('\n')
	for _, v := range step.model.With {
		b.WriteString(v.Raw)
		b.WriteByte('\n')
	}
	for _, v := range step.model.Env {
		b.WriteString(v.Raw)
		b.WriteByte('\n')
	}
	return b.String()
}
