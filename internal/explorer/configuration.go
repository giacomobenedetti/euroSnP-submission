package explorer

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/model"
	"gopkg.in/yaml.v3"
)

type configurationRequest struct {
	Controls       []string `json:"controls"`
	BaselineDigest string   `json:"baseline_digest"`
}
type configurationResult struct {
	Control string   `json:"control"`
	Status  string   `json:"status"`
	Details []string `json:"details"`
}
type configurationPreview struct {
	BaselineDigest string                `json:"baseline_digest"`
	Files          map[string]string     `json:"files"`
	Results        []configurationResult `json:"results"`
	Warnings       []string              `json:"warnings"`
}
type configurationTarget struct{ path, job string }

func (s *Server) generateConfiguration(w http.ResponseWriter, r *http.Request) {
	if !allowMutation(w, r) {
		return
	}
	s.mu.RLock()
	analysis, ok := s.analyses[r.PathValue("id")]
	dir := s.directories[r.PathValue("id")]
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown active analysis", http.StatusNotFound)
		return
	}
	var request configurationRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&request) != nil || decoder.Decode(new(any)) != io.EOF || len(request.Controls) == 0 || len(request.Controls) > 4 {
		http.Error(w, "provide 1–4 known controls and the baseline digest", http.StatusBadRequest)
		return
	}
	seen := map[string]bool{}
	for _, control := range request.Controls {
		if seen[control] || (control != "least_privilege" && control != "bind_workflow_run" && control != "validate_artifact" && control != "protect_artifact") {
			http.Error(w, "unknown or repeated configuration control", http.StatusBadRequest)
			return
		}
		seen[control] = true
	}
	snapshot := workflowSnapshot(dir)
	if !snapshot.Verified || snapshot.ReferenceOnly || snapshot.InputDigest == "" || snapshot.InputDigest != request.BaselineDigest {
		http.Error(w, "verified baseline inputs are unavailable or changed; reload the YAML tab", http.StatusConflict)
		return
	}
	raw, err := os.ReadFile(filepath.Join(dir, "model", "model.json"))
	var doc model.Document
	if err != nil || json.Unmarshal(raw, &doc) != nil {
		http.Error(w, "saved repository model is unavailable", http.StatusConflict)
		return
	}
	// Only recorded consumer relationships select targets, never job-name heuristics.
	consumers := map[string]bool{}
	for _, fact := range analysis.EvidenceFacts {
		if fact.Derivation != nil {
			continue
		}
		if fact.Predicate == "artifact_sensitive_use" && len(fact.Arguments) >= 2 {
			consumers[fact.Arguments[1]] = true
		}
		if fact.Predicate == "cross_run_artifact_binding" && len(fact.Arguments) >= 4 {
			consumers[fact.Arguments[3]] = true
		}
	}
	targets := []configurationTarget{}
	for _, workflow := range doc.Repository.Workflows {
		for _, job := range workflow.Jobs {
			if consumers[job.ID] {
				targets = append(targets, configurationTarget{workflow.Path, job.Key})
			}
		}
	}
	writeJSON(w, http.StatusOK, buildConfiguration(snapshot, targets, request.Controls))
}

func buildConfiguration(snapshot WorkflowSnapshot, targets []configurationTarget, controls []string) configurationPreview {
	preview := configurationPreview{BaselineDigest: snapshot.InputDigest, Files: map[string]string{}, Results: []configurationResult{}, Warnings: []string{
		"Preview only: no repository files changed and no workflow executed. Review the YAML, then re-run extraction and MulVal. No proof does not establish safety.",
		"YAML formatting may change. Read-only GITHUB_TOKEN permissions do not restrict other secrets, credentials, or code execution; workflows may lose required functionality.",
	}}
	current := map[string]string{}
	for _, file := range snapshot.Files {
		current[file.Path] = file.Content
	}
	for _, control := range controls {
		result := configurationResult{Control: control, Status: "manual", Details: []string{}}
		switch control {
		case "validate_artifact":
			result.Details = append(result.Details, "Effective validation requires a repository-specific data format and trust policy. Withholding an absence-of-validation premise cannot generate a validator.")
		case "protect_artifact":
			result.Details = append(result.Details, "Producer trust and attacker control require a repository-specific policy. No upload step or security assumption is silently replaced.")
		default:
			if len(targets) == 0 {
				result.Details = append(result.Details, "No exact modeled artifact-consumer job is available to target.")
				break
			}
			// Stage each control atomically: an unsupported target rolls back this control only.
			staged := map[string]string{}
			paths := map[string][]string{}
			for _, target := range targets {
				paths[target.path] = append(paths[target.path], target.job)
			}
			ordered := []string{}
			for path := range paths {
				ordered = append(ordered, path)
			}
			sort.Strings(ordered)
			var failure error
			for _, path := range ordered {
				content, exists := current[path]
				if !exists {
					failure = fmt.Errorf("%s: source workflow unavailable", path)
					break
				}
				updated, details, err := patchConfiguration(content, paths[path], control)
				if err != nil {
					failure = fmt.Errorf("%s: %w", path, err)
					break
				}
				if updated != content {
					staged[path] = updated
				}
				for _, detail := range details {
					result.Details = append(result.Details, path+": "+detail)
				}
			}
			if failure != nil {
				result.Details = []string{failure.Error() + "; this control was not applied to any file."}
			} else {
				result.Status = "unchanged"
				if len(staged) > 0 {
					result.Status = "generated"
				}
				for path, content := range staged {
					current[path] = content
				}
				if len(result.Details) == 0 {
					result.Details = append(result.Details, "No applicable change: permissions are already read-only or the workflow_run trigger is absent.")
				}
			}
		}
		preview.Results = append(preview.Results, result)
	}
	for _, file := range snapshot.Files {
		if current[file.Path] != file.Content {
			preview.Files[file.Path] = current[file.Path]
		}
	}
	return preview
}

func yamlField(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}
func yamlSet(node *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			node.Content[i+1] = value
			return
		}
	}
	node.Content = append(node.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}
func simpleYAML(node *yaml.Node) bool {
	if node.Kind == yaml.AliasNode || node.Anchor != "" || node.Tag == "!!merge" {
		return false
	}
	for _, child := range node.Content {
		if !simpleYAML(child) {
			return false
		}
	}
	return true
}
func patchConfiguration(content string, jobs []string, control string) (string, []string, error) {
	if err := validateWorkflowYAML("workflow", content); err != nil {
		return "", nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(content), &doc); err != nil {
		return "", nil, err
	}
	var check any
	if err := doc.Decode(&check); err != nil {
		return "", nil, err
	}
	if !simpleYAML(&doc) {
		return "", nil, fmt.Errorf("anchors, aliases and merge keys require manual review")
	}
	root := doc.Content[0]
	details := []string{}
	if control == "least_privilege" {
		for _, key := range jobs {
			job := yamlField(yamlField(root, "jobs"), key)
			if job == nil || job.Kind != yaml.MappingNode || yamlField(job, "uses") != nil {
				return "", nil, fmt.Errorf("job %s is missing or delegates to a reusable workflow", key)
			}
			permissions := yamlField(job, "permissions")
			if permissions == nil {
				permissions = yamlField(root, "permissions")
			}
			if permissions == nil {
				return "", nil, fmt.Errorf("job %s inherits repository-default permissions that are not explicit in YAML", key)
			}
			encoded, _ := yaml.Marshal(permissions)
			var replacement yaml.Node
			if err := yaml.Unmarshal(encoded, &replacement); err != nil {
				return "", nil, err
			}
			node := replacement.Content[0]
			changed := false
			switch node.Kind {
			case yaml.ScalarNode:
				if node.Value == "write-all" {
					node.Value = "read-all"
					changed = true
				} else if node.Value != "read-all" {
					return "", nil, fmt.Errorf("job %s has unsupported permissions", key)
				}
			case yaml.MappingNode:
				for i := 0; i < len(node.Content); i += 2 {
					name, value := node.Content[i], node.Content[i+1]
					if name.Kind != yaml.ScalarNode || strings.Contains(name.Value, "${{") || value.Kind != yaml.ScalarNode || (value.Value != "write" && value.Value != "read" && value.Value != "none") {
						return "", nil, fmt.Errorf("job %s has dynamic or unsupported permissions", key)
					}
					if value.Value == "write" {
						value.Value = "read"
						if name.Value == "id-token" {
							value.Value = "none"
						}
						changed = true
					}
				}
			default:
				return "", nil, fmt.Errorf("job %s has unsupported permissions", key)
			}
			if changed {
				yamlSet(job, "permissions", node)
				details = append(details, "jobs."+key+".permissions: replace write grants with read (id-token: none); other jobs unchanged.")
			}
		}
	} else {
		on := yamlField(root, "on")
		if on == nil {
			return content, details, nil
		}
		removed := false
		switch on.Kind {
		case yaml.MappingNode:
			for i := 0; i < len(on.Content); i += 2 {
				if on.Content[i].Value == "workflow_run" {
					on.Content = append(on.Content[:i], on.Content[i+2:]...)
					removed = true
					break
				}
			}
		case yaml.SequenceNode:
			for i := len(on.Content) - 1; i >= 0; i-- {
				if on.Content[i].Value == "workflow_run" {
					on.Content = append(on.Content[:i], on.Content[i+1:]...)
					removed = true
				}
			}
		case yaml.ScalarNode:
			if on.Value == "workflow_run" {
				removed = true
				on.Value = "workflow_dispatch"
				details = append(details, "only trigger replaced with workflow_dispatch (manual-only execution).")
			}
		default:
			return "", nil, fmt.Errorf("unsupported trigger declaration")
		}
		if removed {
			if on.Kind != yaml.ScalarNode && len(on.Content) == 0 {
				yamlSet(root, "on", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "workflow_dispatch"})
				details = append(details, "no other triggers remain; workflow_dispatch added (manual-only execution).")
			}
			details = append(details, "on.workflow_run removed: all automatic workflow_run processing for this consumer workflow is disabled, not narrowed to a trusted producer.")
		}
	}
	if len(details) == 0 {
		return content, details, nil
	}
	var out strings.Builder
	encoder := yaml.NewEncoder(&out)
	encoder.SetIndent(2)
	if err := encoder.Encode(&doc); err != nil {
		return "", nil, err
	}
	_ = encoder.Close()
	return out.String(), details, nil
}
