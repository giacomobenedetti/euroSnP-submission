package explorer

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/model"
	"gopkg.in/yaml.v3"
)

const configurationYAML = `name: Consumer
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
  push:
permissions:
  contents: read
  pull-requests: write
  id-token: write
jobs:
  consume:
    runs-on: ubuntu-latest
    steps: []
  unrelated:
    runs-on: ubuntu-latest
    steps: []
`

func TestGeneratedPermissionsPreserveScopeAndInheritance(t *testing.T) {
	out, details, err := patchConfiguration(configurationYAML, []string{"consume"}, "least_privilege")
	if err != nil || len(details) != 1 {
		t.Fatalf("%s %v %v", out, details, err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatal(err)
	}
	root := doc.Content[0]
	permissions := yamlField(yamlField(yamlField(root, "jobs"), "consume"), "permissions")
	for key, want := range map[string]string{"contents": "read", "pull-requests": "read", "id-token": "none"} {
		if got := yamlField(permissions, key); got == nil || got.Value != want {
			t.Fatalf("%s: expected %s", key, want)
		}
	}
	if yamlField(yamlField(root, "permissions"), "pull-requests").Value != "write" || yamlField(yamlField(yamlField(root, "jobs"), "unrelated"), "permissions") != nil {
		t.Fatal("unrelated permissions changed")
	}
	second, _, err := patchConfiguration(out, []string{"consume"}, "least_privilege")
	if err != nil || second != out {
		t.Fatal("patch is not idempotent")
	}
}

func TestTriggerGenerationPreservesOtherEventsAndManualFallback(t *testing.T) {
	for _, trigger := range []string{"workflow_run", "[workflow_run]", "{workflow_run: {types: [completed]}}", "[push, workflow_run]", "{push: {}, workflow_run: {}}"} {
		out, _, err := patchConfiguration("on: "+trigger+"\njobs: {}\n", nil, "bind_workflow_run")
		if err != nil || strings.Contains(out, "workflow_run") {
			t.Fatalf("%s: %s %v", trigger, out, err)
		}
		if strings.Contains(trigger, "push") {
			if !strings.Contains(out, "push") || strings.Contains(out, "workflow_dispatch") {
				t.Fatal(out)
			}
		} else if !strings.Contains(out, "workflow_dispatch") {
			t.Fatal(out)
		}
	}
}

func TestUnsupportedConfigurationAbstainsAtomically(t *testing.T) {
	for _, content := range []string{
		"on: push\njobs: {consume: {runs-on: ubuntu-latest}}\n",
		"permissions: '${{ inputs.permissions }}'\non: push\njobs: {consume: {}}\n",
		"permissions: write-all\non: push\njobs: {consume: {uses: owner/repo/.github/workflows/test.yml@main}}\n",
		"permissions: &p {contents: write}\non: push\njobs: {consume: {permissions: *p}}\n",
		"permissions: {contents: write, contents: read}\non: push\njobs: {consume: {}}\n",
	} {
		if _, _, err := patchConfiguration(content, []string{"consume"}, "least_privilege"); err == nil {
			t.Fatalf("unsafe source accepted: %s", content)
		}
	}
	snapshot := WorkflowSnapshot{Files: []WorkflowFile{{Path: ".github/workflows/consumer.yml", Content: configurationYAML}}}
	preview := buildConfiguration(snapshot, []configurationTarget{{".github/workflows/consumer.yml", "consume"}, {".github/workflows/absent.yml", "other"}}, []string{"least_privilege", "validate_artifact", "protect_artifact"})
	if len(preview.Files) != 0 {
		t.Fatal("partial or fabricated control emitted")
	}
	for _, result := range preview.Results {
		if result.Status != "manual" {
			t.Fatal(result)
		}
	}
	preview = buildConfiguration(snapshot, []configurationTarget{{".github/workflows/consumer.yml", "consume"}}, []string{"least_privilege", "bind_workflow_run"})
	if len(preview.Files) != 1 || strings.Contains(preview.Files[".github/workflows/consumer.yml"], "workflow_run") || !strings.Contains(preview.Files[".github/workflows/consumer.yml"], "pull-requests: read") {
		t.Fatal(preview)
	}
}

func TestConfigurationEndpointUsesEvidenceAndNeverWrites(t *testing.T) {
	s := analysisTestServer(t)
	id := s.cases[0].ID
	root := filepath.Join(s.analysisDir, "repository")
	_ = setupWorkflowSnapshot(t, s.analysisDir, root)
	mustWrite(t, filepath.Join(root, ".github/workflows/ci.yml"), configurationYAML)
	files, _ := readWorkflowFiles(root)
	doc := model.Document{InputDigest: workflowDigest(files), Repository: model.Repository{Root: root, Workflows: []model.Workflow{{Path: ".github/workflows/ci.yml", Jobs: []model.Job{{ID: "exact-consumer", Key: "consume"}}}}}}
	raw, _ := json.Marshal(doc)
	mustWrite(t, filepath.Join(s.analysisDir, "model/model.json"), string(raw))
	analysis := s.analyses[id]
	analysis.EvidenceFacts = []evidence.Fact{{Predicate: "artifact_sensitive_use", Arguments: []string{"artifact", "exact-consumer", "step", "code_execution"}}}
	s.analyses[id] = analysis
	post := func(body configurationRequest) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		r := httptest.NewRequest("POST", "/api/analyses/"+id+"/configuration", strings.NewReader(string(raw)))
		r.Host = "localhost"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	for _, tc := range []struct {
		controls []string
		digest   string
		code     int
	}{
		{[]string{"least_privilege"}, doc.InputDigest, 200},
		{[]string{"least_privilege"}, "stale", 409},
		{[]string{"unknown"}, doc.InputDigest, 400},
		{nil, doc.InputDigest, 400},
		{[]string{"least_privilege", "least_privilege"}, doc.InputDigest, 400},
	} {
		w := post(configurationRequest{Controls: tc.controls, BaselineDigest: tc.digest})
		if w.Code != tc.code {
			t.Fatalf("%d != %d: %s", w.Code, tc.code, w.Body.String())
		}
		if w.Code == 200 {
			var preview configurationPreview
			_ = json.Unmarshal(w.Body.Bytes(), &preview)
			if len(preview.Files) != 1 || preview.Results[0].Status != "generated" {
				t.Fatal(w.Body.String())
			}
		}
	}
	data, _ := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if string(data) != configurationYAML || len(s.jobs) != 0 {
		t.Fatal("preview modified the source or launched analysis")
	}
	analysis.EvidenceFacts = nil
	s.analyses[id] = analysis
	w := post(configurationRequest{Controls: []string{"least_privilege"}, BaselineDigest: doc.InputDigest})
	var preview configurationPreview
	_ = json.Unmarshal(w.Body.Bytes(), &preview)
	if len(preview.Files) != 0 || preview.Results[0].Status != "manual" {
		t.Fatal("target guessed without evidence")
	}
}
