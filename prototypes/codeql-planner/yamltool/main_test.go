package main

import (
	"gopkg.in/yaml.v3"
	"strings"
	"testing"
)

const sample = "on: push\npermissions:\n  contents: read\n  pull-requests: write\njobs:\n  consumer:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/github-script@v6\n        with:\n          github-token: ${{ secrets.API_TOKEN }}\n          script: |\n            github.rest.issues.createComment({ issue_number: ${{ steps.reader.outputs.content }}, body: 'test' })\n  other:\n    steps: []\n"

func parse(t *testing.T, s string) *yaml.Node {
	t.Helper()
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(s), &n); err != nil {
		t.Fatal(err)
	}
	return &n
}

func TestPermissionOverrideIsJobScoped(t *testing.T) {
	doc := parse(t, sample)
	root := doc.Content[0]
	if err := apply(root, Action{Kind: "remove_write", Job: "consumer", Scope: "pull-requests"}); err != nil {
		t.Fatal(err)
	}
	if permission(root, field(field(root, "jobs"), "consumer"), "pull-requests") != "read" {
		t.Fatal("consumer remains writable")
	}
	if permission(root, field(field(root, "jobs"), "other"), "pull-requests") != "write" {
		t.Fatal("unrelated job changed")
	}
	if permission(root, field(field(root, "jobs"), "consumer"), "contents") != "read" {
		t.Fatal("existing read lost")
	}
}
func TestDataAdapterPreservesCapabilitiesAndGuards(t *testing.T) {
	doc := parse(t, sample)
	root := doc.Content[0]
	err := apply(root, Action{Kind: "pass_numeric_input_as_data", Job: "consumer", SinkLine: 12, Expression: "${{ steps.reader.outputs.content }}"})
	if err != nil {
		t.Fatal(err)
	}
	text := encode(doc)
	if !strings.Contains(text, "Number(process.env.FRITKOT_PR_NUMBER)") || !strings.Contains(text, "API_TOKEN") {
		t.Fatal(text)
	}
	constraints := Constraints{PreserveTriggers: true, PreserveJobs: true, PreserveStepGuards: true, RequiredPermissions: map[string]map[string]string{"ci.yml#consumer": {"pull-requests": "write"}}, RequiredSecrets: map[string][]string{"ci.yml#consumer": {"API_TOKEN"}}}
	if v := verify(map[string]*yaml.Node{"ci.yml": parse(t, sample)}, map[string]*yaml.Node{"ci.yml": doc}, constraints); len(v) > 0 {
		t.Fatal(v)
	}
}
func TestConstraintsRejectDisableAndCapabilityLoss(t *testing.T) {
	for _, a := range []Action{{Kind: "disable_sink", Job: "consumer", SinkLine: 12}, {Kind: "remove_write", Job: "consumer", Scope: "pull-requests"}, {Kind: "withhold_secret", Job: "consumer", Secret: "API_TOKEN"}} {
		before, after := parse(t, sample), parse(t, sample)
		if err := apply(after.Content[0], a); err != nil {
			t.Fatal(err)
		}
		c := Constraints{PreserveStepGuards: true, RequiredPermissions: map[string]map[string]string{"ci.yml#consumer": {"pull-requests": "write"}}, RequiredSecrets: map[string][]string{"ci.yml#consumer": {"API_TOKEN"}}}
		if len(verify(map[string]*yaml.Node{"ci.yml": before}, map[string]*yaml.Node{"ci.yml": after}, c)) == 0 {
			t.Fatalf("constraint accepted %s", a.Kind)
		}
	}
}
func TestRejectUnknownJobAndUnsupportedAdapter(t *testing.T) {
	doc := parse(t, sample)
	if apply(doc.Content[0], Action{Kind: "remove_write", Job: "absent", Scope: "contents"}) == nil {
		t.Fatal("unknown job accepted")
	}
	if apply(doc.Content[0], Action{Kind: "pass_numeric_input_as_data", Job: "consumer", SinkLine: 12, Expression: "${{ other }}"}) == nil {
		t.Fatal("unsupported expression accepted")
	}
}

func TestRejectAmbiguousAndMultipleDocuments(t *testing.T) {
	for _, source := range []string{"on: push\n---\non: pull_request\n", "jobs: {}\njobs: {}\n", "permissions: &p {contents: write}\njobs: {a: {permissions: *p}}\n"} {
		var n yaml.Node
		if decodeWorkflow([]byte(source), &n) == nil {
			t.Fatal("unsafe YAML accepted")
		}
	}
}
