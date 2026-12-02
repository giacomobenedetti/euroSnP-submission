package workflow

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/reasoner"
)

const producerWorkflow = `name: Monkey CI
permissions:
  contents: read
on:
  pull_request:
    branches: [master]
jobs:
  on-failure:
    runs-on: ubuntu-latest
    steps:
      - name: Save the PR number
        id: save
        run: echo "$PR_NUM" > pr_num.txt
      - name: Upload the PR number
        uses: actions/upload-artifact@v3
        with:
          name: pr_num
          path: ./pr_num.txt
`

const vulnerableConsumerWorkflow = `name: Comment on PR for CI Failure
permissions:
  pull-requests: write
on:
  workflow_run:
    workflows: [Monkey CI]
    types: [completed]
jobs:
  on-failure:
    runs-on: ubuntu-latest
    steps:
      - name: Download workflow artifact
        uses: dawidd6/action-download-artifact@v2.11.0
        with:
          run_id: ${{ github.event.workflow_run.id }}
      - name: Read the pr_num file
        id: pr_num_reader
        uses: juliangruber/read-file-action@v1.0.0
        with:
          path: ./pr_num/pr_num.txt
      - name: Create comment
        uses: actions/github-script@v6
        with:
          github-token: ${{ secrets.API_TOKEN }}
          script: |
            github.rest.issues.createComment({
              issue_number: ${{ steps.pr_num_reader.outputs.content }}
            })
`

const fixedConsumerWorkflow = `name: Comment on PR for CI Failure
permissions:
  pull-requests: write
on:
  workflow_run:
    workflows: [Monkey CI]
    types: [completed]
jobs:
  on-failure:
    runs-on: ubuntu-latest
    steps:
      - name: Download workflow artifact
        uses: dawidd6/action-download-artifact@v2.11.0
        with:
          run_id: ${{ github.event.workflow_run.id }}
      - name: Read the pr_num file
        id: pr_num_reader
        uses: juliangruber/read-file-action@v1.0.0
        with:
          path: ./pr_num/pr_num.txt
      - name: Create comment
        uses: peter-evans/create-or-update-comment@v4
        with:
          issue-number: ${{ steps.pr_num_reader.outputs.content }}
`

func TestExtractsHeldOutArtifactToGitHubScriptPath(t *testing.T) {
	root := fixtureRepository(t, vulnerableConsumerWorkflow)
	loaded, err := Load(root, "monkeytypegame/monkeytype", "vulnerable")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
	if err != nil {
		t.Fatal(err)
	}
	if doc.RepositoryStatus != "reachable_present" {
		t.Fatalf("status = %s", doc.RepositoryStatus)
	}
	if _, ok := loaded.Store.Match("artifact_sensitive_use", "*", "*", "step:ci-failure-comment:create-comment", "code_execution", "javascript_expression:github_script"); !ok {
		t.Fatal("missing extracted artifact-to-github-script sink")
	}
	permission, ok := loaded.Store.Match("effective_permission", "job:ci-failure-comment:on-failure", "pull-requests", "write", "established")
	if !ok || len(permission.Evidence) == 0 || permission.Evidence[0].Source == nil || permission.Evidence[0].Source.StartLine == 0 {
		t.Fatal("missing source-backed effective permission")
	}
	if _, ok := loaded.Store.Match("secret_availability", "job:ci-failure-comment:on-failure", "API_TOKEN", "available"); !ok {
		t.Fatal("missing explicit secret capability")
	}
}

func TestFixedWorkflowWithholdsExecutionSink(t *testing.T) {
	root := fixtureRepository(t, fixedConsumerWorkflow)
	loaded, err := Load(root, "monkeytypegame/monkeytype", "fixed")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
	if err != nil {
		t.Fatal(err)
	}
	if doc.RepositoryStatus != "unresolved_only" {
		t.Fatalf("status = %s", doc.RepositoryStatus)
	}
	if len(loaded.Store.ByPredicate("artifact_sensitive_use")) != 0 {
		t.Fatal("dedicated action input must not be classified as code execution")
	}
	if _, ok := loaded.Store.Match("cross_run_artifact_binding", "*", "*", "*", "*"); !ok {
		t.Fatal("fixed case should retain the cross-run path prefix")
	}
}

func fixtureRepository(t *testing.T, consumer string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".github", "workflows")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, contents := range map[string]string{"monkey-ci.yml": producerWorkflow, "ci-failure-comment.yml": consumer} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(contents), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
