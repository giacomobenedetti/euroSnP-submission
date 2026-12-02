package workflow

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/reasoner"
)

func reorderSteps(order ...int) string {
	parts := strings.SplitN(vulnerableConsumerWorkflow, "    steps:\n", 2)
	steps := strings.Split(parts[1], "      - ")[1:]
	result := parts[0] + "    steps:\n"
	for _, index := range order {
		result += "      - " + steps[index]
	}
	return result
}

func TestExtractorContractsAndNearMisses(t *testing.T) {
	consumer := vulnerableConsumerWorkflow
	withSinkGuard := func(guard string) string {
		return strings.Replace(consumer, "      - name: Create comment\n", "      - name: Create comment\n        if: "+guard+"\n", 1)
	}
	tests := []struct {
		name, producer, consumer string
		reachable                bool
	}{
		{"baseline", producerWorkflow, consumer, true},
		{"sink-before-reader", producerWorkflow, reorderSteps(0, 2, 1), false},
		{"reader-before-download", producerWorkflow, reorderSteps(1, 0, 2), false},
		{"disabled-sink", producerWorkflow, withSinkGuard("${{ false }}"), false},
		{"disabled-producer", strings.Replace(producerWorkflow, "    runs-on:", "    if: ${{ false }}\n    runs-on:", 1), consumer, false},
		{"wrong-directory", producerWorkflow, strings.ReplaceAll(consumer, "./pr_num/pr_num.txt", "./other_pr_num/pr_num.txt"), false},
		{"wrong-owner", producerWorkflow, strings.ReplaceAll(consumer, "juliangruber/", "other-owner/"), false},
		{"wrong-name", producerWorkflow, strings.ReplaceAll(consumer, "read-file-action@", "read-file-action-evil@"), false},
		{"unknown-reader-ref", producerWorkflow, strings.ReplaceAll(consumer, "read-file-action@v1.0.0", "read-file-action@main"), false},
		{"modified-run", producerWorkflow, strings.ReplaceAll(consumer, "${{ github.event.workflow_run.id }}", "${{ github.event.workflow_run.id }}0"), false},
		{"different-run-expression", producerWorkflow, strings.ReplaceAll(consumer, "github.event.workflow_run.id", "github.run_id"), false},
		{"run-expression-whitespace", producerWorkflow, strings.ReplaceAll(consumer, "${{ github.event.workflow_run.id }}", "${{github.event.workflow_run.id}}"), true},
		{"requested-only", producerWorkflow, strings.ReplaceAll(consumer, "[completed]", "[requested]"), false},
		{"activity-default", producerWorkflow, strings.ReplaceAll(consumer, "    types: [completed]\n", ""), true},
		{"disabled-reader", producerWorkflow, strings.Replace(consumer, "        id: pr_num_reader\n", "        id: pr_num_reader\n        if: false\n", 1), false},
		{"disabled-download", producerWorkflow, strings.Replace(consumer, "      - name: Download workflow artifact\n", "      - name: Download workflow artifact\n        if: false\n", 1), false},
		{"disabled-upload", producerWorkflow + "        if: false\n", consumer, false},
		{"unknown-producer-label", strings.Replace(producerWorkflow, "    runs-on:", "    if: contains(github.event.pull_request.labels.*.name, 'ready for CI')\n    runs-on:", 1), consumer, false},
		{"unknown-consumer-guard", producerWorkflow, withSinkGuard("${{ needs.check.outputs.allowed }}"), false},
		{"contradictory-guards", producerWorkflow, strings.Replace(withSinkGuard("${{ github.event.workflow_run.conclusion == 'success' }}"), "    runs-on:", "    if: github.event.workflow_run.conclusion == 'failure'\n    runs-on:", 1), false},
		{"failure-context", strings.Replace(producerWorkflow, "    runs-on:", "    if: ${{ always() && contains(needs.*.result, 'failure') && github.ref != 'refs/heads/main' }}\n    runs-on:", 1), withSinkGuard("${{ github.event.workflow_run.conclusion == 'failure' }}"), true},
		{"incompatible-producer-consumer-guards", strings.Replace(producerWorkflow, "    runs-on:", "    if: contains(needs.*.result, 'failure')\n    runs-on:", 1), withSinkGuard("${{ github.event.workflow_run.conclusion == 'success' }}"), false},
		{"wrong-download-artifact", producerWorkflow, strings.Replace(consumer, "          run_id:", "          name: different-artifact\n          run_id:", 1), false},
		{"named-download-direct-root", producerWorkflow, strings.ReplaceAll(strings.Replace(consumer, "          run_id:", "          name: pr_num\n          run_id:", 1), "./pr_num/pr_num.txt", "./pr_num.txt"), true},
		{"custom-download-root", producerWorkflow, strings.ReplaceAll(strings.Replace(consumer, "          run_id:", "          path: ./downloads\n          run_id:", 1), "./pr_num/pr_num.txt", "./downloads/pr_num/pr_num.txt"), true},
		{"custom-root-near-miss", producerWorkflow, strings.Replace(consumer, "          run_id:", "          path: ./downloads\n          run_id:", 1), false},
		{"download-outside-workspace", producerWorkflow, strings.Replace(consumer, "          run_id:", "          path: ../pr_num\n          run_id:", 1), false},
		{"regexp-selection", producerWorkflow, strings.Replace(consumer, "          run_id:", "          name_is_regexp: true\n          run_id:", 1), false},
		{"skip-unpack", producerWorkflow, strings.Replace(consumer, "          run_id:", "          skip_unpack: true\n          run_id:", 1), false},
		{"different-repository", producerWorkflow, strings.Replace(consumer, "          run_id:", "          repo: somebody/else\n          run_id:", 1), false},
		{"intervening-operation", producerWorkflow, strings.Replace(consumer, "      - name: Read the pr_num file\n", "      - run: echo 0 > pr_num/pr_num.txt\n      - name: Read the pr_num file\n", 1), false},
		{"typed-data-input", producerWorkflow, fixedConsumerWorkflow, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := fixtureRepository(t, test.consumer)
			if err := os.WriteFile(filepath.Join(root, ".github/workflows/monkey-ci.yml"), []byte(test.producer), 0o644); err != nil {
				t.Fatal(err)
			}
			loaded, err := Load(root, "synthetic/contracts", "synthetic-v2")
			if err != nil {
				t.Fatal(err)
			}
			doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
			if err != nil {
				t.Fatal(err)
			}
			if got := doc.RepositoryStatus == "reachable_present"; got != test.reachable {
				t.Fatalf("reachable=%v, expected=%v; status=%s", got, test.reachable, doc.RepositoryStatus)
			}
			if !test.reachable && len(loaded.Store.ByPredicate("artifact_sensitive_use")) != 0 {
				t.Fatal("unsupported transition emitted a positive execution premise")
			}
		})
	}
}

func TestUnknownGuardsRemainVisible(t *testing.T) {
	consumer := strings.Replace(vulnerableConsumerWorkflow, "      - name: Create comment\n", "      - name: Create comment\n        if: ${{ needs.check.outputs.allowed }}\n", 1)
	loaded, err := Load(fixtureRepository(t, consumer), "synthetic/unknown", "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.Document.Diagnostics) == 0 {
		t.Fatal("unknown guard lost its diagnostic")
	}
	if len(loaded.Store.ByPredicate("validation_status")) != 0 {
		t.Fatal("unknown guard became positive absent-validation evidence")
	}
}

func TestGuardBooleanSemantics(t *testing.T) {
	for _, test := range []struct{ expression, status string }{
		{"${{ false }}", "blocked"},
		{"${{ true }}", "allowed"},
		{"${{ (true || false) && !false }}", "allowed"},
		{"${{ false && needs.unknown }}", "blocked"},
		{"${{ true || needs.unknown }}", "allowed"},
		{"${{ true && needs.unknown }}", "unknown"},
		{"${{ github.event.workflow_run.conclusion == 'failure' && github.event.workflow_run.conclusion == 'success' }}", "blocked"},
	} {
		t.Run(test.expression, func(t *testing.T) {
			if got := possibleGuardStatus(false, test.expression); got != test.status {
				t.Fatalf("got %s, want %s", got, test.status)
			}
		})
	}
}

func TestOfficialDownloadContract(t *testing.T) {
	consumer := strings.ReplaceAll(vulnerableConsumerWorkflow, "dawidd6/action-download-artifact@v2.11.0", "actions/download-artifact@v4")
	consumer = strings.ReplaceAll(consumer, "run_id:", "run-id:")
	consumer = strings.Replace(consumer, "          run-id:", "          github-token: ${{ secrets.GITHUB_TOKEN }}\n          run-id:", 1)
	for _, version := range []string{"3", "4"} {
		root := fixtureRepository(t, consumer)
		producer := strings.ReplaceAll(producerWorkflow, "actions/upload-artifact@v3", "actions/upload-artifact@v"+version)
		if err := os.WriteFile(filepath.Join(root, ".github/workflows/monkey-ci.yml"), []byte(producer), 0o644); err != nil {
			t.Fatal(err)
		}
		loaded, err := Load(root, "synthetic/official", "test")
		if err != nil {
			t.Fatal(err)
		}
		doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
		if err != nil {
			t.Fatal(err)
		}
		if (doc.RepositoryStatus == "reachable_present") != (version == "4") {
			t.Fatalf("upload v%s: unexpected status %s", version, doc.RepositoryStatus)
		}
	}
}
