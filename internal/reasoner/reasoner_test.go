package reasoner

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/frontend/scenario"
)

func fixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "fixtures", "scenario", name+".json"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestScenarioOutcomes(t *testing.T) {
	tests := map[string]string{"reachable": "reachable_present", "blocked": "blocked_only", "unresolved": "unresolved_only"}
	for name, want := range tests {
		t.Run(name, func(t *testing.T) {
			loaded, err := scenario.Parse(fixture(t, name))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Run(loaded.Store, loaded.InputDigest)
			if err != nil {
				t.Fatal(err)
			}
			if doc.RepositoryStatus != want {
				t.Fatalf("status = %s, want %s", doc.RepositoryStatus, want)
			}
			if err := ValidateDerivations(loaded.Store); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestRemovingEachRequiredPremiseWithholdsTerminal(t *testing.T) {
	var base scenario.Input
	if err := json.Unmarshal(fixture(t, "reachable"), &base); err != nil {
		t.Fatal(err)
	}
	predicates := []string{"attacker_can_open_fork_pr", "workflow", "job", "event_source", "attacker_trigger_status", "produces_artifact", "artifact_content_control", "workflow_name", "workflow_run_selects", "distinct_workflows", "consumes_artifact", "cross_run_artifact_binding", "artifact_sensitive_use", "effective_permission", "validation_status"}
	for _, removed := range predicates {
		t.Run(removed, func(t *testing.T) {
			variant := base
			variant.Facts = nil
			for _, fact := range base.Facts {
				if fact.Predicate != removed {
					variant.Facts = append(variant.Facts, fact)
				}
			}
			data, err := json.Marshal(variant)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := scenario.Parse(data)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := Run(loaded.Store, loaded.InputDigest)
			if err != nil {
				t.Fatal(err)
			}
			if doc.RepositoryStatus == "reachable_present" {
				t.Fatalf("terminal survived removal of %s", removed)
			}
			if len(loaded.Store.ByPredicate("privileged_artifact_execution")) != 0 {
				t.Fatalf("goal fact survived removal of %s", removed)
			}
		})
	}
}

func TestDeterministicFactsAndAssessment(t *testing.T) {
	var previousFacts, previousAssessment []byte
	for i := 0; i < 2; i++ {
		loaded, err := scenario.Parse(fixture(t, "reachable"))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := Run(loaded.Store, loaded.InputDigest)
		if err != nil {
			t.Fatal(err)
		}
		facts, _ := json.Marshal(loaded.Store.All())
		assessment, _ := json.Marshal(doc)
		if i > 0 && (string(facts) != string(previousFacts) || string(assessment) != string(previousAssessment)) {
			t.Fatal("identical input produced different output")
		}
		previousFacts, previousAssessment = facts, assessment
	}
}
