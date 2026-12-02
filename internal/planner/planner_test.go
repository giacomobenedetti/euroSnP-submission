package planner

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Planner tests.

func mustRaise(t *testing.T, f func()) {
	t.Helper()
	if err := support.Catch(f); err == nil {
		t.Fatal("expected ValueError")
	}
}

func TestProofSchemaMismatchIsNotGoalAbsence(t *testing.T) {
	graph := filepath.Join(t.TempDir(), "graph.txt")
	support.WriteText(graph, "1,\"planner_goal(privileged_untrusted_execution)\",\"OR\",0\n")
	mustRaise(t, func() { ProofRoutes(graph, jsonval.O("flows", jsonval.NewObj(), "capabilities", jsonval.NewObj())) })
}

func TestProofIdentitiesMustMatchExtractedJobs(t *testing.T) {
	graph := filepath.Join(t.TempDir(), "graph.txt")
	support.WriteText(graph, "1,\"planner_goal(privileged_untrusted_execution)\",\"OR\",0\n2,\"conditional_execution(f_aa,j_bb,c_cc)\",\"OR\",0\n")
	model := jsonval.O("flows", jsonval.O("f_aa", jsonval.O("job_id", "j_bb")), "capabilities", jsonval.O("c_cc", jsonval.O("job_id", "j_other")))
	mustRaise(t, func() { ProofRoutes(graph, model) })
}

func act(id string, covers ...int64) *jsonval.Obj {
	c := []any{}
	for _, x := range covers {
		c = append(c, x)
	}
	return jsonval.O("id", id, "covers", c)
}

func TestMinimalCutsPreserveAlternativeRoutes(t *testing.T) {
	cuts := MinimalCuts([]*jsonval.Obj{act("write", 0), act("secret", 1), act("data", 0, 1), act("disable", 0, 1)}, 2, 3)
	want := [][]string{{"data"}, {"disable"}, {"secret", "write"}}
	if !reflect.DeepEqual(cuts, want) {
		t.Fatalf("got %v", cuts)
	}
}

func TestSearchBoundIsRespected(t *testing.T) {
	if got := MinimalCuts([]*jsonval.Obj{act("a", 0), act("b", 1)}, 2, 1); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestNoRoutesProducesNoFakeRepair(t *testing.T) {
	if got := MinimalCuts(nil, 0, 3); len(got) != 0 {
		t.Fatal(got)
	}
}

func TestAssumptionsMustBeExplicitAndBoolean(t *testing.T) {
	root := support.Root()
	policy := support.ReadObj(filepath.Join(Here(root), "policies/monkeytype.json"))
	CheckPolicy(policy)
	assumptions := jsonval.AsObj(policy.V("assumptions"))
	assumptions.Delete("codeql_flows_feasible")
	mustRaise(t, func() { CheckPolicy(policy) })
	assumptions.Set("codeql_flows_feasible", "true")
	mustRaise(t, func() { CheckPolicy(policy) })
}

func TestCapabilityActionIsSharedAcrossAllAffectedFlows(t *testing.T) {
	model := jsonval.O("flows", jsonval.O(
		"f1", jsonval.O("file", "ci.yml", "job", "j", "kind", "artifact_poisoning", "sink_line", int64(20)),
		"f2", jsonval.O("file", "ci.yml", "job", "j", "kind", "artifact_poisoning", "sink_line", int64(30))),
		"capabilities", jsonval.O("c", jsonval.O("kind", "token", "scope", "contents")))
	routes := []any{jsonval.O("flow_id", "f1", "capability_id", "c"), jsonval.O("flow_id", "f2", "capability_id", "c")}
	for _, a := range CandidateActions(model, routes) {
		if a.V("kind") == "remove_write" {
			if got := jsonval.Dumps(a.V("covers")); got != "[0, 1]" {
				t.Fatal(got)
			}
			return
		}
	}
	t.Fatal("no remove_write action")
}

func TestWorkflowHashesRejectSymlinks(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real")
	support.WriteText(filepath.Join(real, "ci.yml"), "on: push\n")
	support.Must(os.MkdirAll(filepath.Join(dir, "repo", ".github"), 0o755))
	support.Must(os.Symlink(real, filepath.Join(dir, "repo", ".github", "workflows")))
	mustRaise(t, func() { WorkflowHashes(filepath.Join(dir, "repo")) })
}
