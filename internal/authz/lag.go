package authz

// Export automatically observed
// enforcement facts to the existing MulVal backend.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Rules is lag.RULES.
const Rules = `% Automatically extracted, bounded authorization counterfactual model.
primitive(recognized_target(_)).
primitive(declared_write(_)).
primitive(assumed_runtime_grant(_)).
primitive(assumed_write_command_reached(_)).
primitive(reviewed_binding_contract(_)).
primitive(raw_artifact_target(_)).
primitive(target_known(_)).
primitive(base_repository_known(_)).
primitive(mismatch_step_true(_)).
primitive(mismatch_job_true(_)).
primitive(mismatch_step_false(_)).
primitive(mismatch_job_false(_)).
primitive(valid_step_true(_)).
primitive(valid_job_true(_)).
primitive(valid_fork_gate_enabled(_)).
derived(conditional_unauthorized_write(_)).
derived(blocked_write(_)).
derived(retained_write(_)).
derived(retained_fork_write(_)).
derived(enforcement_goal(_)).
:- table conditional_unauthorized_write/1.
:- table blocked_write/1.
:- table retained_write/1.
:- table retained_fork_write/1.
:- table enforcement_goal/1.
interaction_rule((conditional_unauthorized_write(O) :- recognized_target(O),raw_artifact_target(O),base_repository_known(O),declared_write(O),assumed_runtime_grant(O),assumed_write_command_reached(O),reviewed_binding_contract(O),mismatch_step_true(O),mismatch_job_true(O)),rule_desc('MISMATCH_CAN_REACH_WRITE_UNDER_CONTRACT',1)).
interaction_rule((blocked_write(O) :- recognized_target(O),mismatch_step_false(O)),rule_desc('STEP_GUARD_BLOCKS_MISMATCH',1)).
interaction_rule((blocked_write(O) :- recognized_target(O),mismatch_job_false(O)),rule_desc('JOB_GUARD_BLOCKS_MISMATCH',1)).
interaction_rule((retained_write(O) :- recognized_target(O),target_known(O),base_repository_known(O),declared_write(O),assumed_runtime_grant(O),assumed_write_command_reached(O),valid_step_true(O),valid_job_true(O)),rule_desc('MATCHING_SCENARIO_PRESERVED',1)).
interaction_rule((retained_fork_write(O) :- recognized_target(O),target_known(O),declared_write(O),assumed_runtime_grant(O),assumed_write_command_reached(O),valid_fork_gate_enabled(O)),rule_desc('MATCHING_FORK_SCENARIO_PRESERVED',1)).
interaction_rule((enforcement_goal(conditional_unauthorized_target) :- conditional_unauthorized_write(O)),rule_desc('ANY_UNAUTHORIZED_OPERATION_GOAL',1)).
`

// Export writes rules/facts and, when run is set, proves the four goals.
func Export(projectRoot string, model *jsonval.Obj, out string, run bool, command func(argv []string, log string, allowed ...int) support.Result) *jsonval.Obj {
	support.Must(os.MkdirAll(out, 0o755))
	var facts []string
	provenance := []any{}
	ops := jsonval.AsList(model.V("operations"))
	for _, o := range ops {
		op := jsonval.AsObj(o)
		predicates := []string{"recognized_target", "assumed_runtime_grant", "assumed_write_command_reached"}
		if jsonval.Truthy(op.V("declared_write")) {
			predicates = append(predicates, "declared_write")
		}
		if jsonval.Truthy(op.V("contract")) {
			predicates = append(predicates, "reviewed_binding_contract")
		}
		kind := support.Get(op.V("target_origin"), "kind", nil)
		if jsonval.Equal(kind, "artifact") {
			predicates = append(predicates, "raw_artifact_target")
		}
		if !jsonval.Equal(kind, "unknown") {
			predicates = append(predicates, "target_known")
		}
		if jsonval.Truthy(op.V("base_repository_known")) {
			predicates = append(predicates, "base_repository_known")
		}
		evals := jsonval.AsObj(op.V("condition_evaluations"))
		for _, name := range evals.Keys() {
			switch v := evals.V(name); v {
			case true:
				predicates = append(predicates, name+"_true")
			case false:
				if strings.HasPrefix(name, "mismatch") {
					predicates = append(predicates, name+"_false")
				}
			}
		}
		if op.V("valid_fork_admitted_by_job") == true && op.V("valid_fork_enabled") == true {
			predicates = append(predicates, "valid_fork_gate_enabled")
		}
		for _, predicate := range predicates {
			fact := fmt.Sprintf("%s(%s).", predicate, jsonval.Str(op.V("id")))
			facts = append(facts, fact)
			provenance = append(provenance, jsonval.O("fact", fact, "evidence", op.V("evidence"), "contract", op.V("contract"),
				"assumption", strings.HasPrefix(predicate, "assumed_"), "scope", "Enumerated modeled operations and explicit scenarios only"))
		}
	}
	rules := Rules
	for _, g := range [][2]string{{"all_modeled_mismatches_blocked", "blocked_write"}, {"all_inrepo_operations_retained", "retained_write"}, {"all_fork_operations_retained", "retained_fork_write"}} {
		if len(ops) > 0 {
			body := make([]string, len(ops))
			for i, o := range ops {
				body[i] = fmt.Sprintf("%s(%s)", g[1], jsonval.Str(jsonval.AsObj(o).V("id")))
			}
			rules += fmt.Sprintf("interaction_rule((enforcement_goal(%s) :- %s),rule_desc('ALL_ENUMERATED_OPERATIONS_%s',1)).\n", g[0], strings.Join(body, ","), strings.ToUpper(g[0]))
		}
	}
	joined := strings.Join(facts, "\n")
	support.WriteTextNoParents(filepath.Join(out, "rules.P"), rules)
	support.WriteTextNoParents(filepath.Join(out, "facts.P"), joined+"\n")
	support.WriteJSON(filepath.Join(out, "fact-evidence.json"), provenance)
	results := jsonval.NewObj()
	if run && len(ops) > 0 {
		if command == nil {
			command = func(argv []string, log string, allowed ...int) support.Result {
				return support.Command(projectRoot, argv, log, allowed...)
			}
		}
		for _, goal := range []string{"conditional_unauthorized_target", "all_modeled_mismatches_blocked", "all_inrepo_operations_retained", "all_fork_operations_retained"} {
			folder := filepath.Join(out, goal)
			support.Must(os.MkdirAll(folder, 0o755))
			support.WriteTextNoParents(filepath.Join(folder, "input.P"), rules+"\n"+joined+"\nattackGoal(enforcement_goal("+goal+")).\n")
			command([]string{filepath.Join(projectRoot, ".cache/fritkot-ui"), "reason", "mulval", "--input", filepath.Join(folder, "input.P"), "--out", filepath.Join(folder, "proof"), "--docker-image", planner.Image}, filepath.Join(folder, "command.log"), 0, 4)
			g := filepath.Join(folder, "proof/AttackGraph.txt")
			derived := support.NonEmpty(g)
			if derived {
				found := false
				for _, row := range support.ReadCSV(g) {
					if len(row) == 4 && row[1] == "enforcement_goal("+goal+")" {
						found = true
					}
				}
				if !found {
					support.ValueError("Unexpected proof goal")
				}
			} else if !strings.Contains(support.ReadText(filepath.Join(folder, "proof/mulval.log")), "No attack paths found") {
				support.RuntimeError("Engine failure")
			}
			results.Set(goal, derived)
		}
	}
	support.WriteJSON(filepath.Join(out, "proof-results.json"), jsonval.O("operations", len(ops), "goals", results,
		"scope", "Conditional on reviewed contracts, scoped scenario and enumerated operations; absent proof is not safety."))
	return results
}
