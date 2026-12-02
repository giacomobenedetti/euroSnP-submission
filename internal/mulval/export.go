// Package mulval translates FRITKOT's evidence model into a stable MulVAL
// knowledge base. It does not perform attack reasoning: that boundary belongs
// to MulVAL/XSB.
package mulval

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/model"
)

var predicateName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

var primitiveArities = map[string]int{
	"repository": 1, "workflow": 2, "workflow_name": 2, "workflow_run_selects": 3,
	"job": 2, "step": 3, "uses_action": 3, "declared_permission": 3,
	"references_secret": 2, "produces_artifact": 3, "artifact_upload_path": 2,
	"consumes_artifact": 3, "artifact_download_step": 3, "artifact_selected_run": 2,
	"shell_step": 3, "local_action_step": 2, "validation_step": 3,
	"attacker_profile": 2, "attacker_can_open_fork_pr": 2, "event_source": 2,
	"attacker_trigger_status": 3, "artifact_content_control": 4,
	"effective_permission": 4, "secret_availability": 3, "condition_status": 2,
	"cross_run_artifact_binding": 4, "semantic_flow": 5, "artifact_sensitive_use": 5,
	"effective_validation": 4, "validation_status": 4,
	"unknown_workflow_link": 2, "unknown_artifact_identity": 2,
	"unknown_run_selector": 2, "unknown_semantic_transition": 2,
	"unknown_effective_permission": 2, "candidate_path": 4,
	"distinct_workflows": 2,
}

var derived = []string{
	"artifact_provenance/3", "producer_attacker_controlled/4", "workflow_run_edge/2",
	"job_capability/3", "artifact_crosses_trust_boundary/5",
	"artifact_reaches_execution/5", "privileged_artifact_execution/7",
	"blocked_artifact_execution/7", "a2_reachable_exists/1", "a2_blocked_exists/1",
}

type ManifestFact struct {
	FactID    string                 `json:"fact_id"`
	Predicate string                 `json:"predicate"`
	Arguments []string               `json:"arguments"`
	Evidence  []evidence.EvidenceRef `json:"evidence"`
}

type Manifest struct {
	SchemaVersion string            `json:"schema_version"`
	ModelVersion  string            `json:"model_version"`
	RulesVersion  string            `json:"rules_version"`
	Symbols       map[string]string `json:"symbols"`
	Facts         []ManifestFact    `json:"facts"`
}

func Export(dir string, store *evidence.Store) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	facts, manifest, err := Facts(store)
	if err != nil {
		return err
	}
	rules := Rules()
	files := map[string][]byte{
		"facts.P":           facts,
		"rules.P":           rules,
		"input-reachable.P": join(rules, facts, []byte("\nattackGoal(a2_reachable_exists('A2_ARTIFACT_POISONING')).\n")),
		"input-blocked.P":   join(rules, facts, []byte("\nattackGoal(a2_blocked_exists('A2_ARTIFACT_POISONING')).\n")),
	}
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	files["manifest.json"] = append(manifestBytes, '\n')
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func Facts(store *evidence.Store) ([]byte, Manifest, error) {
	var b bytes.Buffer
	b.WriteString("%% FRITKOT V2 evidence facts for MulVAL\n%% Derived Go facts are deliberately excluded.\n\n")
	manifest := Manifest{SchemaVersion: model.SchemaVersion, ModelVersion: model.ModelVersion, RulesVersion: "A2_ARTIFACT_POISONING/1.0.0", Facts: []ManifestFact{}}
	manifest.Symbols = map[string]string{}
	for _, fact := range store.All() {
		if fact.Derivation != nil {
			continue
		}
		arity, known := primitiveArities[fact.Predicate]
		if !known {
			return nil, manifest, fmt.Errorf("predicate %q has no MulVAL primitive contract", fact.Predicate)
		}
		if !predicateName.MatchString(fact.Predicate) || len(fact.Arguments) != arity {
			return nil, manifest, fmt.Errorf("invalid %s/%d fact", fact.Predicate, len(fact.Arguments))
		}
		fmt.Fprintf(&b, "%% %s\n%s(%s).\n", fact.ID, fact.Predicate, quotedArgs(fact.Arguments, manifest.Symbols))
		manifest.Facts = append(manifest.Facts, ManifestFact{FactID: fact.ID, Predicate: fact.Predicate, Arguments: fact.Arguments, Evidence: fact.Evidence})
	}
	return b.Bytes(), manifest, nil
}

func Rules() []byte {
	var b bytes.Buffer
	b.WriteString("%% FRITKOT V2 A2 MulVAL rule schema\n\n")
	keys := make([]string, 0, len(primitiveArities))
	for k := range primitiveArities {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, name := range keys {
		args := make([]string, primitiveArities[name])
		for i := range args {
			args[i] = fmt.Sprintf("_%d", i+1)
		}
		fmt.Fprintf(&b, "primitive(%s(%s)).\n", name, strings.Join(args, ", "))
	}
	b.WriteByte('\n')
	for _, decl := range derived {
		parts := strings.Split(decl, "/")
		arity := 0
		fmt.Sscanf(parts[1], "%d", &arity)
		args := make([]string, arity)
		for i := range args {
			args[i] = fmt.Sprintf("_%d", i+1)
		}
		fmt.Fprintf(&b, ":- table %s/%d.\nderived(%s(%s)).\n", parts[0], arity, parts[0], strings.Join(args, ", "))
	}
	b.WriteString(`
interaction_rule((artifact_provenance(A,P,PJ) :- produces_artifact(P,PJ,A)),rule_desc('R_A2_ARTIFACT_PROVENANCE',1)).
interaction_rule((producer_attacker_controlled(A,P,PJ,Artifact) :- attacker_can_open_fork_pr(A,R),workflow(R,P),event_source(P,'fork_pull_request'),job(P,PJ),attacker_trigger_status(A,PJ,'allowed'),produces_artifact(P,PJ,Artifact),artifact_content_control(A,PJ,Artifact,'established')),rule_desc('R_A2_ORIGIN',1)).
interaction_rule((producer_attacker_controlled(A,P,PJ,Artifact) :- attacker_can_open_fork_pr(A,R),workflow(R,P),event_source(P,'fork_pull_request_review'),job(P,PJ),attacker_trigger_status(A,PJ,'allowed'),produces_artifact(P,PJ,Artifact),artifact_content_control(A,PJ,Artifact,'established')),rule_desc('R_A2_ORIGIN_REVIEW',1)).
interaction_rule((workflow_run_edge(P,C) :- workflow_name(P,N),workflow_run_selects(C,N,'completed'),distinct_workflows(P,C)),rule_desc('R_A2_WORKFLOW_RUN_EDGE',1)).
interaction_rule((job_capability(J,'github_token','contents') :- effective_permission(J,'contents','write','established')),rule_desc('R_CAPABILITY_CONTENTS_WRITE',1)).
interaction_rule((job_capability(J,'github_token','packages') :- effective_permission(J,'packages','write','established')),rule_desc('R_CAPABILITY_PACKAGES_WRITE',1)).
interaction_rule((job_capability(J,'github_token','deployments') :- effective_permission(J,'deployments','write','established')),rule_desc('R_CAPABILITY_DEPLOYMENTS_WRITE',1)).
interaction_rule((job_capability(J,'github_token','pull-requests') :- effective_permission(J,'pull-requests','write','established')),rule_desc('R_CAPABILITY_PULL_REQUESTS_WRITE',1)).
interaction_rule((job_capability(J,'github_token','issues') :- effective_permission(J,'issues','write','established')),rule_desc('R_CAPABILITY_ISSUES_WRITE',1)).
interaction_rule((job_capability(J,'github_token','actions') :- effective_permission(J,'actions','write','established')),rule_desc('R_CAPABILITY_ACTIONS_WRITE',1)).
interaction_rule((job_capability(J,'github_token','checks') :- effective_permission(J,'checks','write','established')),rule_desc('R_CAPABILITY_CHECKS_WRITE',1)).
interaction_rule((job_capability(J,'github_token','statuses') :- effective_permission(J,'statuses','write','established')),rule_desc('R_CAPABILITY_STATUSES_WRITE',1)).
interaction_rule((job_capability(J,'github_token','security-events') :- effective_permission(J,'security-events','write','established')),rule_desc('R_CAPABILITY_SECURITY_EVENTS_WRITE',1)).
interaction_rule((job_capability(J,'oidc_federation','id-token') :- effective_permission(J,'id-token','write','established')),rule_desc('R_CAPABILITY_ID_TOKEN_WRITE',1)).
interaction_rule((job_capability(J,'secret',Name) :- secret_availability(J,Name,'available')),rule_desc('R_CAPABILITY_SECRET',1)).
interaction_rule((artifact_crosses_trust_boundary(A,P,C,Artifact,CJ) :- producer_attacker_controlled(A,P,PJ,Artifact),artifact_provenance(Artifact,P,PJ),workflow_run_edge(P,C),consumes_artifact(C,CJ,Artifact),cross_run_artifact_binding(Artifact,P,C,CJ)),rule_desc('R_A2_CROSS_RUN_BINDING',1)).
interaction_rule((artifact_reaches_execution(A,Artifact,CJ,S,K) :- artifact_crosses_trust_boundary(A,P,C,Artifact,CJ),artifact_sensitive_use(Artifact,CJ,S,K,M)),rule_desc('R_A2_EXECUTION',1)).
interaction_rule((privileged_artifact_execution(A,P,C,Artifact,CJ,S,Cap) :- artifact_crosses_trust_boundary(A,P,C,Artifact,CJ),artifact_reaches_execution(A,Artifact,CJ,S,K),job_capability(CJ,Cap,Scope),validation_status(Artifact,CJ,S,'absent')),rule_desc('R_A2_GOAL_UNVALIDATED',1)).
interaction_rule((blocked_artifact_execution(A,P,C,Artifact,CJ,S,Control) :- artifact_crosses_trust_boundary(A,P,C,Artifact,CJ),artifact_reaches_execution(A,Artifact,CJ,S,K),job_capability(CJ,Cap,Scope),effective_validation(Artifact,CJ,S,Control)),rule_desc('R_A2_BLOCKED_VALIDATION',1)).
interaction_rule((a2_reachable_exists('A2_ARTIFACT_POISONING') :- privileged_artifact_execution(A,P,C,Artifact,CJ,S,Cap)),rule_desc('R_A2_REACHABLE_EXISTS',1)).
interaction_rule((a2_blocked_exists('A2_ARTIFACT_POISONING') :- blocked_artifact_execution(A,P,C,Artifact,CJ,S,Control)),rule_desc('R_A2_BLOCKED_EXISTS',1)).
`)
	return b.Bytes()
}

var vocabulary = map[string]bool{
	"fork_pull_request": true, "fork_pull_request_review": true,
	"allowed": true, "blocked": true, "unknown": true,
	"established": true, "completed": true, "write": true, "read": true, "none": true,
	"available": true, "withheld": true, "absent": true, "effective": true,
	"code_execution": true, "github_token": true, "secret": true, "oidc_federation": true,
	"contents": true, "packages": true, "deployments": true, "pull-requests": true,
	"issues": true, "actions": true, "checks": true, "statuses": true,
	"security-events": true, "id-token": true,
}

func atom(value string, symbols map[string]string) string {
	if vocabulary[value] {
		return "'" + value + "'"
	}
	sum := sha256.Sum256([]byte(value))
	symbol := "mv_" + fmt.Sprintf("%x", sum[:10])
	symbols[symbol] = value
	return "'" + symbol + "'"
}
func quotedArgs(args []string, symbols map[string]string) string {
	out := make([]string, len(args))
	for i, arg := range args {
		out[i] = atom(arg, symbols)
	}
	return strings.Join(out, ", ")
}
func join(parts ...[]byte) []byte {
	var b bytes.Buffer
	for _, part := range parts {
		b.Write(part)
		if len(part) > 0 && part[len(part)-1] != '\n' {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}
