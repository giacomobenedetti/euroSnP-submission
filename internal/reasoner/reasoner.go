package reasoner

import (
	"fmt"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/ids"
	"github.com/fritkot/fritkot-v2/internal/model"
)

const AttackID = "A2_ARTIFACT_POISONING"

var writeScopes = map[string]bool{
	"contents": true, "packages": true, "deployments": true,
	"pull-requests": true, "issues": true, "actions": true,
	"checks": true, "statuses": true, "security-events": true,
	"id-token": true,
}

var forkControlledEventSources = map[string]bool{
	"fork_pull_request":        true,
	"fork_pull_request_review": true,
}

type ProofObligation struct {
	ID          string   `json:"id"`
	AttackID    string   `json:"attack_id"`
	Transition  string   `json:"transition"`
	SubjectIDs  []string `json:"subject_ids"`
	Status      string   `json:"status"`
	RequiredBy  []string `json:"required_by"`
	EvidenceIDs []string `json:"evidence_ids"`
	Detail      string   `json:"detail"`
}

type Capability struct {
	Kind  string `json:"kind"`
	Scope string `json:"scope"`
	Level string `json:"level"`
}

type Assessment struct {
	ID              string               `json:"id"`
	AttackID        string               `json:"attack_id"`
	Status          string               `json:"status"`
	AttackerProfile string               `json:"attacker_profile"`
	Subjects        map[string]string    `json:"subjects"`
	Capabilities    []Capability         `json:"capabilities"`
	TerminalFactIDs []string             `json:"terminal_fact_ids"`
	Obligations     []ProofObligation    `json:"obligations"`
	Derivation      *evidence.Derivation `json:"derivation,omitempty"`
}

type Document struct {
	SchemaVersion        string            `json:"schema_version"`
	ToolVersion          string            `json:"tool_version"`
	ModelVersion         string            `json:"model_version"`
	AttackModuleVersions map[string]string `json:"attack_module_versions"`
	InputDigest          string            `json:"input_digest"`
	Backend              string            `json:"backend"`
	RepositoryStatus     string            `json:"repository_status"`
	Assessments          []Assessment      `json:"assessments"`
}

type candidate struct{ attacker, repo, producer, producerJob, artifact, consumer, consumerJob, sink string }

func Run(store *evidence.Store, inputDigest string) (Document, error) {
	if err := fixedPoint(store); err != nil {
		return Document{}, err
	}
	assessments := assess(store)
	status := "no_candidates_in_supported_model"
	for _, a := range assessments {
		if a.Status == "reachable" {
			status = "reachable_present"
			break
		}
	}
	if status != "reachable_present" {
		for _, a := range assessments {
			if a.Status == "blocked" {
				status = "blocked_only"
				break
			}
		}
	}
	if status == "no_candidates_in_supported_model" && len(assessments) > 0 {
		status = "unresolved_only"
	}
	return Document{SchemaVersion: model.SchemaVersion, ToolVersion: model.ToolVersion, ModelVersion: model.ModelVersion,
		AttackModuleVersions: map[string]string{AttackID: "1.0.0"}, InputDigest: inputDigest,
		Backend: "go_conformance_oracle", RepositoryStatus: status, Assessments: assessments}, nil
}

func fixedPoint(store *evidence.Store) error {
	for {
		changed := false
		// Artifact provenance is a semantic restatement of a scoped upload.
		for _, upload := range store.ByPredicate("produces_artifact") {
			if len(upload.Arguments) != 3 {
				continue
			}
			changed = addDerived(store, evidence.Semantic, "artifact_provenance", []string{upload.Arguments[2], upload.Arguments[0], upload.Arguments[1]}, "R_A2_ARTIFACT_PROVENANCE", upload) || changed
		}
		for _, name := range store.ByPredicate("workflow_name") {
			if len(name.Arguments) != 2 {
				continue
			}
			for _, sel := range store.ByPredicate("workflow_run_selects") {
				if len(sel.Arguments) != 3 || sel.Arguments[1] != name.Arguments[1] || sel.Arguments[2] != "completed" || sel.Arguments[0] == name.Arguments[0] {
					continue
				}
				distinct, ok := store.Match("distinct_workflows", name.Arguments[0], sel.Arguments[0])
				if !ok {
					continue
				}
				changed = addDerived(store, evidence.Semantic, "workflow_run_edge", []string{name.Arguments[0], sel.Arguments[0]}, "R_A2_WORKFLOW_RUN_EDGE", name, sel, distinct) || changed
			}
		}
		for _, can := range store.ByPredicate("attacker_can_open_fork_pr") {
			if len(can.Arguments) != 2 {
				continue
			}
			for _, source := range store.ByPredicate("event_source") {
				if len(source.Arguments) != 2 || !forkControlledEventSources[source.Arguments[1]] {
					continue
				}
				workflow, inRepository := store.Match("workflow", can.Arguments[1], source.Arguments[0])
				if !inRepository {
					continue
				}
				for _, job := range store.ByPredicate("job") {
					if len(job.Arguments) != 2 || job.Arguments[0] != source.Arguments[0] {
						continue
					}
					trigger, ok := store.Match("attacker_trigger_status", can.Arguments[0], job.Arguments[1], "allowed")
					if !ok {
						continue
					}
					for _, upload := range store.ByPredicate("produces_artifact") {
						if len(upload.Arguments) != 3 || upload.Arguments[0] != source.Arguments[0] || upload.Arguments[1] != job.Arguments[1] {
							continue
						}
						control, ok := store.Match("artifact_content_control", can.Arguments[0], job.Arguments[1], upload.Arguments[2], "established")
						if !ok {
							continue
						}
						ruleID := "R_A2_ORIGIN"
						if source.Arguments[1] == "fork_pull_request_review" {
							ruleID = "R_A2_ORIGIN_REVIEW"
						}
						changed = addDerived(store, evidence.Semantic, "producer_attacker_controlled", []string{can.Arguments[0], source.Arguments[0], job.Arguments[1], upload.Arguments[2]}, ruleID, can, workflow, source, job, trigger, upload, control) || changed
					}
				}
			}
		}
		for _, permission := range store.ByPredicate("effective_permission") {
			if len(permission.Arguments) != 4 || permission.Arguments[3] != "established" || permission.Arguments[2] != "write" || !writeScopes[permission.Arguments[1]] {
				continue
			}
			kind := "github_token"
			if permission.Arguments[1] == "id-token" {
				kind = "oidc_federation"
			}
			changed = addDerived(store, evidence.Semantic, "job_capability", []string{permission.Arguments[0], kind, permission.Arguments[1]}, "R_CAPABILITY_PERMISSION", permission) || changed
		}
		for _, secret := range store.ByPredicate("secret_availability") {
			if len(secret.Arguments) != 3 || secret.Arguments[2] != "available" {
				continue
			}
			changed = addDerived(store, evidence.Semantic, "job_capability", []string{secret.Arguments[0], "secret", secret.Arguments[1]}, "R_CAPABILITY_SECRET", secret) || changed
		}
		for _, origin := range store.ByPredicate("producer_attacker_controlled") {
			if len(origin.Arguments) != 4 {
				continue
			}
			prov, ok := store.Match("artifact_provenance", origin.Arguments[3], origin.Arguments[1], origin.Arguments[2])
			if !ok {
				continue
			}
			for _, edge := range store.ByPredicate("workflow_run_edge") {
				if len(edge.Arguments) != 2 || edge.Arguments[0] != origin.Arguments[1] {
					continue
				}
				for _, consume := range store.ByPredicate("consumes_artifact") {
					if len(consume.Arguments) != 3 || consume.Arguments[0] != edge.Arguments[1] || consume.Arguments[2] != origin.Arguments[3] {
						continue
					}
					binding, ok := store.Match("cross_run_artifact_binding", origin.Arguments[3], origin.Arguments[1], edge.Arguments[1], consume.Arguments[1])
					if !ok {
						continue
					}
					args := []string{origin.Arguments[0], origin.Arguments[1], edge.Arguments[1], origin.Arguments[3], consume.Arguments[1]}
					changed = addDerived(store, evidence.AttackState, "artifact_crosses_trust_boundary", args, "R_A2_CROSS_RUN_BINDING", origin, prov, edge, consume, binding) || changed
				}
			}
		}
		for _, crossing := range store.ByPredicate("artifact_crosses_trust_boundary") {
			if len(crossing.Arguments) != 5 {
				continue
			}
			for _, sink := range store.ByPredicate("artifact_sensitive_use") {
				if len(sink.Arguments) != 5 || sink.Arguments[0] != crossing.Arguments[3] || sink.Arguments[1] != crossing.Arguments[4] {
					continue
				}
				args := []string{crossing.Arguments[0], crossing.Arguments[3], crossing.Arguments[4], sink.Arguments[2], sink.Arguments[3]}
				changed = addDerived(store, evidence.AttackState, "artifact_reaches_execution", args, "R_A2_EXECUTION", crossing, sink) || changed
			}
		}
		for _, crossing := range store.ByPredicate("artifact_crosses_trust_boundary") {
			if len(crossing.Arguments) != 5 {
				continue
			}
			for _, execution := range store.ByPredicate("artifact_reaches_execution") {
				if len(execution.Arguments) != 5 || execution.Arguments[0] != crossing.Arguments[0] || execution.Arguments[1] != crossing.Arguments[3] || execution.Arguments[2] != crossing.Arguments[4] {
					continue
				}
				for _, cap := range store.ByPredicate("job_capability") {
					if len(cap.Arguments) != 3 || cap.Arguments[0] != crossing.Arguments[4] {
						continue
					}
					if valid, ok := store.Match("validation_status", crossing.Arguments[3], crossing.Arguments[4], execution.Arguments[3], "absent"); ok {
						args := []string{crossing.Arguments[0], crossing.Arguments[1], crossing.Arguments[2], crossing.Arguments[3], crossing.Arguments[4], execution.Arguments[3], cap.Arguments[1] + ":" + cap.Arguments[2]}
						changed = addDerived(store, evidence.Goal, "privileged_artifact_execution", args, "R_A2_GOAL_UNVALIDATED", crossing, execution, cap, valid) || changed
					}
					for _, validation := range store.ByPredicate("effective_validation") {
						if len(validation.Arguments) != 4 || validation.Arguments[0] != crossing.Arguments[3] || validation.Arguments[1] != crossing.Arguments[4] || validation.Arguments[2] != execution.Arguments[3] {
							continue
						}
						args := []string{crossing.Arguments[0], crossing.Arguments[1], crossing.Arguments[2], crossing.Arguments[3], crossing.Arguments[4], execution.Arguments[3], validation.Arguments[3]}
						changed = addDerived(store, evidence.Blocked, "blocked_artifact_execution", args, "R_A2_BLOCKED_VALIDATION", crossing, execution, cap, validation) || changed
					}
				}
			}
		}
		if !changed {
			return nil
		}
	}
}

func addDerived(store *evidence.Store, layer evidence.Layer, predicate string, args []string, rule string, premises ...evidence.Fact) bool {
	for _, f := range store.ByPredicate(predicate) {
		if sameArgs(f.Arguments, args) {
			return false
		}
	}
	idsList := make([]string, len(premises))
	for i := range premises {
		idsList[i] = premises[i].ID
	}
	sort.Strings(idsList)
	f, err := evidence.New(layer, predicate, args, "established", []evidence.EvidenceRef{{Kind: "derived", FactIDs: idsList, Detail: rule}}, &evidence.Derivation{RuleID: rule, PremiseIDs: idsList})
	if err != nil {
		panic(err)
	}
	return store.Add(f)
}

func sameArgs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func candidates(store *evidence.Store) []candidate {
	seen := map[string]candidate{}
	for _, upload := range store.ByPredicate("produces_artifact") {
		if len(upload.Arguments) != 3 {
			continue
		}
		for _, consume := range store.ByPredicate("consumes_artifact") {
			if len(consume.Arguments) != 3 || consume.Arguments[2] != upload.Arguments[2] {
				continue
			}
			attackers := store.ByPredicate("attacker_can_open_fork_pr")
			for _, attacker := range attackers {
				if len(attacker.Arguments) != 2 {
					continue
				}
				sinks := []string{}
				for _, sink := range store.ByPredicate("artifact_sensitive_use") {
					if len(sink.Arguments) == 5 && sink.Arguments[0] == upload.Arguments[2] && sink.Arguments[1] == consume.Arguments[1] {
						sinks = append(sinks, sink.Arguments[2])
					}
				}
				for _, unk := range store.ByPredicate("unknown_semantic_transition") {
					if len(unk.Arguments) >= 1 {
						sinks = append(sinks, unk.Arguments[0])
					}
				}
				if len(sinks) == 0 {
					sinks = append(sinks, "")
				}
				for _, sink := range uniqueStrings(sinks) {
					c := candidate{attacker: attacker.Arguments[0], repo: attacker.Arguments[1], producer: upload.Arguments[0], producerJob: upload.Arguments[1], artifact: upload.Arguments[2], consumer: consume.Arguments[0], consumerJob: consume.Arguments[1], sink: sink}
					seen[strings.Join([]string{c.attacker, c.producer, c.producerJob, c.artifact, c.consumer, c.consumerJob, c.sink}, "\x1f")] = c
				}
			}
		}
	}
	keys := make([]string, 0, len(seen))
	for k := range seen {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]candidate, 0, len(keys))
	for _, k := range keys {
		out = append(out, seen[k])
	}
	return out
}

func assess(store *evidence.Store) []Assessment {
	var out []Assessment
	for _, c := range candidates(store) {
		// Prefer the concrete-sink candidate when one exists.
		if c.sink == "" {
			if _, ok := store.Match("artifact_sensitive_use", c.artifact, c.consumerJob, "*", "*", "*"); ok {
				continue
			}
		}
		profile := "external-fork-pr-v1"
		if f, ok := store.Match("attacker_profile", c.attacker, "*"); ok {
			profile = f.Arguments[1]
		}
		subjects := map[string]string{"producer_workflow": c.producer, "producer_job": c.producerJob, "artifact": c.artifact, "consumer_workflow": c.consumer, "consumer_job": c.consumerJob}
		if c.sink != "" {
			subjects["sink_step"] = c.sink
		}
		checks := []struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{}
		f1, o1 := store.Match("attacker_trigger_status", c.attacker, c.producerJob, "allowed")
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"attacker_can_trigger_producer_job", f1, o1, "producer execution must be positively allowed"})
		f2, o2 := store.Match("producer_attacker_controlled", c.attacker, c.producer, c.producerJob, c.artifact)
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"attacker_controls_uploaded_bytes", f2, o2, "artifact content control is separate from the trigger"})
		f3, o3 := store.Match("workflow_run_edge", c.producer, c.consumer)
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"exact_workflow_run_relation", f3, o3, "consumer must select the producer display name and completed activity"})
		f4, o4 := store.Match("cross_run_artifact_binding", c.artifact, c.producer, c.consumer, c.consumerJob)
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"artifact_selected_from_triggering_run", f4, o4, "a name-only current-run download is insufficient"})
		f5, o5 := store.Match("artifact_reaches_execution", c.attacker, c.artifact, c.consumerJob, c.sink, "*")
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"artifact_bytes_reach_execution_sink", f5, o5, "data transfer alone is not code execution"})
		caps := []Capability{}
		capFacts := []evidence.Fact{}
		for _, f := range store.ByPredicate("job_capability") {
			if len(f.Arguments) == 3 && f.Arguments[0] == c.consumerJob {
				level := "available"
				if f.Arguments[1] != "secret" {
					level = "write"
				}
				caps = append(caps, Capability{Kind: f.Arguments[1], Scope: f.Arguments[2], Level: level})
				capFacts = append(capFacts, f)
			}
		}
		sort.Slice(caps, func(i, j int) bool {
			if caps[i].Kind != caps[j].Kind {
				return caps[i].Kind < caps[j].Kind
			}
			return caps[i].Scope < caps[j].Scope
		})
		capOK := len(capFacts) > 0
		var capFact evidence.Fact
		if capOK {
			capFact = capFacts[0]
		}
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"sink_job_has_established_capability", capFact, capOK, "capability must belong to the same job as the sink"})
		blocked, hasBlocked := store.Match("blocked_artifact_execution", c.attacker, c.producer, c.consumer, c.artifact, c.consumerJob, c.sink, "*")
		goal, hasGoal := store.Match("privileged_artifact_execution", c.attacker, c.producer, c.consumer, c.artifact, c.consumerJob, c.sink, "*")
		guardFact, guardAbsent := store.Match("validation_status", c.artifact, c.consumerJob, c.sink, "absent")
		guardEffective := hasBlocked
		guardOK := guardAbsent || guardEffective
		if guardEffective {
			guardFact = blocked
		}
		checks = append(checks, struct {
			name   string
			fact   evidence.Fact
			ok     bool
			detail string
		}{"guard_status_for_concrete_sink", guardFact, guardOK, "validation must be positively absent, effective, or unknown"})
		obligations := make([]ProofObligation, 0, len(checks))
		allPreGuard := true
		for i, ch := range checks {
			status := "missing"
			evidenceIDs := []string{}
			if ch.ok {
				status = "satisfied"
				evidenceIDs = []string{ch.fact.ID}
			}
			if i < len(checks)-1 && !ch.ok {
				allPreGuard = false
			}
			if ch.name == "guard_status_for_concrete_sink" && guardEffective {
				status = "blocked"
			}
			subjectIDs := []string{c.producer, c.artifact, c.consumer, c.consumerJob}
			if c.sink != "" {
				subjectIDs = append(subjectIDs, c.sink)
			}
			obligations = append(obligations, ProofObligation{ID: ids.Content("obligation", AttackID, ch.name, strings.Join(subjectIDs, "\x1f")), AttackID: AttackID, Transition: ch.name, SubjectIDs: subjectIDs, Status: status, RequiredBy: []string{"R_A2_GOAL_UNVALIDATED"}, EvidenceIDs: evidenceIDs, Detail: ch.detail})
		}
		status := "unresolved"
		terminals := []string{}
		var deriv *evidence.Derivation
		if hasBlocked && allPreGuard {
			status = "blocked"
			terminals = []string{blocked.ID}
			deriv = blocked.Derivation
		} else if hasGoal {
			status = "reachable"
			terminals = []string{goal.ID}
			deriv = goal.Derivation
		}
		key := strings.Join([]string{AttackID, c.attacker, c.producer, c.producerJob, c.artifact, c.consumer, c.consumerJob, c.sink, status}, "\x1f")
		out = append(out, Assessment{ID: ids.Content("assessment", key), AttackID: AttackID, Status: status, AttackerProfile: profile, Subjects: subjects, Capabilities: caps, TerminalFactIDs: terminals, Obligations: obligations, Derivation: deriv})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

func uniqueStrings(in []string) []string {
	m := map[string]bool{}
	for _, s := range in {
		m[s] = true
	}
	out := make([]string, 0, len(m))
	for s := range m {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func ValidateDerivations(store *evidence.Store) error {
	for _, f := range store.All() {
		if f.Derivation == nil {
			continue
		}
		for _, premise := range f.Derivation.PremiseIDs {
			if _, ok := store.Get(premise); !ok {
				return fmt.Errorf("fact %s has dangling premise %s", f.ID, premise)
			}
		}
	}
	return nil
}
