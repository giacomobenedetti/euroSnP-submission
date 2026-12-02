package evidence

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/ids"
	"github.com/fritkot/fritkot-v2/internal/model"
)

type Layer string

const (
	Primitive   Layer = "primitive"
	Semantic    Layer = "semantic"
	Assumption  Layer = "assumption"
	Control     Layer = "control"
	AttackState Layer = "attack_state"
	Goal        Layer = "goal"
	Blocked     Layer = "blocked"
	Unknown     Layer = "unknown"
)

type EvidenceRef struct {
	Kind       string           `json:"kind"`
	Source     *model.SourceRef `json:"source,omitempty"`
	ProfileID  string           `json:"profile_id,omitempty"`
	FactIDs    []string         `json:"fact_ids,omitempty"`
	Detail     string           `json:"detail"`
	ProducerID string           `json:"producer_id,omitempty"`
}

type Derivation struct {
	RuleID     string   `json:"rule_id"`
	PremiseIDs []string `json:"premise_ids"`
}

type Fact struct {
	ID         string        `json:"id"`
	Layer      Layer         `json:"layer"`
	Predicate  string        `json:"predicate"`
	Arguments  []string      `json:"arguments"`
	Confidence string        `json:"confidence"`
	Evidence   []EvidenceRef `json:"evidence"`
	Derivation *Derivation   `json:"derivation,omitempty"`
}

func New(layer Layer, predicate string, arguments []string, confidence string, refs []EvidenceRef, derivation *Derivation) (Fact, error) {
	if layer == Goal && derivation == nil {
		return Fact{}, fmt.Errorf("goal fact %s requires a derivation", predicate)
	}
	if confidence == "" {
		confidence = "established"
	}
	f := Fact{Layer: layer, Predicate: predicate, Arguments: append([]string(nil), arguments...), Confidence: confidence, Evidence: refs, Derivation: derivation}
	f.ID = factID(f)
	return f, nil
}

func MustNew(layer Layer, predicate string, arguments []string, confidence string, refs []EvidenceRef, derivation *Derivation) Fact {
	f, err := New(layer, predicate, arguments, confidence, refs, derivation)
	if err != nil {
		panic(err)
	}
	return f
}

func factID(f Fact) string {
	evidenceJSON, _ := json.Marshal(f.Evidence)
	return ids.Content("fact", string(f.Layer), f.Predicate, strings.Join(f.Arguments, "\x1f"), f.Confidence, string(evidenceJSON))
}

type Store struct {
	byID        map[string]Fact
	byPredicate map[string][]string
}

func NewStore() *Store {
	return &Store{byID: map[string]Fact{}, byPredicate: map[string][]string{}}
}

func (s *Store) Add(f Fact) bool {
	if _, exists := s.byID[f.ID]; exists {
		return false
	}
	s.byID[f.ID] = f
	s.byPredicate[f.Predicate] = append(s.byPredicate[f.Predicate], f.ID)
	return true
}

func (s *Store) ByPredicate(predicate string) []Fact {
	ids := append([]string(nil), s.byPredicate[predicate]...)
	sort.Strings(ids)
	out := make([]Fact, 0, len(ids))
	for _, id := range ids {
		out = append(out, s.byID[id])
	}
	return out
}

func (s *Store) All() []Fact {
	out := make([]Fact, 0, len(s.byID))
	for _, fact := range s.byID {
		out = append(out, fact)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Layer != out[j].Layer {
			return out[i].Layer < out[j].Layer
		}
		if out[i].Predicate != out[j].Predicate {
			return out[i].Predicate < out[j].Predicate
		}
		ai, aj := strings.Join(out[i].Arguments, "\x1f"), strings.Join(out[j].Arguments, "\x1f")
		if ai != aj {
			return ai < aj
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (s *Store) Get(id string) (Fact, bool) { f, ok := s.byID[id]; return f, ok }

func (s *Store) Match(predicate string, arguments ...string) (Fact, bool) {
	for _, fact := range s.ByPredicate(predicate) {
		if len(fact.Arguments) != len(arguments) {
			continue
		}
		ok := true
		for i := range arguments {
			if arguments[i] != "*" && arguments[i] != fact.Arguments[i] {
				ok = false
				break
			}
		}
		if ok {
			return fact, true
		}
	}
	return Fact{}, false
}

type Document struct {
	SchemaVersion        string             `json:"schema_version"`
	ToolVersion          string             `json:"tool_version"`
	ModelVersion         string             `json:"model_version"`
	AttackModuleVersions map[string]string  `json:"attack_module_versions"`
	InputDigest          string             `json:"input_digest"`
	Facts                []Fact             `json:"facts"`
	Diagnostics          []model.Diagnostic `json:"diagnostics"`
}
