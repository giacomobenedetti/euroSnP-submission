package scenario

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/ids"
	"github.com/fritkot/fritkot-v2/internal/model"
)

type FactInput struct {
	Layer      evidence.Layer         `json:"layer"`
	Predicate  string                 `json:"predicate"`
	Arguments  []string               `json:"arguments"`
	Confidence string                 `json:"confidence,omitempty"`
	Evidence   []evidence.EvidenceRef `json:"evidence"`
}

type Input struct {
	SchemaVersion string           `json:"schema_version"`
	ScenarioID    string           `json:"scenario_id"`
	Repository    model.Repository `json:"repository"`
	Assumptions   map[string]any   `json:"assumptions"`
	Facts         []FactInput      `json:"facts"`
}

type Loaded struct {
	Input       Input
	InputDigest string
	Store       *evidence.Store
}

func Load(path string) (Loaded, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Loaded{}, err
	}
	return Parse(data)
}

func Parse(data []byte) (Loaded, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var input Input
	if err := dec.Decode(&input); err != nil {
		return Loaded{}, fmt.Errorf("FVK401 invalid_scenario: %w", err)
	}
	if input.SchemaVersion != model.SchemaVersion {
		return Loaded{}, fmt.Errorf("FVK401 invalid_scenario: schema_version must be %q", model.SchemaVersion)
	}
	if input.ScenarioID == "" || input.Repository.ID == "" {
		return Loaded{}, fmt.Errorf("FVK401 invalid_scenario: scenario_id and repository.id are required")
	}
	store := evidence.NewStore()
	for i, item := range input.Facts {
		if item.Predicate == "" || len(item.Arguments) == 0 {
			return Loaded{}, fmt.Errorf("FVK401 invalid_scenario: facts[%d] requires predicate and arguments", i)
		}
		if len(item.Evidence) == 0 {
			item.Evidence = []evidence.EvidenceRef{{Kind: "assumption", ProfileID: input.ScenarioID, Detail: "hand-authored scenario fact"}}
		}
		for j := range item.Evidence {
			if item.Evidence[j].Kind == "" {
				item.Evidence[j].Kind = "assumption"
			}
			if item.Evidence[j].ProfileID == "" {
				item.Evidence[j].ProfileID = input.ScenarioID
			}
		}
		fact, err := evidence.New(item.Layer, item.Predicate, item.Arguments, item.Confidence, item.Evidence, nil)
		if err != nil {
			return Loaded{}, fmt.Errorf("FVK401 invalid_scenario: facts[%d]: %w", i, err)
		}
		store.Add(fact)
	}
	return Loaded{Input: input, InputDigest: ids.Digest(data), Store: store}, nil
}

func ModelDocument(loaded Loaded) model.Document {
	return model.Document{
		SchemaVersion:        model.SchemaVersion,
		ToolVersion:          model.ToolVersion,
		ModelVersion:         model.ModelVersion,
		AttackModuleVersions: map[string]string{"A2_ARTIFACT_POISONING": "1.0.0"},
		InputDigest:          loaded.InputDigest,
		Repository:           loaded.Input.Repository,
		Assumptions:          loaded.Input.Assumptions,
		Diagnostics:          []model.Diagnostic{},
	}
}
