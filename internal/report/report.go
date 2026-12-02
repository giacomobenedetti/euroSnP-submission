package report

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/model"
	"github.com/fritkot/fritkot-v2/internal/mulval"
	"github.com/fritkot/fritkot-v2/internal/reasoner"
)

func Write(outDir string, modelDoc model.Document, store *evidence.Store, assessment reasoner.Document) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	factsDoc := evidence.Document{SchemaVersion: model.SchemaVersion, ToolVersion: model.ToolVersion, ModelVersion: model.ModelVersion,
		AttackModuleVersions: map[string]string{reasoner.AttackID: "1.0.0"}, InputDigest: modelDoc.InputDigest, Facts: store.All(), Diagnostics: modelDoc.Diagnostics}
	for name, value := range map[string]any{"model.json": modelDoc, "facts.json": factsDoc, "assessment.json": assessment} {
		data, err := json.MarshalIndent(value, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if err := os.WriteFile(filepath.Join(outDir, name), data, 0o644); err != nil {
			return err
		}
	}
	explanation := Explain(assessment)
	if err := os.WriteFile(filepath.Join(outDir, "explanation.md"), []byte(explanation), 0o644); err != nil {
		return err
	}
	return mulval.Export(filepath.Join(outDir, "mulval"), store)
}

func Explain(doc reasoner.Document) string {
	var b bytes.Buffer
	fmt.Fprintln(&b, "# FRITKOT V2 conformance assessment")
	fmt.Fprintln(&b)
	fmt.Fprintf(&b, "Repository outcome: **%s**.\n\n", doc.RepositoryStatus)
	fmt.Fprintf(&b, "Backend: `%s`. This report is a development oracle; production attack-path reports must be imported from MulVAL.\n\n", doc.Backend)
	fmt.Fprintln(&b, "This result is bounded by the supported GitHub Actions model and the explicit external-fork-PR assumptions. An unresolved or no-candidate result is not a claim that the repository is secure. Data flow alone is not code execution.")
	if len(doc.Assessments) == 0 {
		fmt.Fprintln(&b, "\nNo A2 candidates were present in the supplied supported model.")
		return b.String()
	}
	for i, a := range doc.Assessments {
		fmt.Fprintf(&b, "\n## Candidate %d: %s\n\n", i+1, a.Status)
		keys := make([]string, 0, len(a.Subjects))
		for k := range a.Subjects {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "- %s: `%s`\n", strings.ReplaceAll(k, "_", " "), a.Subjects[k])
		}
		if len(a.Capabilities) > 0 {
			fmt.Fprintln(&b, "\nCapabilities at the exact sink job:")
			for _, c := range a.Capabilities {
				fmt.Fprintf(&b, "- `%s:%s` (%s)\n", c.Kind, c.Scope, c.Level)
			}
		}
		fmt.Fprintln(&b, "\nProof obligations:")
		for n, o := range a.Obligations {
			fmt.Fprintf(&b, "\n%d. **%s — %s.** %s", n+1, strings.ReplaceAll(o.Transition, "_", " "), o.Status, o.Detail)
			if len(o.EvidenceIDs) > 0 {
				fmt.Fprintf(&b, " Evidence: `%s`.", strings.Join(o.EvidenceIDs, "`, `"))
			}
			fmt.Fprintln(&b)
		}
		if a.Derivation != nil {
			fmt.Fprintf(&b, "\nTerminal derivation: `%s` from `%s`.\n", a.Derivation.RuleID, strings.Join(a.Derivation.PremiseIDs, "`, `"))
		}
	}
	return b.String()
}

func ReadAssessment(path string) (reasoner.Document, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return reasoner.Document{}, err
	}
	var doc reasoner.Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return reasoner.Document{}, err
	}
	return doc, nil
}
