package mulval

import (
	"strings"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/evidence"
)

func TestFactsExcludeNativeDerivations(t *testing.T) {
	s := evidence.NewStore()
	s.Add(evidence.MustNew(evidence.Primitive, "repository", []string{"repo:o/r"}, "established", []evidence.EvidenceRef{{Kind: "assumption", Detail: "test"}}, nil))
	s.Add(evidence.MustNew(evidence.Semantic, "artifact_provenance", []string{"a", "p", "j"}, "established", []evidence.EvidenceRef{{Kind: "derived", Detail: "test"}}, &evidence.Derivation{RuleID: "test", PremiseIDs: []string{}}))
	data, manifest, err := Facts(s)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "repository('mv_") {
		t.Fatal("missing primitive fact")
	}
	if strings.Contains(string(data), "artifact_provenance(") {
		t.Fatal("native derivation leaked across the MulVAL boundary")
	}
	if len(manifest.Facts) != 1 {
		t.Fatalf("manifest facts = %d, want 1", len(manifest.Facts))
	}
}

func TestPrologEscaping(t *testing.T) {
	s := evidence.NewStore()
	s.Add(evidence.MustNew(evidence.Primitive, "repository", []string{"repo:o'reilly/r"}, "established", []evidence.EvidenceRef{{Kind: "assumption", Detail: "test"}}, nil))
	data, _, err := Facts(s)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "o'reilly") {
		t.Fatalf("raw untrusted atom leaked into Prolog: %s", data)
	}
	_, manifest, err := Facts(s)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, original := range manifest.Symbols {
		if original == "repo:o'reilly/r" {
			found = true
		}
	}
	if !found {
		t.Fatal("symbol manifest lost original value")
	}
}

func TestRulesSupportForkPullRequestReviewOrigin(t *testing.T) {
	rules := string(Rules())
	if !strings.Contains(rules, "event_source(P,'fork_pull_request_review')") || !strings.Contains(rules, "R_A2_ORIGIN_REVIEW") {
		t.Fatal("missing pull_request_review origin rule")
	}
}
