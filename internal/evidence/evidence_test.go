package evidence

import "testing"

func TestGoalRequiresDerivation(t *testing.T) {
	if _, err := New(Goal, "privileged_artifact_execution", []string{"a"}, "established", []EvidenceRef{{Kind: "assumption", Detail: "test"}}, nil); err == nil {
		t.Fatal("goal without derivation was accepted")
	}
}

func TestFactIDIsStable(t *testing.T) {
	ref := []EvidenceRef{{Kind: "assumption", ProfileID: "p", Detail: "test"}}
	a := MustNew(Primitive, "workflow", []string{"r", "w"}, "established", ref, nil)
	b := MustNew(Primitive, "workflow", []string{"r", "w"}, "established", ref, nil)
	if a.ID != b.ID {
		t.Fatalf("fact IDs differ: %s != %s", a.ID, b.ID)
	}
}
