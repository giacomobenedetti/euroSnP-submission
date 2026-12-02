package explorer

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func mutateCase(s *Server, method, path string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Host = "localhost"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	return w
}

func TestDeleteRestoreAndEmptyCollection(t *testing.T) {
	s := analysisTestServer(t)
	id := s.cases[0].ID
	mustWrite(t, filepath.Join(s.analysisDir, "keep.txt"), "preserved")
	response := mutateCase(s, "DELETE", "/api/analyses/"+id)
	if response.Code != 200 {
		t.Fatal(response.Body.String())
	}
	if len(s.cases) != 0 || len(s.analyses) != 0 || len(s.deleted) != 1 {
		t.Fatal("case not hidden")
	}
	if data, err := os.ReadFile(filepath.Join(s.analysisDir, "keep.txt")); err != nil || string(data) != "preserved" {
		t.Fatal("saved files changed")
	}
	r := httptest.NewRequest("GET", "/api/analysis", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 404 {
		t.Fatalf("empty collection status %d", w.Code)
	}
	reloaded, err := New(s.analysisDir, s.webDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.cases) != 0 || len(reloaded.deleted) != 1 {
		t.Fatal("deletion not persistent")
	}
	r = httptest.NewRequest("GET", "/api/deleted", nil)
	w = httptest.NewRecorder()
	reloaded.Handler().ServeHTTP(w, r)
	var listing struct {
		Cases []Case `json:"cases"`
	}
	if err = json.Unmarshal(w.Body.Bytes(), &listing); err != nil || len(listing.Cases) != 1 {
		t.Fatal("deleted case unavailable for recovery")
	}
	response = mutateCase(reloaded, "POST", "/api/analyses/"+id+"/restore")
	if response.Code != 200 || len(reloaded.cases) != 1 {
		t.Fatalf("restore failed: %s", response.Body.String())
	}
	if _, err = os.Stat(filepath.Join(s.analysisDir, deletedMarker)); !os.IsNotExist(err) {
		t.Fatal("marker remains")
	}
	again, err := New(s.analysisDir, s.webDir)
	if err != nil || len(again.cases) != 1 {
		t.Fatal("restore not persistent")
	}
}

func TestDeleteOnlyRegisteredIDsAndSameOrigin(t *testing.T) {
	s := analysisTestServer(t)
	r := httptest.NewRequest("DELETE", "/api/analyses/missing", nil)
	r.Host = "localhost"
	r.Header.Set("Content-Type", "application/json")
	r.SetPathValue("id", "../../outside")
	w := httptest.NewRecorder()
	s.deleteAnalysis(w, r)
	if w.Code != 404 {
		t.Fatalf("unknown ID status %d", w.Code)
	}
	r = httptest.NewRequest("DELETE", "/api/analyses/"+s.cases[0].ID, nil)
	r.Host = "localhost"
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Origin", "https://evil.test")
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 403 || len(s.cases) != 1 {
		t.Fatal("cross-origin deletion accepted")
	}
}

func TestEvidenceAvailableWithoutProof(t *testing.T) {
	dir, web := t.TempDir(), t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "model"), 0755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "AttackGraph.dot"), "digraph G {}")
	mustWrite(t, filepath.Join(dir, "manifest.json"), `{"facts":[]}`)
	mustWrite(t, filepath.Join(dir, "case.json"), `{"goal":"no_candidates_in_supported_model"}`)
	mustWrite(t, filepath.Join(dir, "model/facts.json"), `{"facts":[{"id":"observed","layer":"primitive","predicate":"workflow","arguments":["repo:test","workflow:ci"],"evidence":[{"kind":"source","detail":"workflow definition","source":{"file":".github/workflows/ci.yml","start_line":1}}]},{"id":"profile","layer":"assumption","predicate":"attacker_profile","arguments":[],"evidence":[]},{"id":"oracle-goal","layer":"goal","predicate":"a2_reachable_exists","arguments":[],"derivation":{"rule_id":"oracle","premise_ids":["observed"]}}],"diagnostics":[{"code":"unsupported","severity":"warning","detail":"unsupported operation"}]}`)
	mustWrite(t, filepath.Join(web, "index.html"), "ok")
	s, err := New(dir, web)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "/api/analysis", nil)
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var a Analysis
	if err = json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatal(err)
	}
	if a.Goal != "no_candidates_in_supported_model" || len(a.EvidenceFacts) != 2 || len(a.Diagnostics) != 1 {
		t.Fatalf("missing evidence: %+v", a)
	}
	if a.EvidenceFacts[0].Evidence[0].Source.File != ".github/workflows/ci.yml" {
		t.Fatal("source provenance lost")
	}
}
