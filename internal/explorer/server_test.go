package explorer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServesAnalysisBundle(t *testing.T) {
	analysisDir := t.TempDir()
	webDir := t.TempDir()
	mustWrite(t, filepath.Join(analysisDir, "AttackGraph.dot"), "digraph G { 1 [label=\"a2_reachable_exists\"]; }")
	mustWrite(t, filepath.Join(analysisDir, "manifest.json"), `{"schema_version":"test","symbols":{},"facts":[]}`)
	mustWrite(t, filepath.Join(webDir, "index.html"), "<html>explorer</html>")

	server, err := New(analysisDir, webDir)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/analysis", nil)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	var got Analysis
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Goal != "reachable" || got.DOT == "" || len(got.Manifest) == 0 {
		t.Fatalf("unexpected analysis: %+v", got)
	}
}

func TestRejectsMissingManifest(t *testing.T) {
	analysisDir := t.TempDir()
	webDir := t.TempDir()
	mustWrite(t, filepath.Join(analysisDir, "AttackGraph.dot"), "digraph G {}")
	mustWrite(t, filepath.Join(webDir, "index.html"), "ok")
	if _, err := New(analysisDir, webDir); err == nil {
		t.Fatal("expected missing manifest error")
	}
}

func TestRecognizesUnresolvedAnalysis(t *testing.T) {
	analysisDir := t.TempDir()
	webDir := t.TempDir()
	mustWrite(t, filepath.Join(analysisDir, "AttackGraph.dot"), "digraph G { 1 [label=\"a2_unresolved_exists\"]; }")
	mustWrite(t, filepath.Join(analysisDir, "manifest.json"), `{"facts":[{"predicate":"repository","arguments":["repo:angular/angular"],"evidence":[]}]}`)
	mustWrite(t, filepath.Join(webDir, "index.html"), "ok")

	server, err := New(analysisDir, webDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := server.cases[0]; got.Goal != "unresolved" || got.Repository != "angular/angular" {
		t.Fatalf("unexpected unresolved case: %+v", got)
	}
}

func TestLoadsOptionalCaseVariant(t *testing.T) {
	analysisDir := t.TempDir()
	webDir := t.TempDir()
	mustWrite(t, filepath.Join(analysisDir, "AttackGraph.dot"), "digraph G { 1 [label=\"a2_unresolved_exists\"]; }")
	mustWrite(t, filepath.Join(analysisDir, "manifest.json"), `{"facts":[]}`)
	mustWrite(t, filepath.Join(analysisDir, "case.json"), `{"variant":"fixed revision"}`)
	mustWrite(t, filepath.Join(webDir, "index.html"), "ok")

	server, err := New(analysisDir, webDir)
	if err != nil {
		t.Fatal(err)
	}
	if got := server.cases[0].Variant; got != "fixed revision" {
		t.Fatalf("variant = %q", got)
	}
}

func TestServesAnalysisCollection(t *testing.T) {
	collectionDir := t.TempDir()
	webDir := t.TempDir()
	mustWrite(t, filepath.Join(webDir, "index.html"), "<html>explorer</html>")
	for _, fixture := range []struct {
		id, repository, advisory string
	}{
		{"case-b", "repo:z/example", "GHSL-2026-2"},
		{"case-a", "repo:a/example", "GHSL-2024-1"},
	} {
		dir := filepath.Join(collectionDir, fixture.id)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		mustWrite(t, filepath.Join(dir, "AttackGraph.dot"), "digraph G { 1 [label=\"a2_reachable_exists\"]; }")
		mustWrite(t, filepath.Join(dir, "manifest.json"), fmt.Sprintf(`{"facts":[{"predicate":"repository","arguments":[%q],"evidence":[{"producer_id":%q}]}]}`, fixture.repository, fixture.advisory))
	}

	server, err := New(collectionDir, webDir)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/cases", nil)
	rec := httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var listing struct {
		Cases []Case `json:"cases"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listing); err != nil {
		t.Fatal(err)
	}
	if len(listing.Cases) != 2 || listing.Cases[0].ID != "case-a" || listing.Cases[1].Advisory != "GHSL-2026-2" {
		t.Fatalf("unexpected cases: %+v", listing.Cases)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/analysis?case=case-b", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	var analysis Analysis
	if err := json.Unmarshal(rec.Body.Bytes(), &analysis); err != nil {
		t.Fatal(err)
	}
	if analysis.Case.Repository != "z/example" {
		t.Fatalf("unexpected selected case: %+v", analysis.Case)
	}

	req = httptest.NewRequest(http.MethodGet, "/api/analysis?case=../case-a", nil)
	rec = httptest.NewRecorder()
	server.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown case status = %d", rec.Code)
	}
}

func mustWrite(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(contents), 0o644); err != nil {
		t.Fatal(err)
	}
}
