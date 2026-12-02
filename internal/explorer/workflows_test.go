package explorer

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fritkot/fritkot-v2/internal/ids"
	"github.com/fritkot/fritkot-v2/internal/model"
)

const baselineYAML = "name: CI\non: push\njobs: {}\n"

func TestLockedHistoricalWorkflowReferences(t *testing.T) {
	s := analysisTestServer(t)
	dir := s.analysisDir
	root := filepath.Join(dir, "repository")
	if err := writeWorkflowFiles(root, []WorkflowFile{{Path: ".github/workflows/ci.yml", Content: baselineYAML}}); err != nil {
		t.Fatal(err)
	}
	lock := map[string]any{"revision": strings.Repeat("a", 40), "model_kind": "hand_authored_historical_reconstruction", "files": map[string]string{".github/workflows/ci.yml": ids.Digest([]byte(baselineYAML))}}
	raw, _ := json.Marshal(lock)
	mustWrite(t, filepath.Join(dir, "workflow-lock.json"), string(raw))
	snapshot := workflowSnapshot(dir)
	if !snapshot.Verified || !snapshot.ReferenceOnly || snapshot.InputDigest != "" || len(snapshot.Files) != 1 {
		t.Fatalf("bad historical reference: %+v", snapshot)
	}
	w := postVariant(s, s.cases[0].ID, variantRequest{Label: "must not run", Files: map[string]string{".github/workflows/ci.yml": baselineYAML + "# edit\n"}})
	if w.Code != 409 || len(s.jobs) != 0 {
		t.Fatal("historical reference accepted as an extracted baseline")
	}
	mustWrite(t, filepath.Join(root, ".github/workflows/ci.yml"), baselineYAML+"# changed\n")
	snapshot = workflowSnapshot(dir)
	if snapshot.Verified || len(snapshot.Files) != 0 {
		t.Fatal("changed historical source exposed as verified")
	}
}

func setupWorkflowSnapshot(t *testing.T, dir, root string) string {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(root, ".github/workflows"), 0755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(root, ".github/workflows/ci.yml"), baselineYAML)
	mustWrite(t, filepath.Join(root, ".github/workflows/other.yaml"), "name: Other\non: push\njobs: {}\n")
	files, err := readWorkflowFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	doc := model.Document{InputDigest: workflowDigest(files), Repository: model.Repository{Root: root, Source: model.SourceRevision{Revision: strings.Repeat("a", 40)}}}
	raw, _ := json.Marshal(doc)
	if err = os.MkdirAll(filepath.Join(dir, "model"), 0755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, filepath.Join(dir, "model/model.json"), string(raw))
	return doc.InputDigest
}

func TestWorkflowSourceVerifiedAndChangedBytesWithheld(t *testing.T) {
	for _, local := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy_local_%v", local), func(t *testing.T) {
			dir := t.TempDir()
			root := filepath.Join(dir, "repository")
			if local {
				root = t.TempDir()
			}
			digest := setupWorkflowSnapshot(t, dir, root)
			snapshot := workflowSnapshot(dir)
			if !snapshot.Verified || snapshot.InputDigest != digest || len(snapshot.Files) != 2 || snapshot.Files[0].Content != baselineYAML {
				t.Fatalf("bad snapshot %+v", snapshot)
			}
			mustWrite(t, filepath.Join(root, ".github/workflows/ci.yml"), baselineYAML+"# changed\n")
			snapshot = workflowSnapshot(dir)
			if snapshot.Verified || len(snapshot.Files) != 0 {
				t.Fatal("changed bytes presented as analyzed input")
			}
		})
	}
}

func TestOldBundleWithoutSourceIsExplicit(t *testing.T) {
	snapshot := workflowSnapshot(t.TempDir())
	if snapshot.Verified || len(snapshot.Files) != 0 || !strings.Contains(snapshot.Message, "Re-analyze") {
		t.Fatalf("missing source not explained: %+v", snapshot)
	}
}

func TestWorkflowSnapshotRejectsSymlinks(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, ".github/workflows")
	_ = os.MkdirAll(dir, 0755)
	target := filepath.Join(root, "target")
	mustWrite(t, target, baselineYAML)
	if err := os.Symlink(target, filepath.Join(dir, "linked.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := readWorkflowFiles(root); err == nil {
		t.Fatal("symlink accepted")
	}
}

func postVariant(s *Server, id string, body any) *httptest.ResponseRecorder {
	raw, _ := json.Marshal(body)
	request := httptest.NewRequest("POST", "/api/analyses/"+id+"/variants", strings.NewReader(string(raw)))
	request.Host = "localhost"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	s.Handler().ServeHTTP(response, request)
	return response
}

func TestVariantRejectsBadPathsSyntaxAndStaleBaseline(t *testing.T) {
	s := analysisTestServer(t)
	id := s.cases[0].ID
	digest := setupWorkflowSnapshot(t, s.analysisDir, filepath.Join(s.analysisDir, "repository"))
	for _, tc := range []struct {
		name, digest string
		files        map[string]string
		status       int
	}{
		{"stale", "wrong", map[string]string{".github/workflows/ci.yml": baselineYAML + "# changed\n"}, 409},
		{"outside", digest, map[string]string{"../../outside.yml": baselineYAML}, 400},
		{"syntax", digest, map[string]string{".github/workflows/ci.yml": "jobs: [broken"}, 400},
		{"multiple_documents", digest, map[string]string{".github/workflows/ci.yml": baselineYAML + "---\n" + baselineYAML}, 400},
		{"no_change", digest, map[string]string{".github/workflows/ci.yml": baselineYAML}, 400},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := postVariant(s, id, variantRequest{Label: "test", BaselineDigest: tc.digest, Files: tc.files})
			if response.Code != tc.status {
				t.Fatalf("%d: %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestVariantCopiesInputsPreservesParentAndRecordsChanges(t *testing.T) {
	s := analysisTestServer(t)
	id := s.cases[0].ID
	root := filepath.Join(s.analysisDir, "repository")
	digest := setupWorkflowSnapshot(t, s.analysisDir, root)
	received := make(chan AnalysisRequest, 1)
	s.runAnalysis = func(_ context.Context, input AnalysisRequest, dir string) ([]Analysis, error) {
		received <- input
		mustWrite(t, filepath.Join(dir, "AttackGraph.dot"), "digraph G {}")
		mustWrite(t, filepath.Join(dir, "manifest.json"), `{"facts":[]}`)
		analysis, err := loadAnalysis(dir)
		return []Analysis{analysis}, err
	}
	updated := strings.Replace(baselineYAML, "name: CI", "name: What-if", 1)
	response := postVariant(s, id, variantRequest{Label: "rename workflow", BaselineDigest: digest, Files: map[string]string{".github/workflows/ci.yml": updated}})
	if response.Code != 202 {
		t.Fatal(response.Body.String())
	}
	var input AnalysisRequest
	select {
	case input = <-received:
	case <-time.After(2 * time.Second):
		t.Fatal("variant never queued")
	}
	if input.Root == root || input.variantLabel != "rename workflow" || !strings.HasPrefix(input.Revision, "synthetic-what-if-from:") {
		t.Fatalf("invalid variant identity %+v", input)
	}
	copied, err := readWorkflowFiles(input.Root)
	if err != nil || len(copied) != 2 || copied[0].Content != updated {
		t.Fatalf("copy failed %+v %v", copied, err)
	}
	unchanged, _ := os.ReadFile(filepath.Join(root, ".github/workflows/ci.yml"))
	if string(unchanged) != baselineYAML {
		t.Fatal("original YAML overwritten")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(input.Root), "variant.json"))
	if err != nil {
		t.Fatal(err)
	}
	var provenance struct {
		Parent  string `json:"parent_case_id"`
		Changes []any  `json:"changes"`
	}
	if err = json.Unmarshal(raw, &provenance); err != nil || provenance.Parent != id || len(provenance.Changes) != 1 {
		t.Fatalf("missing lineage: %s", raw)
	}
	// Let the worker finish before temporary directories are cleaned up.
	for i := 0; i < 100; i++ {
		s.mu.RLock()
		running := false
		for _, job := range s.jobs {
			running = running || job.Status == "running"
		}
		s.mu.RUnlock()
		if !running {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("variant job did not complete")
}
