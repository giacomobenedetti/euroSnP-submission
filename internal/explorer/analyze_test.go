package explorer

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func analysisTestServer(t *testing.T) *Server {
	t.Helper()
	dir, web := t.TempDir(), t.TempDir()
	mustWrite(t, filepath.Join(dir, "AttackGraph.dot"), "digraph G {}")
	mustWrite(t, filepath.Join(dir, "manifest.json"), `{"facts":[]}`)
	mustWrite(t, filepath.Join(web, "index.html"), "ok")
	s, err := New(dir, web)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAnalysisRejectsUntrustedAndInvalidRequests(t *testing.T) {
	s := analysisTestServer(t)
	for _, tc := range []struct {
		host, origin, content, body string
		status                      int
	}{
		{"evil.test", "", "application/json", `{}`, 403},
		{"localhost", "https://evil.test", "application/json", `{}`, 403},
		{"localhost", "", "text/plain", `{}`, 415},
		{"localhost", "", "application/json", `{"root":"relative","repository":"a/b"}`, 400},
		{"localhost", "", "application/json", `{"unknown":1}`, 400},
		{"localhost", "", "application/json", `{} {}`, 400},
		{"localhost", "", "application/json", `{"remote":"http://127.0.0.1/repo"}`, 400},
		{"localhost", "", "application/json", `{"remote":"owner/repo","root":"/tmp/repo"}`, 400},
		{"localhost", "", "application/json", `{"remote":"owner/repo","analysis_scope":"yesterday"}`, 400},
	} {
		r := httptest.NewRequest("POST", "/api/analyses", strings.NewReader(tc.body))
		r.Host = tc.host
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Content-Type", tc.content)
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("request %+v returned %d: %s", tc, w.Code, w.Body.String())
		}
	}
}

func TestAsyncAnalysisPublishesCaseAndReloads(t *testing.T) {
	s := analysisTestServer(t)
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".github/workflows"), 0755); err != nil {
		t.Fatal(err)
	}
	started, release := make(chan struct{}), make(chan struct{})
	s.runAnalysis = func(_ context.Context, input AnalysisRequest, dir string) ([]Analysis, error) {
		close(started)
		<-release
		if input.Repository != "test/repository" {
			return nil, errors.New("wrong input")
		}
		mustWrite(t, filepath.Join(dir, "AttackGraph.dot"), "digraph G {}")
		mustWrite(t, filepath.Join(dir, "manifest.json"), `{"facts":[{"predicate":"repository","arguments":["repo:test/repository"]}]}`)
		mustWrite(t, filepath.Join(dir, "case.json"), `{"goal":"unresolved"}`)
		analysis, err := loadAnalysis(dir)
		return []Analysis{analysis}, err
	}
	body, _ := json.Marshal(AnalysisRequest{Root: root, Repository: "test/repository"})
	post := func() *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", "/api/analyses", strings.NewReader(string(body)))
		r.Host = "localhost"
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		return w
	}
	w := post()
	if w.Code != 202 {
		t.Fatal(w.Body.String())
	}
	var job AnalysisJob
	if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
		t.Fatal(err)
	}
	<-started
	if duplicate := post(); duplicate.Code != 409 {
		t.Fatalf("concurrent analysis returned %d", duplicate.Code)
	}
	close(release)
	for attempts := 0; attempts < 100; attempts++ {
		r := httptest.NewRequest(http.MethodGet, "/api/analyses/"+job.ID, nil)
		w = httptest.NewRecorder()
		s.Handler().ServeHTTP(w, r)
		if err := json.Unmarshal(w.Body.Bytes(), &job); err != nil {
			t.Fatal(err)
		}
		if job.Status == "completed" {
			break
		}
		time.Sleep(time.Millisecond * 5)
	}
	if job.Status != "completed" || job.CaseID == "" {
		t.Fatalf("job: %+v", job)
	}
	r := httptest.NewRequest("GET", "/api/analysis?case="+job.CaseID, nil)
	w = httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "test/repository") {
		t.Fatal(w.Body.String())
	}
	reloaded, err := New(s.analysisDir, s.webDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.cases) != 2 {
		t.Fatalf("new case lost after restart: %+v", reloaded.cases)
	}
}

func TestFailedAnalysisNotPublished(t *testing.T) {
	s := analysisTestServer(t)
	root := t.TempDir()
	_ = os.MkdirAll(filepath.Join(root, ".github/workflows"), 0755)
	s.runAnalysis = func(context.Context, AnalysisRequest, string) ([]Analysis, error) {
		return nil, errors.New("Docker unavailable")
	}
	body, _ := json.Marshal(AnalysisRequest{Root: root, Repository: "test/repo"})
	r := httptest.NewRequest("POST", "/api/analyses", strings.NewReader(string(body)))
	r.Host = "localhost"
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.Handler().ServeHTTP(w, r)
	var job AnalysisJob
	_ = json.Unmarshal(w.Body.Bytes(), &job)
	for attempts := 0; attempts < 100; attempts++ {
		s.mu.RLock()
		job = s.jobs[job.ID]
		s.mu.RUnlock()
		if job.Status == "failed" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if job.Error != "Docker unavailable" || len(s.cases) != 1 {
		t.Fatalf("failure misclassified: %+v", job)
	}
}
