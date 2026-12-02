// Package explorer serves MulVAL attack graphs and their FRITKOT evidence
// manifests to the local graph explorer.
package explorer

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/model"
)

type Case struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Advisory   string `json:"advisory,omitempty"`
	Variant    string `json:"variant,omitempty"`
	Goal       string `json:"goal"`
	// Details is optional structured metadata written by the analysis
	// engine (revision, scope, workflow, job, requirement states).
	Details json.RawMessage `json:"details,omitempty"`
}

type Analysis struct {
	DOT           string             `json:"dot"`
	Manifest      json.RawMessage    `json:"manifest"`
	Goal          string             `json:"goal"`
	Case          Case               `json:"case"`
	Summary       string             `json:"summary,omitempty"`
	EvidenceFacts []evidence.Fact    `json:"evidence_facts"`
	Diagnostics   []model.Diagnostic `json:"diagnostics,omitempty"`
	dir           string
}

// Goals a case.json may declare when the DOT graph has no legacy A2 goal.
var caseMetadataGoals = map[string]bool{
	"unresolved": true, "no_candidates_in_supported_model": true,
	"context_supported": true, "context_blocked": true, "context_unresolved": true,
}

type Server struct {
	mu          sync.RWMutex
	analyses    map[string]Analysis
	cases       []Case
	webDir      string
	analysisDir string
	jobs        map[string]AnalysisJob
	runAnalysis analysisRunner
	directories map[string]string
	deleted     map[string]Analysis
}

func New(analysisDir, webDir string) (*Server, error) {
	if analysisDir == "" {
		return nil, fmt.Errorf("analysis directory is required")
	}
	absAnalysis, err := filepath.Abs(analysisDir)
	if err != nil {
		return nil, err
	}
	absWeb, err := filepath.Abs(webDir)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(absWeb, "index.html")); err != nil {
		return nil, fmt.Errorf("web build is unavailable at %s: %w", absWeb, err)
	}

	caseDirs := []string{absAnalysis}
	{
		if !analysisFilesExist(absAnalysis) {
			caseDirs = nil
		}
		entries, err := os.ReadDir(absAnalysis)
		if err != nil {
			return nil, fmt.Errorf("read analysis collection: %w", err)
		}
		for _, entry := range entries {
			if entry.IsDir() && analysisFilesExist(filepath.Join(absAnalysis, entry.Name())) {
				caseDirs = append(caseDirs, filepath.Join(absAnalysis, entry.Name()))
			}
		}
	}
	// An empty collection is valid (the UI offers New analysis), but a
	// half-written bundle is not silently ignored.
	if len(caseDirs) == 0 {
		if _, err := os.Stat(filepath.Join(absAnalysis, "AttackGraph.dot")); err == nil {
			return nil, fmt.Errorf("incomplete analysis in %s: AttackGraph.dot without manifest.json", absAnalysis)
		}
	}

	analyses := make(map[string]Analysis, len(caseDirs))
	directories := make(map[string]string, len(caseDirs))
	deleted := make(map[string]Analysis)
	cases := make([]Case, 0, len(caseDirs))
	for _, caseDir := range caseDirs {
		analysis, err := loadAnalysis(caseDir)
		if err != nil {
			return nil, err
		}
		directories[analysis.Case.ID] = caseDir
		if _, err := os.Stat(filepath.Join(caseDir, deletedMarker)); err == nil {
			deleted[analysis.Case.ID] = analysis
			continue
		} else if !os.IsNotExist(err) {
			return nil, err
		}
		analyses[analysis.Case.ID] = analysis
		cases = append(cases, analysis.Case)
	}
	sort.Slice(cases, func(i, j int) bool {
		if cases[i].Repository == cases[j].Repository {
			return cases[i].Variant < cases[j].Variant
		}
		return cases[i].Repository < cases[j].Repository
	})
	return &Server{analyses: analyses, cases: cases, webDir: absWeb, analysisDir: absAnalysis, jobs: make(map[string]AnalysisJob), runAnalysis: analyzeRepository, directories: directories, deleted: deleted}, nil
}

func analysisFilesExist(dir string) bool {
	for _, name := range []string{"AttackGraph.dot", "manifest.json"} {
		if info, err := os.Stat(filepath.Join(dir, name)); err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

var advisoryPattern = regexp.MustCompile(`GHSL-\d{4}-\d+`)

func loadAnalysis(dir string) (Analysis, error) {
	dot, err := os.ReadFile(filepath.Join(dir, "AttackGraph.dot"))
	if err != nil {
		return Analysis{}, fmt.Errorf("read %s/AttackGraph.dot: %w", dir, err)
	}
	manifest, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return Analysis{}, fmt.Errorf("read %s/manifest.json: %w", dir, err)
	}
	if !json.Valid(manifest) {
		return Analysis{}, fmt.Errorf("%s/manifest.json is not valid JSON", dir)
	}
	goal := "unknown"
	switch {
	case strings.Contains(string(dot), "a2_reachable_exists"):
		goal = "reachable"
	case strings.Contains(string(dot), "a2_blocked_exists"):
		goal = "blocked"
	case strings.Contains(string(dot), "a2_unresolved_exists"):
		goal = "unresolved"
	}
	var metadata struct {
		Facts []struct {
			ID        string                 `json:"fact_id"`
			Predicate string                 `json:"predicate"`
			Arguments []string               `json:"arguments"`
			Evidence  []evidence.EvidenceRef `json:"evidence"`
		} `json:"facts"`
	}
	if err := json.Unmarshal(manifest, &metadata); err != nil {
		return Analysis{}, fmt.Errorf("decode %s/manifest.json: %w", dir, err)
	}
	repository := filepath.Base(dir)
	for _, fact := range metadata.Facts {
		if fact.Predicate == "repository" && len(fact.Arguments) > 0 {
			repository = strings.TrimPrefix(fact.Arguments[0], "repo:")
			break
		}
	}
	advisory := advisoryPattern.FindString(string(manifest))
	caseInfo := Case{ID: filepath.Base(dir), Repository: repository, Advisory: advisory, Goal: goal}
	caseMetadataPath := filepath.Join(dir, "case.json")
	if raw, err := os.ReadFile(caseMetadataPath); err == nil {
		var caseMetadata struct {
			Variant    string `json:"variant"`
			Goal       string `json:"goal"`
			Repository string          `json:"repository"`
			Details    json.RawMessage `json:"details"`
		}
		if err := json.Unmarshal(raw, &caseMetadata); err != nil {
			return Analysis{}, fmt.Errorf("decode %s: %w", caseMetadataPath, err)
		}
		caseInfo.Variant = caseMetadata.Variant
		if len(caseMetadata.Details) > 0 && json.Valid(caseMetadata.Details) && string(caseMetadata.Details) != "null" {
			caseInfo.Details = caseMetadata.Details
		}
		if caseMetadata.Repository != "" && caseInfo.Repository == filepath.Base(dir) {
			caseInfo.Repository = caseMetadata.Repository
		}
		if goal == "unknown" && caseMetadataGoals[caseMetadata.Goal] {
			goal = caseMetadata.Goal
			caseInfo.Goal = goal
		}
	} else if !os.IsNotExist(err) {
		return Analysis{}, fmt.Errorf("read %s: %w", caseMetadataPath, err)
	}
	summary, _ := os.ReadFile(filepath.Join(dir, "assessment-summary.txt"))
	facts := make([]evidence.Fact, 0, len(metadata.Facts))
	var diagnostics []model.Diagnostic
	factPath := filepath.Join(dir, "model", "facts.json")
	if raw, err := os.ReadFile(factPath); err == nil {
		var doc evidence.Document
		if err := json.Unmarshal(raw, &doc); err != nil {
			return Analysis{}, fmt.Errorf("decode evidence facts: %w", err)
		}
		// The Go oracle's derived states/goals are not repository evidence.
		for _, fact := range doc.Facts {
			if fact.Derivation == nil {
				facts = append(facts, fact)
			}
		}
		diagnostics = doc.Diagnostics
	} else if os.IsNotExist(err) {
		for _, fact := range metadata.Facts {
			facts = append(facts, evidence.Fact{ID: fact.ID, Predicate: fact.Predicate, Arguments: fact.Arguments, Evidence: fact.Evidence})
		}
	} else {
		return Analysis{}, err
	}
	return Analysis{DOT: string(dot), Manifest: json.RawMessage(manifest), Goal: goal, Case: caseInfo, Summary: string(summary), EvidenceFacts: facts, Diagnostics: diagnostics, dir: dir}, nil
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /api/analysis", func(w http.ResponseWriter, r *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		// The requested ID is resolved only through the discovered case map; no
		// user-controlled path is opened here.
		caseID := r.URL.Query().Get("case")
		if caseID == "" {
			if len(s.cases) == 0 {
				http.Error(w, "no active analyses", http.StatusNotFound)
				return
			}
			caseID = s.cases[0].ID
		}
		analysis, ok := s.analyses[caseID]
		if !ok {
			http.Error(w, "unknown analyzed case", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(analysis); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("GET /api/cases", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if err := json.NewEncoder(w).Encode(struct {
			Cases []Case `json:"cases"`
		}{Cases: s.cases}); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
		}
	})
	mux.HandleFunc("POST /api/analyses", s.startAnalysis)
	mux.HandleFunc("GET /api/analyses/{id}", s.analysisJob)
	mux.HandleFunc("DELETE /api/analyses/{id}", s.deleteAnalysis)
	mux.HandleFunc("POST /api/analyses/{id}/restore", s.restoreAnalysis)
	mux.HandleFunc("GET /api/analyses/{id}/workflows", s.workflows)
	mux.HandleFunc("POST /api/analyses/{id}/variants", s.createVariant)
	mux.HandleFunc("POST /api/analyses/{id}/configuration", s.generateConfiguration)
	mux.HandleFunc("GET /api/deleted", func(w http.ResponseWriter, _ *http.Request) {
		s.mu.RLock()
		defer s.mu.RUnlock()
		cases := make([]Case, 0, len(s.deleted))
		for _, analysis := range s.deleted {
			cases = append(cases, analysis.Case)
		}
		sort.Slice(cases, func(i, j int) bool { return cases[i].ID < cases[j].ID })
		writeJSON(w, http.StatusOK, map[string]any{"cases": cases})
	})

	files := http.FileServer(http.Dir(s.webDir))
	mux.HandleFunc("GET /", func(w http.ResponseWriter, r *http.Request) {
		candidate := filepath.Join(s.webDir, filepath.Clean(r.URL.Path))
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			files.ServeHTTP(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(s.webDir, "index.html"))
	})
	return mux
}
