package explorer

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	workflowfrontend "github.com/fritkot/fritkot-v2/internal/frontend/workflow"
	"github.com/fritkot/fritkot-v2/internal/mulval"
	"github.com/fritkot/fritkot-v2/internal/reasoner"
	"github.com/fritkot/fritkot-v2/internal/report"
)

const uiMulvalImage = "sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d"

type AnalysisRequest struct {
	Root         string `json:"root"`
	Remote       string `json:"remote,omitempty"`
	Repository   string `json:"repository"`
	Revision     string `json:"revision"`
	// AnalysisScope is "prospective" (default) or "historical"; historical
	// analysis never treats current platform settings as historical premises.
	AnalysisScope string `json:"analysis_scope,omitempty"`
	variantLabel  string
}
type AnalysisJob struct {
	ID      string   `json:"id"`
	Status  string   `json:"status"`
	CaseID  string   `json:"case_id,omitempty"`
	CaseIDs []string `json:"case_ids,omitempty"`
	Error   string   `json:"error,omitempty"`
}

// An analysis run may publish several cases (one per CodeQL flow). Each
// returned Analysis records its own directory; an empty one means the job dir.
type analysisRunner func(context.Context, AnalysisRequest, string) ([]Analysis, error)

// CodeQL database creation alone can take minutes on larger repositories.
const analysisTimeout = 30 * time.Minute

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (s *Server) startAnalysis(w http.ResponseWriter, r *http.Request) {
	if !allowMutation(w, r) {
		return
	}
	var input AnalysisRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		http.Error(w, "invalid analysis request", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "one JSON object required", http.StatusBadRequest)
		return
	}
	input.Root = strings.TrimSpace(input.Root)
	input.Repository = strings.TrimSpace(input.Repository)
	input.Remote = strings.TrimSpace(input.Remote)
	input.Revision = strings.TrimSpace(input.Revision)
	if input.AnalysisScope != "" && input.AnalysisScope != "prospective" && input.AnalysisScope != "historical" {
		http.Error(w, "analysis_scope must be prospective or historical", http.StatusBadRequest)
		return
	}
	if input.Remote != "" {
		repository, err := githubRepository(input.Remote)
		if err != nil || input.Root != "" || len(input.Revision) > 256 || strings.ContainsAny(input.Revision, "\r\n") {
			http.Error(w, "provide a public GitHub owner/repository or HTTPS repository URL, without a local path", http.StatusBadRequest)
			return
		}
		input.Repository = repository
	} else if !filepath.IsAbs(input.Root) || input.Repository == "" || len(input.Repository) > 200 || strings.ContainsAny(input.Repository, "\r\n") {
		http.Error(w, "absolute local repository path and repository identity are required", http.StatusBadRequest)
		return
	}
	if input.Remote == "" {
		if info, err := os.Stat(filepath.Join(input.Root, ".github", "workflows")); err != nil || !info.IsDir() {
			http.Error(w, "repository has no .github/workflows directory", http.StatusBadRequest)
			return
		}
	}
	s.launchAnalysis(w, input, nil)
}

func (s *Server) launchAnalysis(w http.ResponseWriter, input AnalysisRequest, prepare func(*AnalysisRequest, string) error) {
	s.mu.Lock()
	for _, job := range s.jobs {
		if job.Status == "running" {
			s.mu.Unlock()
			http.Error(w, "an analysis is already running", http.StatusConflict)
			return
		}
	}
	// Unique directories preserve existing cases and all experimental artifacts.
	dir, err := os.MkdirTemp(s.analysisDir, "analysis-")
	if err != nil {
		s.mu.Unlock()
		http.Error(w, "cannot create analysis output", http.StatusInternalServerError)
		return
	}
	id := filepath.Base(dir)
	if prepare != nil {
		if err := prepare(&input, dir); err != nil {
			s.mu.Unlock()
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
	}
	job := AnalysisJob{ID: id, Status: "running"}
	s.jobs[id] = job
	s.mu.Unlock()
	go func() {
		job := AnalysisJob{ID: id, Status: "running"}
		ctx, cancel := context.WithTimeout(context.Background(), analysisTimeout)
		defer cancel()
		analyses, err := s.runAnalysis(ctx, input, dir)
		if err == nil && len(analyses) == 0 {
			err = fmt.Errorf("analysis produced no case")
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if err != nil {
			job.Status = "failed"
			job.Error = err.Error()
		} else {
			job.Status = "completed"
			job.CaseID = analyses[0].Case.ID
			for _, analysis := range analyses {
				caseDir := analysis.dir
				if caseDir == "" {
					caseDir = dir
				}
				job.CaseIDs = append(job.CaseIDs, analysis.Case.ID)
				s.analyses[analysis.Case.ID] = analysis
				s.directories[analysis.Case.ID] = caseDir
				s.cases = append(s.cases, analysis.Case)
			}
		}
		s.jobs[id] = job
	}()
	writeJSON(w, http.StatusAccepted, job)
}

func (s *Server) analysisJob(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	job, ok := s.jobs[r.PathValue("id")]
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown analysis job", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, job)
}

// analyzeRepository is the explorer's analysis engine: the CodeQL + GitHub
// platform-context pipeline (prototypes/platform-context).
func analyzeRepository(ctx context.Context, input AnalysisRequest, dir string) ([]Analysis, error) {
	input, variant, err := snapshotRepository(ctx, input, dir)
	if err != nil {
		return nil, err
	}
	return runPlatformContext(ctx, input, variant, dir)
}

// snapshotRepository resolves the input and retains an immutable copy of its
// workflow files under dir/repository.
func snapshotRepository(ctx context.Context, input AnalysisRequest, dir string) (AnalysisRequest, string, error) {
	variant := "Local working tree · " + filepath.Base(dir)
	if input.Remote != "" {
		var err error
		input, err = downloadGitHubWorkflows(ctx, input, dir)
		if err != nil {
			return input, "", err
		}
		variant = "Remote · " + input.Revision[:12] + " · " + filepath.Base(dir)
	}
	// Only a read-only rev-parse; no checkout, fetch, hooks or workflow execution.
	if input.Revision == "" {
		cmd := exec.CommandContext(ctx, "git", "-C", input.Root, "rev-parse", "HEAD")
		if revision, err := cmd.Output(); err == nil {
			input.Revision = strings.TrimSpace(string(revision))
		}
	}
	// Analyze a retained copy, not a mutable working tree. Remote acquisitions
	// already use this directory; local inputs are snapshotted before extraction.
	snapshotRoot := filepath.Join(dir, "repository")
	if filepath.Clean(input.Root) != filepath.Clean(snapshotRoot) {
		files, err := readWorkflowFiles(input.Root)
		if err != nil {
			return input, "", err
		}
		if err := writeWorkflowFiles(snapshotRoot, files); err != nil {
			return input, "", err
		}
		input.Root = snapshotRoot
	}
	if input.variantLabel != "" {
		variant = "What-if · " + input.variantLabel + " · " + filepath.Base(dir)
	}
	return input, variant, nil
}

// analyzeRepositoryLegacy is the original Go extractor + A2 MulVAL pipeline.
// It is no longer wired to the explorer but is kept for comparison runs.
func analyzeRepositoryLegacy(ctx context.Context, input AnalysisRequest, dir string) ([]Analysis, error) {
	input, variant, err := snapshotRepository(ctx, input, dir)
	if err != nil {
		return nil, err
	}
	analysis, err := analyzeLegacySnapshot(ctx, input, variant, dir)
	if err != nil {
		return nil, err
	}
	return []Analysis{analysis}, nil
}

func analyzeLegacySnapshot(ctx context.Context, input AnalysisRequest, variant, dir string) (Analysis, error) {
	loaded, err := workflowfrontend.Load(input.Root, input.Repository, input.Revision)
	if err != nil {
		return Analysis{}, err
	}
	if input.variantLabel != "" {
		loaded.Document.Repository.Source.Kind = "synthetic_workflow_variant"
	} else if input.Remote == "" {
		loaded.Document.Repository.Source.Kind = "local_working_tree_snapshot"
	}
	assessment, err := reasoner.Run(loaded.Store, loaded.InputDigest)
	if err != nil {
		return Analysis{}, err
	}
	if err = reasoner.ValidateDerivations(loaded.Store); err != nil {
		return Analysis{}, err
	}
	modelDir := filepath.Join(dir, "model")
	if err = report.Write(modelDir, loaded.Document, loaded.Store, assessment); err != nil {
		return Analysis{}, err
	}
	var dot []byte
	goal := ""
	for _, query := range []string{"reachable", "blocked"} {
		target := filepath.Join(dir, query)
		runErr := mulval.RunDocker(ctx, uiMulvalImage, filepath.Join(modelDir, "mulval", "input-"+query+".P"), target)
		graph, readErr := os.ReadFile(filepath.Join(target, "AttackGraph.dot"))
		if runErr != nil {
			log, _ := os.ReadFile(filepath.Join(target, "mulval.log"))
			// Only the engine's explicit no-path result is inconclusive; infrastructure
			// failures must never turn into a negative assessment.
			if ctx.Err() != nil || !strings.Contains(string(log), "No attack paths found") {
				return Analysis{}, fmt.Errorf("%s query failed: %w", query, runErr)
			}
		} else if readErr != nil || len(graph) == 0 {
			return Analysis{}, fmt.Errorf("%s query returned no graph", query)
		}
		if runErr == nil && goal == "" {
			dot = graph
			goal = query
		}
	}
	if goal == "" {
		goal = "unresolved"
		if len(assessment.Assessments) == 0 {
			goal = "no_candidates_in_supported_model"
		}
		// No fabricated attack graph or logical negation for an absent MulVal proof.
		dot = []byte("digraph G {}\n")
	}
	manifest, err := os.ReadFile(filepath.Join(modelDir, "mulval", "manifest.json"))
	if err != nil {
		return Analysis{}, err
	}
	metadata, _ := json.Marshal(map[string]string{"variant": variant, "goal": goal})
	for name, data := range map[string][]byte{"AttackGraph.dot": dot, "manifest.json": manifest, "case.json": metadata, "assessment-summary.txt": []byte(report.Explain(assessment))} {
		if err = os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
			return Analysis{}, err
		}
	}
	return loadAnalysis(dir)
}
