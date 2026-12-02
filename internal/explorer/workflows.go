package explorer

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/fritkot/fritkot-v2/internal/ids"
	"github.com/fritkot/fritkot-v2/internal/model"
	"gopkg.in/yaml.v3"
)

type WorkflowFile struct {
	Path    string `json:"path"`
	Content string `json:"content"`
	SHA256  string `json:"sha256"`
}
type WorkflowSnapshot struct {
	ReferenceOnly bool           `json:"reference_only,omitempty"`
	Files         []WorkflowFile `json:"files"`
	Verified      bool           `json:"verified"`
	InputDigest   string         `json:"input_digest,omitempty"`
	Revision      string         `json:"revision,omitempty"`
	Message       string         `json:"message"`
}

func readWorkflowFiles(root string) ([]WorkflowFile, error) {
	folder := filepath.Join(root, ".github", "workflows")
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil, err
	}
	if len(entries) > 250 {
		return nil, fmt.Errorf("workflow directory exceeds the 250-entry limit")
	}
	files := make([]WorkflowFile, 0)
	total := 0
	for _, entry := range entries {
		if !(strings.HasSuffix(entry.Name(), ".yml") || strings.HasSuffix(entry.Name(), ".yaml")) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
			return nil, fmt.Errorf("%s: expected a regular workflow of at most 2 MiB", entry.Name())
		}
		f, err := os.Open(filepath.Join(folder, entry.Name()))
		if err != nil {
			return nil, err
		}
		data, readErr := io.ReadAll(io.LimitReader(f, 2*1024*1024+1))
		closeErr := f.Close()
		if readErr != nil {
			return nil, readErr
		}
		if closeErr != nil {
			return nil, closeErr
		}
		total += len(data)
		if len(data) > 2*1024*1024 || total > 20*1024*1024 || !utf8.Valid(data) {
			return nil, fmt.Errorf("workflow snapshot exceeds size limits or contains invalid UTF-8")
		}
		files = append(files, WorkflowFile{Path: ".github/workflows/" + entry.Name(), Content: string(data), SHA256: ids.Digest(data)})
	}
	if len(files) == 0 {
		return nil, fmt.Errorf("no regular YAML workflow files were saved")
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

func workflowDigest(files []WorkflowFile) string {
	var text strings.Builder
	for _, file := range files {
		text.WriteString(file.Path)
		text.WriteByte(0)
		text.WriteString(file.Content)
		text.WriteByte(0)
	}
	return ids.Digest([]byte(text.String()))
}

func writeWorkflowFiles(root string, files []WorkflowFile) error {
	for _, file := range files {
		// Callers only supply paths from a previously validated snapshot.
		if filepath.ToSlash(filepath.Dir(file.Path)) != ".github/workflows" || strings.Contains(file.Path, "\\") {
			return fmt.Errorf("invalid workflow path")
		}
		target := filepath.Join(root, filepath.FromSlash(file.Path))
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(target, []byte(file.Content), 0644); err != nil {
			return err
		}
	}
	return nil
}

func workflowSnapshot(dir string) WorkflowSnapshot {
	result := WorkflowSnapshot{Files: []WorkflowFile{}}
	raw, err := os.ReadFile(filepath.Join(dir, "model", "model.json"))
	if os.IsNotExist(err) {
		if snapshot, found := platformWorkflowSnapshot(dir); found {
			return snapshot
		}
		if reference, found := lockedWorkflowReference(dir); found {
			return reference
		}
	}
	var doc model.Document
	if err != nil || json.Unmarshal(raw, &doc) != nil || doc.InputDigest == "" {
		result.Message = "This older bundle did not retain verifiable YAML inputs. Re-analyze the repository to enable source viewing and configuration edits."
		return result
	}
	result.Revision = doc.Repository.Source.Revision
	result.InputDigest = doc.InputDigest
	root := filepath.Join(dir, "repository")
	_, statErr := os.Stat(filepath.Join(root, ".github", "workflows"))
	if os.IsNotExist(statErr) {
		root = doc.Repository.Root
	}
	if !filepath.IsAbs(root) {
		result.Message = "The recorded workflow snapshot is unavailable."
		return result
	}
	files, err := readWorkflowFiles(root)
	if err != nil {
		result.Message = "Recorded YAML inputs are unavailable: " + err.Error()
		return result
	}
	if workflowDigest(files) != doc.InputDigest {
		result.Message = "The available YAML does not match the recorded analysis input digest. It is not presented as the analyzed version; re-analyze to capture a new snapshot."
		return result
	}
	result.Files = files
	result.Verified = true
	result.Message = "Exact YAML bytes verified against the analysis input digest."
	return result
}

// Historical scenario graphs can expose their locked source references without
// claiming those files were inputs to an automatic extraction run.
func lockedWorkflowReference(dir string) (WorkflowSnapshot, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, "workflow-lock.json"))
	if os.IsNotExist(err) {
		return WorkflowSnapshot{}, false
	}
	result := WorkflowSnapshot{ReferenceOnly: true, Files: []WorkflowFile{}, Message: "Historical workflow references could not be verified against their source lock."}
	var lock struct {
		Revision  string            `json:"revision"`
		ModelKind string            `json:"model_kind"`
		Files     map[string]string `json:"files"`
	}
	if err != nil || json.Unmarshal(raw, &lock) != nil || lock.ModelKind != "hand_authored_historical_reconstruction" || lock.Revision == "" || len(lock.Files) == 0 {
		return result, true
	}
	files, err := readWorkflowFiles(filepath.Join(dir, "repository"))
	if err != nil || len(files) != len(lock.Files) {
		return result, true
	}
	for _, file := range files {
		if lock.Files[file.Path] != file.SHA256 {
			return result, true
		}
	}
	result.Files = files
	result.Revision = lock.Revision
	result.Verified = true
	result.Message = "Pinned historical workflow references: file hashes match the source lock. This graph is a hand-annotated historical reconstruction, not an automatic YAML-only analysis. References are read-only; configuration generation and re-analysis require a separately extracted baseline."
	return result, true
}

func (s *Server) workflows(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	_, ok := s.analyses[r.PathValue("id")]
	dir := s.directories[r.PathValue("id")]
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown active analysis", http.StatusNotFound)
		return
	}
	writeJSON(w, http.StatusOK, workflowSnapshot(dir))
}

type variantRequest struct {
	Label          string            `json:"label"`
	BaselineDigest string            `json:"baseline_digest"`
	Files          map[string]string `json:"files"`
}

func validateWorkflowYAML(path, content string) error {
	decoder := yaml.NewDecoder(strings.NewReader(content))
	var doc yaml.Node
	if err := decoder.Decode(&doc); err != nil {
		return fmt.Errorf("%s: invalid YAML: %w", path, err)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("%s: workflow must be a YAML mapping", path)
	}
	var extra yaml.Node
	if err := decoder.Decode(&extra); err != io.EOF {
		return fmt.Errorf("%s: expected one YAML document", path)
	}
	return nil
}

func (s *Server) createVariant(w http.ResponseWriter, r *http.Request) {
	if !allowMutation(w, r) {
		return
	}
	id := r.PathValue("id")
	s.mu.RLock()
	parent, ok := s.analyses[id]
	dir := s.directories[id]
	s.mu.RUnlock()
	if !ok {
		http.Error(w, "unknown active parent analysis", http.StatusNotFound)
		return
	}
	var request variantRequest
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 30*1024*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&request); err != nil {
		http.Error(w, "invalid workflow edit request (maximum 30 MiB)", http.StatusBadRequest)
		return
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		http.Error(w, "one JSON object required", http.StatusBadRequest)
		return
	}
	request.Label = strings.TrimSpace(request.Label)
	if request.Label == "" || len(request.Label) > 100 || strings.ContainsAny(request.Label, "\r\n") {
		http.Error(w, "provide a variant label of 1–100 characters", http.StatusBadRequest)
		return
	}
	snapshot := workflowSnapshot(dir)
	if !snapshot.Verified || snapshot.ReferenceOnly || snapshot.InputDigest == "" || snapshot.InputDigest != request.BaselineDigest {
		http.Error(w, "verified baseline inputs are unavailable or have changed; reload the YAML tab", http.StatusConflict)
		return
	}
	allowed := map[string]bool{}
	changes := []map[string]string{}
	total := 0
	for i, file := range snapshot.Files {
		allowed[file.Path] = true
		if content, edited := request.Files[file.Path]; edited {
			if len(content) > 2*1024*1024 || !utf8.ValidString(content) {
				http.Error(w, "workflow exceeds 2 MiB or is not valid UTF-8", http.StatusBadRequest)
				return
			}
			if err := validateWorkflowYAML(file.Path, content); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if content != file.Content {
				changes = append(changes, map[string]string{"path": file.Path, "before_sha256": file.SHA256, "after_sha256": ids.Digest([]byte(content))})
				snapshot.Files[i].Content = content
				snapshot.Files[i].SHA256 = ids.Digest([]byte(content))
			}
		}
		total += len(snapshot.Files[i].Content)
	}
	for path := range request.Files {
		if !allowed[path] {
			http.Error(w, "only existing workflow files may be edited", http.StatusBadRequest)
			return
		}
	}
	if len(changes) == 0 || total > 20*1024*1024 {
		http.Error(w, "make at least one YAML change within the 20 MiB snapshot limit", http.StatusBadRequest)
		return
	}
	input := AnalysisRequest{Repository: parent.Case.Repository, Revision: "synthetic-what-if-from:" + snapshot.Revision, variantLabel: request.Label}
	s.launchAnalysis(w, input, func(input *AnalysisRequest, out string) error {
		input.Root = filepath.Join(out, "repository")
		if err := writeWorkflowFiles(input.Root, snapshot.Files); err != nil {
			return err
		}
		provenance, err := json.MarshalIndent(map[string]any{"kind": "synthetic_workflow_variant", "parent_case_id": id, "parent_revision": snapshot.Revision, "baseline_input_digest": snapshot.InputDigest, "variant_input_digest": workflowDigest(snapshot.Files), "label": request.Label, "changes": changes, "workflow_execution": false}, "", "  ")
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(out, "variant.json"), provenance, 0644)
	})
}
