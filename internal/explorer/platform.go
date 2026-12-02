package explorer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// platformSnapshotFile records the workflow inputs of a platform-context case
// so the YAML tab and what-if variants can verify them without a Go model.
const platformSnapshotFile = "workflow-snapshot.json"

type platformSnapshot struct {
	Engine      string `json:"engine"`
	Revision    string `json:"revision"`
	InputDigest string `json:"input_digest"`
}

// projectRoot locates the FRITKOT checkout that holds the Python pipeline.
// The launcher and Electron both start the server from the project root.
func projectRoot() string {
	if root := os.Getenv("FRITKOT_PROJECT_ROOT"); root != "" {
		return root
	}
	if wd, err := os.Getwd(); err == nil {
		return wd
	}
	return "."
}

// runPlatformContext runs the platform-context pipeline over the retained
// workflow snapshot and publishes one case per CodeQL flow as a sibling of dir.
// It uses the Go port (.cache/fritkot-research context gui) when it is built
// and falls back to prototypes/platform-context/gui.py; both take the same
// arguments and print the same summary. The job directory keeps the full
// evidence, API ledger and MulVal inputs.
func runPlatformContext(ctx context.Context, input AnalysisRequest, label, dir string) ([]Analysis, error) {
	root := projectRoot()
	pipeline := []string{filepath.Join(root, ".cache", "fritkot-research"), "context", "gui"}
	if _, err := os.Stat(pipeline[0]); err != nil {
		script := filepath.Join(root, "prototypes", "platform-context", "gui.py")
		if _, err := os.Stat(script); err != nil {
			return nil, fmt.Errorf("platform-context pipeline not found (.cache/fritkot-research or %s); start the explorer from the project root or set FRITKOT_PROJECT_ROOT", script)
		}
		pipeline = []string{"python3", script}
	}
	files, err := readWorkflowFiles(input.Root)
	if err != nil {
		return nil, err
	}
	revision := input.Revision
	if revision == "" {
		revision = "local-working-tree"
	}
	out := filepath.Join(dir, "platform-context")
	cmd := exec.CommandContext(ctx, pipeline[0], append(pipeline[1:],
		"--root", input.Root, "--repository", input.Repository, "--revision", revision,
		"--out", out, "--label", label)...)
	if input.AnalysisScope != "" {
		cmd.Args = append(cmd.Args, "--analysis-scope", input.AnalysisScope)
	}
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	runErr := cmd.Run()
	logPath := filepath.Join(dir, "platform-context.log")
	_ = os.WriteFile(logPath, append(stdout.Bytes(), stderr.Bytes()...), 0644)
	if runErr != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("platform-context analysis stopped: %w", ctx.Err())
		}
		return nil, fmt.Errorf("platform-context analysis failed: %s (log: %s)", lastLine(stderr.String(), runErr.Error()), logPath)
	}
	var result struct {
		Cases []struct {
			Flow string `json:"flow"`
			Dir  string `json:"dir"`
		} `json:"cases"`
	}
	if err := json.Unmarshal([]byte(lastLine(stdout.String(), "")), &result); err != nil {
		return nil, fmt.Errorf("platform-context analysis returned no summary (log: %s)", logPath)
	}
	snapshot, _ := json.MarshalIndent(platformSnapshot{Engine: "codeql-platform-context", Revision: revision, InputDigest: workflowDigest(files)}, "", "  ")
	summary, _ := os.ReadFile(filepath.Join(out, "assessment-summary.txt"))

	if len(result.Cases) == 0 {
		// No CodeQL flow: publish the job dir itself with an empty graph. No
		// MulVAL goal was queried, so this is not a safety verdict.
		details, _ := os.ReadFile(filepath.Join(out, "case-details.json"))
		if !json.Valid(details) {
			details = []byte("null")
		}
		metadata, _ := json.Marshal(map[string]any{"variant": label, "goal": "no_candidates_in_supported_model", "repository": input.Repository, "engine": "codeql-platform-context", "details": json.RawMessage(details)})
		manifest := []byte(`{"schema_version":"fritkot.explorer-manifest.platform-context.v1","model_version":"codeql-platform-context","rules_version":"platform-context-relations","symbols":{},"facts":[]}`)
		for name, data := range map[string][]byte{"AttackGraph.dot": []byte("digraph G {}\n"), "manifest.json": manifest, "case.json": metadata, "assessment-summary.txt": summary, platformSnapshotFile: snapshot} {
			if err := os.WriteFile(filepath.Join(dir, name), data, 0644); err != nil {
				return nil, err
			}
		}
		analysis, err := loadAnalysis(dir)
		if err != nil {
			return nil, err
		}
		return []Analysis{analysis}, nil
	}

	casesRoot := filepath.Join(out, "cases")
	analyses := make([]Analysis, 0, len(result.Cases))
	for _, c := range result.Cases {
		source := filepath.Clean(c.Dir)
		if rel, err := filepath.Rel(casesRoot, source); err != nil || rel != filepath.Base(source) || strings.HasPrefix(rel, ".") {
			return nil, fmt.Errorf("platform-context case outside its output directory: %s", c.Dir)
		}
		target := filepath.Join(filepath.Dir(dir), filepath.Base(dir)+"-"+filepath.Base(source))
		if err := os.Rename(source, target); err != nil {
			return nil, err
		}
		if err := writeWorkflowFiles(filepath.Join(target, "repository"), files); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(target, platformSnapshotFile), snapshot, 0644); err != nil {
			return nil, err
		}
		if err := os.WriteFile(filepath.Join(target, "analysis-run.txt"), []byte("Full evidence, GitHub API ledger and MulVAL inputs: "+dir+"\n"), 0644); err != nil {
			return nil, err
		}
		analysis, err := loadAnalysis(target)
		if err != nil {
			return nil, err
		}
		analyses = append(analyses, analysis)
	}
	return analyses, nil
}

// platformWorkflowSnapshot verifies the retained workflow inputs of a
// platform-context case against its recorded digest.
func platformWorkflowSnapshot(dir string) (WorkflowSnapshot, bool) {
	raw, err := os.ReadFile(filepath.Join(dir, platformSnapshotFile))
	if os.IsNotExist(err) {
		return WorkflowSnapshot{}, false
	}
	result := WorkflowSnapshot{Files: []WorkflowFile{}}
	var record platformSnapshot
	if err != nil || json.Unmarshal(raw, &record) != nil || record.InputDigest == "" {
		result.Message = "The recorded workflow snapshot is unreadable."
		return result, true
	}
	files, err := readWorkflowFiles(filepath.Join(dir, "repository"))
	if err != nil {
		result.Message = "Recorded YAML inputs are unavailable: " + err.Error()
		return result, true
	}
	if workflowDigest(files) != record.InputDigest {
		result.Message = "The available YAML does not match the recorded analysis input digest. It is not presented as the analyzed version; re-analyze to capture a new snapshot."
		return result, true
	}
	result.Files = files
	result.Revision = record.Revision
	result.InputDigest = record.InputDigest
	result.Verified = true
	result.Message = "Exact YAML bytes verified against the analysis input digest."
	return result, true
}

func lastLine(text, fallback string) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if line := strings.TrimSpace(lines[len(lines)-1]); line != "" {
		return line
	}
	return fallback
}
