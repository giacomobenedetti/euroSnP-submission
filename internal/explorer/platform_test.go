package explorer

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// fakePlatformProject installs a stand-in gui.py that emulates the pipeline's
// output contract without CodeQL, GitHub or Docker.
func fakePlatformProject(t *testing.T, flows []string) {
	t.Helper()
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 unavailable")
	}
	root := t.TempDir()
	script := `import argparse, json, pathlib
ap = argparse.ArgumentParser()
for name in ["--root", "--repository", "--revision", "--out", "--label"]:
    ap.add_argument(name)
a = ap.parse_args()
out = pathlib.Path(a.out); cases = []
(out).mkdir(parents=True, exist_ok=True)
(out / "assessment-summary.txt").write_text("summary for " + a.repository)
for flow in ` + "[" + quoteList(flows) + "]" + `:
    d = out / "cases" / flow; d.mkdir(parents=True)
    (d / "AttackGraph.dot").write_text('digraph G {1 [label="1:platform_explanation(' + flow + '):0",shape=diamond];}')
    (d / "manifest.json").write_text('{"symbols":{},"facts":[]}')
    (d / "case.json").write_text(json.dumps({"variant": a.label + " · " + flow, "goal": "context_unresolved", "repository": a.repository, "details": {"workflow": ".github/workflows/ci.yml", "state": "unresolved"}}))
    cases.append({"flow": flow, "dir": str(d), "goal": "context_unresolved"})
print("progress line")
print(json.dumps({"flows": len(cases), "cases": cases}))
`
	writeFile(t, filepath.Join(root, "prototypes", "platform-context", "gui.py"), script)
	t.Setenv("FRITKOT_PROJECT_ROOT", root)
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	mustWrite(t, path, content)
}

func quoteList(values []string) string {
	quoted := make([]string, len(values))
	for i, v := range values {
		quoted[i] = `"` + v + `"`
	}
	return strings.Join(quoted, ",")
}

func platformInput(t *testing.T) (AnalysisRequest, string) {
	t.Helper()
	collection := t.TempDir()
	dir := filepath.Join(collection, "analysis-1")
	root := filepath.Join(dir, "repository")
	writeFile(t, filepath.Join(root, ".github", "workflows", "ci.yml"), "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps: [{run: echo}]\n")
	return AnalysisRequest{Root: root, Repository: "owner/repo", Revision: "abc"}, dir
}

func TestPlatformContextPublishesOneCasePerFlow(t *testing.T) {
	fakePlatformProject(t, []string{"f_one", "f_two"})
	input, dir := platformInput(t)
	analyses, err := runPlatformContext(context.Background(), input, "Remote · abc", dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(analyses) != 2 {
		t.Fatalf("cases: %+v", analyses)
	}
	for _, analysis := range analyses {
		if analysis.Goal != "context_unresolved" || analysis.Case.Repository != "owner/repo" || filepath.Dir(analysis.dir) != filepath.Dir(dir) || !strings.Contains(string(analysis.Case.Details), "ci.yml") {
			t.Fatalf("analysis: %+v (dir %s)", analysis.Case, analysis.dir)
		}
		snapshot := workflowSnapshot(analysis.dir)
		if !snapshot.Verified || snapshot.Revision != "abc" || len(snapshot.Files) != 1 {
			t.Fatalf("workflow snapshot not verifiable: %+v", snapshot)
		}
	}
	// Restart: flow cases are ordinary collection members; the job dir is not.
	web := t.TempDir()
	mustWrite(t, filepath.Join(web, "index.html"), "ok")
	reloaded, err := New(filepath.Dir(dir), web)
	if err != nil {
		t.Fatal(err)
	}
	if len(reloaded.cases) != 2 || reloaded.cases[0].Goal != "context_unresolved" {
		t.Fatalf("reloaded cases: %+v", reloaded.cases)
	}
	// Tampered inputs are not presented as the analyzed version.
	mustWrite(t, filepath.Join(analyses[0].dir, "repository", ".github", "workflows", "ci.yml"), "on: pull_request\n")
	if workflowSnapshot(analyses[0].dir).Verified {
		t.Fatal("modified snapshot verified")
	}
}

func TestPlatformContextWithoutFlowsIsNotASafetyVerdict(t *testing.T) {
	fakePlatformProject(t, nil)
	input, dir := platformInput(t)
	analyses, err := runPlatformContext(context.Background(), input, "Local", dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(analyses) != 1 || analyses[0].Goal != "no_candidates_in_supported_model" || analyses[0].dir != dir || !strings.Contains(analyses[0].Summary, "owner/repo") {
		t.Fatalf("analyses: %+v", analyses)
	}
}

func TestPlatformContextFailureSurfacesError(t *testing.T) {
	fakePlatformProject(t, nil)
	writeFile(t, filepath.Join(os.Getenv("FRITKOT_PROJECT_ROOT"), "prototypes", "platform-context", "gui.py"), "import sys\nprint('ValueError: Invalid repository identity', file=sys.stderr)\nsys.exit(1)\n")
	input, dir := platformInput(t)
	_, err := runPlatformContext(context.Background(), input, "Local", dir)
	if err == nil || !strings.Contains(err.Error(), "Invalid repository identity") {
		t.Fatalf("error: %v", err)
	}
}
