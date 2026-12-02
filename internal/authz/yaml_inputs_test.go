package authz

import (
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// YAML input tests (exercise the YAML helper binary).

func parseWorkflow(t *testing.T, text string) *jsonval.Obj {
	t.Helper()
	helper := YAMLHelper(support.Root())
	if !support.Exists(helper) {
		t.Skip("YAML helper not built: go build -o .cache/fritkot-authorization-yaml ./prototypes/authorization/yamlast")
	}
	root := t.TempDir()
	support.WriteText(filepath.Join(root, ".github/workflows/case.yml"), text)
	out, err := exec.Command(helper, root).Output()
	if err != nil {
		t.Fatal(err)
	}
	return jsonval.AsObj(jsonval.MustLoads(out))
}

func TestOnAndSourceLinesPreserved(t *testing.T) {
	r := parseWorkflow(t, "on: workflow_run\njobs:\n  build:\n    steps:\n      - run: echo ok\n")
	f := jsonval.Path(r, "files", ".github/workflows/case.yml")
	if jsonval.Path(f, "map", "on", "value") != "workflow_run" {
		t.Fatal(jsonval.Dumps(f))
	}
	steps := jsonval.AsList(jsonval.Path(f, "map", "jobs", "map", "build", "map", "steps", "items"))
	if !jsonval.Equal(jsonval.AsObj(steps[0]).V("line"), 5) {
		t.Fatal(jsonval.Dumps(steps[0]))
	}
}

func TestAmbiguousOrUnsupportedYAMLIsExplicit(t *testing.T) {
	for _, text := range []string{"permissions: read-all\npermissions: write-all\n", "a: &x value\nb: *x\n", "on: workflow_run\n---\non: push\n"} {
		r := parseWorkflow(t, text)
		if jsonval.Truthy(r.V("files")) || !jsonval.AsObj(r.V("diagnostics")).Has(".github/workflows/case.yml") {
			t.Errorf("%q: %s", text, jsonval.Dumps(r))
		}
	}
}
