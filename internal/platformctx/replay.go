package platformctx

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/fritkot/fritkot-v2/internal/jsonval"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// MainReplay re-analyses a recorded platform-context run offline: the saved CodeQL query rows, GitHub API responses and
// platform snapshot are reused, while normalisation and MulVAL reasoning run
// fresh. Nothing is collected from GitHub and no repository settings change.
func MainReplay(argv []string) {
	a := support.NewArgs("context replay", "Re-normalise and re-reason a recorded platform-context run with real MulVAL.").
		Required("context", "saved run directory (api/, api-index.json, platform-snapshot.json, input.json)").Required("out", "").
		String("evidence", "", "CodeQL evidence folder holding model.json (default: the path recorded in input.json)").
		String("source", "", "workflow source root (default: the path recorded in input.json)").
		Flag("no-reason", "").Parse(argv)
	ctx, out := a.Path("context"), a.Path("out")
	support.MkdirExclusive(out)
	c := support.ReadObj(filepath.Join(ctx, "input.json"))
	// Recorded runs store absolute paths; a replay elsewhere points them at
	// the copies that travel with the recording.
	for _, k := range []string{"evidence", "source"} {
		if a.Get(k) != "" {
			c.Set(k, a.Path(k))
		}
		if !support.IsDir(jsonval.Str(c.V(k))) {
			support.ValueError(fmt.Sprintf("%s folder %s not found; pass --%s", k, jsonval.Str(c.V(k)), k))
		}
	}
	support.WriteJSON(filepath.Join(out, "input.json"), c)
	CopyRecordedPlatform(ctx, out)
	static := filepath.Join(ctx, "static")
	if !support.IsDir(static) {
		static = filepath.Join(filepath.Dir(ctx), "static")
	}
	support.CopyTree(static, filepath.Join(out, "static"))
	rows := func(name string) ([][]string, bool) {
		p := filepath.Join(out, "static", name)
		if !support.Exists(p) {
			return nil, false
		}
		return support.ReadCSVBody(p), true
	}
	ctxRows, _ := rows("PlatformContext.csv")
	rrows, hasR := rows("WorkflowRelations.csv")
	erows, hasE := rows("FlowEndpoints.csv")
	e := NewEnv()
	model := e.Normalize(c, ctxRows, support.ReadObj(filepath.Join(out, "platform-snapshot.json")), out, rrows, erows, hasR, hasE)
	e.Reason(model, filepath.Join(out, "lag"), !a.Bool("no-reason"))
	fmt.Println(filepath.Join(out, "model.json"))
}

// CopyRecordedPlatform copies the recorded GitHub API responses, their index
// (with file paths rewritten to the new location) and the platform snapshot
// from a saved context directory into out. Nothing is fetched from GitHub.
func CopyRecordedPlatform(ctx, out string) *jsonval.Obj {
	support.Must(os.MkdirAll(filepath.Join(out, "api"), 0o755))
	index := jsonval.AsList(support.ReadJSON(filepath.Join(ctx, "api-index.json")))
	for _, rec := range index {
		r := jsonval.AsObj(rec)
		name := filepath.Base(jsonval.Str(r.V("file")))
		support.CopyFile(filepath.Join(ctx, "api", name), filepath.Join(out, "api", name))
		r.Set("file", filepath.Join(out, "api", name))
	}
	support.WriteJSON(filepath.Join(out, "api-index.json"), index)
	support.CopyFile(filepath.Join(ctx, "platform-snapshot.json"), filepath.Join(out, "platform-snapshot.json"))
	return support.ReadObj(filepath.Join(out, "platform-snapshot.json"))
}
