package authz

import (
	"path/filepath"

	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/support"
)

// Tools locates the project root and the pinned CodeQL and Fritkot tools the
// authorization analysis runs.
type Tools struct {
	Root  string
	Tools planner.Tools
}

// NewTools returns the tools under the project root.
func NewTools() *Tools {
	root := support.Root()
	return &Tools{Root: root, Tools: planner.DefaultTools(root)}
}

// QueryRows runs one planner query over db and returns its rows.
func (s *Tools) QueryRows(name, db, out string) [][]string {
	csvpath := filepath.Join(out, name+".csv")
	s.Tools.Command([]string{s.Tools.CodeQL, "query", "run", filepath.Join(s.Root, "prototypes/codeql-planner/queries", name+".ql"), "--database=" + db,
		"--output=" + filepath.Join(out, name+".bqrs"), "--threads=2", "--ram=2048", "--common-caches=" + s.Tools.Cache}, filepath.Join(out, name+".log"))
	s.Tools.Command([]string{s.Tools.CodeQL, "bqrs", "decode", filepath.Join(out, name+".bqrs"), "--format=csv", "--output=" + csvpath}, filepath.Join(out, name+"-decode.log"))
	return support.ReadCSVBody(csvpath)
}
