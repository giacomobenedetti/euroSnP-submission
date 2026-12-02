// Command fritkot-research runs the Fritkot analysis pipeline: the CodeQL
// planner, the platform-context pipeline (CodeQL flows + read-only GitHub API
// settings + MulVAL), and the authorization analysis.
package main

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/fritkot/fritkot-v2/internal/authz"
	"github.com/fritkot/fritkot-v2/internal/planner"
	"github.com/fritkot/fritkot-v2/internal/platformctx"
	"github.com/fritkot/fritkot-v2/internal/support"
)

var commands = map[string]struct {
	doc string
	run func([]string)
}{
	"context gui":    {"full analysis of a checked-out repository: CodeQL flows, GitHub settings, MulVAL (one case per flow)", platformctx.MainGUI},
	"context run":    {"platform context over existing CodeQL evidence (model.json + codeql-db)", platformctx.MainRun},
	"context replay": {"re-analyse a recorded run offline from its saved CodeQL rows and API responses", platformctx.MainReplay},
	"planner run":    {"CodeQL extraction and query planning for one repository", planner.MainRun},
	"planner audit":  {"audit a planner run", planner.MainAudit},
	"authz run":      {"authorization analysis run", authz.MainRun},
	"authz analyze":  {"authorization analysis of a repository", authz.MainAnalyze},
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fritkot-research <command> <subcommand> [args]   (--help on any command)\n\nCommands:")
	var names []string
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(os.Stderr, "  %-15s %s\n", n, commands[n].doc)
	}
}

func main() {
	args := os.Args[1:]
	if len(args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd, ok := commands[args[0]+" "+args[1]]
	if !ok {
		fmt.Fprintf(os.Stderr, "unknown command %q\n", strings.Join(args[:2], " "))
		usage()
		os.Exit(2)
	}
	support.Main(func() { cmd.run(args[2:]) })
}
