package main

import (
	"context"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/fritkot/fritkot-v2/internal/evidence"
	"github.com/fritkot/fritkot-v2/internal/explorer"
	"github.com/fritkot/fritkot-v2/internal/frontend/scenario"
	workflowfrontend "github.com/fritkot/fritkot-v2/internal/frontend/workflow"
	"github.com/fritkot/fritkot-v2/internal/mulval"
	"github.com/fritkot/fritkot-v2/internal/reasoner"
	"github.com/fritkot/fritkot-v2/internal/report"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) < 1 {
		usage()
		return 2
	}
	switch args[0] {
	case "model":
		return runModel(args[1:])
	case "explain":
		return runExplain(args[1:])
	case "validate":
		return runValidate(args[1:])
	case "export":
		return runExport(args[1:])
	case "reason":
		return runReason(args[1:])
	case "ui":
		return runUI(args[1:])
	default:
		usage()
		return 2
	}
}

func runUI(args []string) int {
	fs := flag.NewFlagSet("ui", flag.ContinueOnError)
	analysisDir := fs.String("analysis-dir", os.Getenv("FRITKOT_ANALYSIS_DIR"), "MulVAL output directory or parent directory containing analyzed cases")
	webDir := fs.String("web-dir", "web/build/client", "built explorer frontend")
	port := fs.Int("port", 8082, "local HTTP port")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	server, err := explorer.New(*analysisDir, *webDir)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	addr := fmt.Sprintf("127.0.0.1:%d", *port)
	fmt.Printf("FRITKOT attack graph explorer: http://%s\n", addr)
	if err := http.ListenAndServe(addr, server.Handler()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	return 0
}

func runReason(args []string) int {
	if len(args) < 1 || args[0] != "mulval" {
		fmt.Fprintln(os.Stderr, "usage: fritkot reason mulval --input FILE --out DIR [--graph-gen PATH]")
		return 2
	}
	fs := flag.NewFlagSet("reason mulval", flag.ContinueOnError)
	input := fs.String("input", "", "complete MulVAL input.P")
	out := fs.String("out", "", "isolated MulVAL output directory")
	graphGen := fs.String("graph-gen", "graph_gen.sh", "MulVAL graph_gen.sh executable")
	dockerImage := fs.String("docker-image", "", "pinned MulVAL image; runs with --network none")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *input == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "--input and --out are required")
		return 2
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	var err error
	if *dockerImage != "" {
		err = mulval.RunDocker(ctx, *dockerImage, *input, *out)
	} else {
		err = mulval.Run(ctx, *graphGen, *input, *out)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	fmt.Println(*out)
	return 0
}

func runExport(args []string) int {
	if len(args) < 1 || args[0] != "mulval" {
		fmt.Fprintln(os.Stderr, "usage: fritkot export mulval --input FILE --out DIR")
		return 2
	}
	fs := flag.NewFlagSet("export mulval", flag.ContinueOnError)
	input := fs.String("input", "", "scenario JSON")
	repositoryRoot := fs.String("repository-root", "", "local repository root to extract")
	repositoryID := fs.String("repository-id", "", "repository identity, for example owner/name")
	revision := fs.String("revision", "", "immutable source revision recorded in evidence")
	out := fs.String("out", "", "MulVAL output directory")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *out == "" || (*input == "" && (*repositoryRoot == "" || *repositoryID == "")) || (*input != "" && *repositoryRoot != "") {
		fmt.Fprintln(os.Stderr, "provide --out and either --input or --repository-root with --repository-id")
		return 2
	}
	var store *evidence.Store
	if *input != "" {
		loaded, err := scenario.Load(*input)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		store = loaded.Store
	} else {
		loaded, err := workflowfrontend.Load(*repositoryRoot, *repositoryID, *revision)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		store = loaded.Store
	}
	if err := mulval.Export(*out, store); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	fmt.Println(filepath.Join(*out, "facts.P"))
	return 0
}

func runModel(args []string) int {
	if len(args) < 1 || (args[0] != "scenario" && args[0] != "repository") {
		fmt.Fprintln(os.Stderr, "usage: fritkot model scenario --input FILE --out DIR | fritkot model repository --root DIR --repository-id owner/name --revision SHA --out DIR")
		return 2
	}
	if args[0] == "repository" {
		return runModelRepository(args[1:])
	}
	fs := flag.NewFlagSet("model scenario", flag.ContinueOnError)
	input := fs.String("input", "", "scenario JSON")
	out := fs.String("out", "", "output directory")
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *input == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "--input and --out are required")
		return 2
	}
	loaded, err := scenario.Load(*input)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	if err := reasoner.ValidateDerivations(loaded.Store); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	if err := report.Write(*out, scenario.ModelDocument(loaded), loaded.Store, doc); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	fmt.Printf("conformance_oracle: %s\n", doc.RepositoryStatus)
	return 0
}

func runModelRepository(args []string) int {
	fs := flag.NewFlagSet("model repository", flag.ContinueOnError)
	root := fs.String("root", "", "local repository root")
	repositoryID := fs.String("repository-id", "", "repository identity, for example owner/name")
	revision := fs.String("revision", "", "immutable source revision recorded in evidence")
	out := fs.String("out", "", "output directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *root == "" || *repositoryID == "" || *out == "" {
		fmt.Fprintln(os.Stderr, "--root, --repository-id, and --out are required")
		return 2
	}
	loaded, err := workflowfrontend.Load(*root, *repositoryID, *revision)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	if err := reasoner.ValidateDerivations(loaded.Store); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	if err := report.Write(*out, loaded.Document, loaded.Store, doc); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	fmt.Printf("conformance_oracle: %s\n", doc.RepositoryStatus)
	return 0
}

func runExplain(args []string) int {
	fs := flag.NewFlagSet("explain", flag.ContinueOnError)
	assessment := fs.String("assessment", "", "assessment JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *assessment == "" {
		fmt.Fprintln(os.Stderr, "--assessment is required")
		return 2
	}
	doc, err := report.ReadAssessment(*assessment)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 3
	}
	fmt.Print(report.Explain(doc))
	return 0
}

func runValidate(args []string) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fixtures := fs.String("fixtures", "fixtures/scenario", "scenario fixture directory")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	paths, err := filepath.Glob(filepath.Join(*fixtures, "*.json"))
	if err != nil || len(paths) == 0 {
		fmt.Fprintln(os.Stderr, "no scenario fixtures found")
		return 3
	}
	for _, path := range paths {
		loaded, err := scenario.Load(path)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 3
		}
		doc, err := reasoner.Run(loaded.Store, loaded.InputDigest)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 4
		}
		fmt.Printf("%s: %s\n", filepath.Base(path), doc.RepositoryStatus)
	}
	return 0
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: fritkot export mulval (--input FILE | --repository-root DIR --repository-id owner/name) --out DIR | fritkot reason mulval --input FILE --out DIR | fritkot ui --analysis-dir DIR | fritkot model scenario --input FILE --out DIR | fritkot model repository --root DIR --repository-id owner/name --out DIR | fritkot validate --fixtures DIR | fritkot explain --assessment FILE")
}
