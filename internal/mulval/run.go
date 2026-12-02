package mulval

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// Run invokes a locally installed MulVAL graph_gen.sh without a shell. The
// knowledge base is copied into an isolated output directory so MulVAL's
// generated files cannot overwrite the extractor's evidence artifacts.
func Run(ctx context.Context, graphGen, input, outDir string) error {
	if graphGen == "" {
		graphGen = "graph_gen.sh"
	}
	absOut, logFile, err := prepareRun(input, outDir)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.CommandContext(ctx, graphGen, "input.P", "-v", "-p")
	cmd.Dir = absOut
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("MulVAL graph generation failed: %w (see %s)", err, filepath.Join(absOut, "mulval.log"))
	}
	return nil
}

// RunDocker invokes the pinned MulVAL image with networking disabled. Only the
// isolated output directory is mounted into the container.
func RunDocker(ctx context.Context, image, input, outDir string) error {
	if image == "" {
		return fmt.Errorf("MulVAL Docker image is required")
	}
	absOut, logFile, err := prepareRun(input, outDir)
	if err != nil {
		return err
	}
	defer logFile.Close()
	cmd := exec.CommandContext(ctx, "docker", "run", "--rm", "--pull=never", "--network", "none", "-v", absOut+":/output", "-w", "/output", image, "graph_gen.sh", "input.P", "-v", "-p")
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("MulVAL Docker graph generation failed: %w (see %s)", err, filepath.Join(absOut, "mulval.log"))
	}
	return nil
}

func prepareRun(input, outDir string) (string, *os.File, error) {
	absInput, err := filepath.Abs(input)
	if err != nil {
		return "", nil, err
	}
	data, err := os.ReadFile(absInput)
	if err != nil {
		return "", nil, err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", nil, err
	}
	absOut, err := filepath.Abs(outDir)
	if err != nil {
		return "", nil, err
	}
	target := filepath.Join(absOut, "input.P")
	if err := os.WriteFile(target, data, 0o644); err != nil {
		return "", nil, err
	}
	logFile, err := os.Create(filepath.Join(absOut, "mulval.log"))
	if err != nil {
		return "", nil, err
	}
	return absOut, logFile, nil
}
