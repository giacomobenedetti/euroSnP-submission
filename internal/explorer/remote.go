package explorer

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var githubName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$`)
var gitSHA = regexp.MustCompile(`^[a-f0-9]{40}$`)

func githubRepository(value string) (string, error) {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "https://") {
		u, err := url.Parse(value)
		if err != nil || u.Host != "github.com" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", fmt.Errorf("only GitHub HTTPS repository URLs are supported")
		}
		value = strings.TrimSuffix(strings.TrimPrefix(u.Path, "/"), "/")
	}
	value = strings.TrimSuffix(value, ".git")
	if !githubName.MatchString(value) {
		return "", fmt.Errorf("expected owner/repository or https://github.com/owner/repository")
	}
	for _, part := range strings.Split(value, "/") {
		if part == "." || part == ".." {
			return "", fmt.Errorf("invalid repository name")
		}
	}
	return value, nil
}

type githubWorkflow struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
	SHA  string `json:"sha"`
	Size int64  `json:"size"`
}
type githubGetter func(context.Context, string, any) error

func githubGet(ctx context.Context, path string, target any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com"+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "Fritkot-local-analysis")
	client := &http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return fmt.Errorf("GitHub redirect refused; use the repository's canonical name")
	}}
	response, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("GitHub request failed: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("GitHub returned HTTP %d; check the public repository, revision, workflow directory, or unauthenticated API rate limit", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, 4*1024*1024+1))
	if err != nil {
		return err
	}
	if len(body) > 4*1024*1024 {
		return fmt.Errorf("GitHub response exceeds the analysis size limit")
	}
	return json.Unmarshal(body, target)
}

func downloadGitHubWorkflows(ctx context.Context, input AnalysisRequest, dir string) (AnalysisRequest, error) {
	return fetchGitHubWorkflows(ctx, input, dir, githubGet)
}

func fetchGitHubWorkflows(ctx context.Context, input AnalysisRequest, dir string, get githubGetter) (AnalysisRequest, error) {
	repository, err := githubRepository(input.Remote)
	if err != nil {
		return input, err
	}
	ref := input.Revision
	if ref == "" {
		ref = "HEAD"
	}
	prefix := "/repos/" + repository
	var commit struct {
		SHA string `json:"sha"`
	}
	if err = get(ctx, prefix+"/commits/"+url.PathEscape(ref), &commit); err != nil {
		return input, err
	}
	if !gitSHA.MatchString(commit.SHA) {
		return input, fmt.Errorf("GitHub did not resolve the revision to an immutable commit")
	}
	var files []githubWorkflow
	if err = get(ctx, prefix+"/contents/.github/workflows?ref="+commit.SHA, &files); err != nil {
		return input, err
	}
	if len(files) > 250 {
		return input, fmt.Errorf("workflow directory exceeds the 250-entry analysis limit")
	}
	input.Root = filepath.Join(dir, "repository")
	input.Repository = repository
	input.Revision = commit.SHA
	hashes := map[string]string{}
	blobs := map[string]string{}
	total := 0
	for _, file := range files {
		if file.Type != "file" || !(strings.HasSuffix(file.Name, ".yml") || strings.HasSuffix(file.Name, ".yaml")) {
			continue
		}
		if strings.ContainsAny(file.Name, "/\\") || file.Name == "." || file.Name == ".." || file.Path != ".github/workflows/"+file.Name || !gitSHA.MatchString(file.SHA) {
			return input, fmt.Errorf("invalid workflow entry returned by GitHub")
		}
		if file.Size < 0 || file.Size > 2*1024*1024 {
			return input, fmt.Errorf("workflow exceeds the 2 MiB file limit")
		}
		var blob struct {
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
			SHA      string `json:"sha"`
		}
		if err = get(ctx, prefix+"/git/blobs/"+file.SHA, &blob); err != nil {
			return input, err
		}
		if blob.Encoding != "base64" || blob.SHA != file.SHA {
			return input, fmt.Errorf("invalid workflow blob metadata")
		}
		data, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(blob.Content, "\n", ""))
		if err != nil {
			return input, fmt.Errorf("invalid workflow encoding")
		}
		total += len(data)
		if int64(len(data)) != file.Size || len(data) > 2*1024*1024 || total > 20*1024*1024 {
			return input, fmt.Errorf("workflow size mismatch or 20 MiB snapshot limit exceeded")
		}
		h := sha1.New()
		_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
		_, _ = h.Write(data)
		if hex.EncodeToString(h.Sum(nil)) != file.SHA {
			return input, fmt.Errorf("workflow Git blob integrity check failed")
		}
		target := filepath.Join(input.Root, ".github", "workflows", file.Name)
		if err = os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return input, err
		}
		if err = os.WriteFile(target, data, 0644); err != nil {
			return input, err
		}
		digest := sha256.Sum256(data)
		hashes[file.Path] = hex.EncodeToString(digest[:])
		blobs[file.Path] = file.SHA
	}
	if len(hashes) == 0 {
		return input, fmt.Errorf("no regular YAML workflow files at the selected commit")
	}
	metadata, err := json.MarshalIndent(map[string]any{"repository": repository, "remote": "https://github.com/" + repository, "requested_revision": ref, "revision": commit.SHA, "input_sha256": hashes, "git_blob_sha": blobs, "workflow_execution": false, "acquired_at_utc": time.Now().UTC().Format(time.RFC3339)}, "", "  ")
	if err != nil {
		return input, err
	}
	err = os.WriteFile(filepath.Join(dir, "source.json"), metadata, 0644)
	return input, err
}
