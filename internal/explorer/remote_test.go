package explorer

import (
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitHubRepositoryInput(t *testing.T) {
	for _, input := range []string{"owner/repo", "https://github.com/owner/repo", "https://github.com/owner/repo.git/"} {
		got, err := githubRepository(input)
		if err != nil || got != "owner/repo" {
			t.Fatalf("%q: %q %v", input, got, err)
		}
	}
	for _, input := range []string{"https://evil.test/a/b", "http://github.com/a/b", "https://github.com:443/a/b", "https://user@github.com/a/b", "https://github.com/a/b?x=y", "https://github.com/a/b/tree/main", "../repo", "a/..", "git@github.com:a/b", "file:///tmp/repo", "https://github.com/a/b#x"} {
		if _, err := githubRepository(input); err == nil {
			t.Fatalf("accepted %q", input)
		}
	}
}

func TestRemoteWorkflowSnapshotPinnedAndVerified(t *testing.T) {
	data := []byte("name: Test\non: push\njobs: {}\n")
	h := sha1.New()
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(data))
	_, _ = h.Write(data)
	blobSHA := hex.EncodeToString(h.Sum(nil))
	commit := strings.Repeat("a", 40)
	for _, tc := range []struct {
		name                   string
		corrupt, escape, large bool
		wantError              bool
	}{
		{name: "valid"}, {name: "corrupt", corrupt: true, wantError: true}, {name: "traversal", escape: true, wantError: true}, {name: "oversize", large: true, wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests []string
			get := func(_ context.Context, path string, target any) error {
				requests = append(requests, path)
				var payload any
				switch path {
				case "/repos/owner/repo/commits/feature%2Fbranch":
					payload = map[string]string{"sha": commit}
				case "/repos/owner/repo/contents/.github/workflows?ref=" + commit:
					name := "ci.yml"
					size := int64(len(data))
					if tc.escape {
						name = "../ci.yml"
					}
					if tc.large {
						size = 3 * 1024 * 1024
					}
					payload = []githubWorkflow{{Name: name, Path: ".github/workflows/" + name, Type: "file", SHA: blobSHA, Size: size}, {Name: "README.md", Type: "file"}}
				case "/repos/owner/repo/git/blobs/" + blobSHA:
					content := data
					if tc.corrupt {
						content = append([]byte{}, data...)
						content[0] = 'X'
					}
					payload = map[string]string{"sha": blobSHA, "encoding": "base64", "content": base64.StdEncoding.EncodeToString(content)}
				default:
					return fmt.Errorf("unexpected remote request %s", path)
				}
				raw, _ := json.Marshal(payload)
				return json.Unmarshal(raw, target)
			}
			dir := t.TempDir()
			input, err := fetchGitHubWorkflows(context.Background(), AnalysisRequest{Remote: "owner/repo", Revision: "feature/branch"}, dir, get)
			if tc.wantError {
				if err == nil {
					t.Fatal("expected rejection")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if input.Revision != commit || input.Repository != "owner/repo" {
				t.Fatalf("unpinned input %+v", input)
			}
			got, err := os.ReadFile(filepath.Join(input.Root, ".github/workflows/ci.yml"))
			if err != nil || string(got) != string(data) {
				t.Fatalf("snapshot: %q %v", got, err)
			}
			if len(requests) != 3 {
				t.Fatalf("unexpected acquisition requests %+v", requests)
			}
			if _, err = os.Stat(filepath.Join(dir, "source.json")); err != nil {
				t.Fatal(err)
			}
		})
	}
}
