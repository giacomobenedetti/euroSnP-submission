// yamltool changes isolated workflow copies; it never executes their contents.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

type Action struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"`
	File       string `json:"file"`
	Job        string `json:"job"`
	Scope      string `json:"scope"`
	Secret     string `json:"secret"`
	SinkLine   int    `json:"sink_line"`
	Expression string `json:"expression"`
}
type Constraints struct {
	PreserveTriggers    bool                         `json:"preserve_triggers"`
	PreserveJobs        bool                         `json:"preserve_jobs"`
	PreserveStepGuards  bool                         `json:"preserve_step_guards"`
	RequiredPermissions map[string]map[string]string `json:"required_permissions"`
	RequiredSecrets     map[string][]string          `json:"required_secrets"`
}
type Request struct {
	Root        string      `json:"root"`
	Out         string      `json:"out"`
	Actions     []Action    `json:"actions"`
	Constraints Constraints `json:"constraints"`
}
type Result struct {
	Changed    []string `json:"changed_files"`
	Violations []string `json:"violations"`
	SyntaxOnly bool     `json:"functionality_not_verified"`
}

func field(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}
func put(n *yaml.Node, key string, v *yaml.Node) {
	for i := 0; i < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			n.Content[i+1] = v
			return
		}
	}
	n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, v)
}
func scalar(s string) *yaml.Node { return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s} }
func decodeWorkflow(data []byte, n *yaml.Node) error {
	d := yaml.NewDecoder(strings.NewReader(string(data)))
	if err := d.Decode(n); err != nil {
		return err
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		return fmt.Errorf("one YAML document required")
	}
	if len(n.Content) != 1 || n.Content[0].Kind != yaml.MappingNode || !simple(n) {
		return fmt.Errorf("unsupported workflow YAML")
	}
	var check any
	return n.Decode(&check)
}
func encode(n *yaml.Node) string {
	if n == nil {
		return ""
	}
	var b strings.Builder
	e := yaml.NewEncoder(&b)
	e.SetIndent(2)
	_ = e.Encode(n)
	_ = e.Close()
	return b.String()
}
func simple(n *yaml.Node) bool {
	if n.Kind == yaml.AliasNode || n.Anchor != "" || n.Tag == "!!merge" {
		return false
	}
	for _, c := range n.Content {
		if !simple(c) {
			return false
		}
	}
	return true
}
func endLine(n *yaml.Node) int {
	end := n.Line + strings.Count(n.Value, "\n")
	for _, c := range n.Content {
		if v := endLine(c); v > end {
			end = v
		}
	}
	return end
}
func stepAt(job *yaml.Node, line int) *yaml.Node {
	steps := field(job, "steps")
	if steps == nil {
		return nil
	}
	for _, step := range steps.Content {
		if step.Line <= line && endLine(step) >= line {
			return step
		}
	}
	return nil
}
func secretRegexp(name string) *regexp.Regexp {
	return regexp.MustCompile(`\$\{\{\s*secrets\.` + regexp.QuoteMeta(name) + `\s*\}\}`)
}
func replaceSecret(n *yaml.Node, name string) int {
	count := 0
	if n.Kind == yaml.ScalarNode {
		r := secretRegexp(name)
		count = len(r.FindAllString(n.Value, -1))
		n.Value = r.ReplaceAllString(n.Value, "${{ '' }}")
	}
	for _, c := range n.Content {
		count += replaceSecret(c, name)
	}
	return count
}
func permission(root, job *yaml.Node, scope string) string {
	p := field(job, "permissions")
	if p == nil {
		p = field(root, "permissions")
	}
	if p == nil {
		return "unknown"
	}
	if p.Kind == yaml.ScalarNode {
		if p.Value == "read-all" {
			if scope == "id-token" {
				return "none"
			}
			return "read"
		}
		if p.Value == "write-all" {
			return "write"
		}
		return "unknown"
	}
	if value := field(p, scope); value != nil {
		return value.Value
	}
	return "none"
}
func apply(root *yaml.Node, a Action) error {
	job := field(field(root, "jobs"), a.Job)
	if job == nil || job.Kind != yaml.MappingNode || field(job, "uses") != nil {
		return fmt.Errorf("unsupported/missing local job %s", a.Job)
	}
	switch a.Kind {
	case "remove_write":
		p := field(job, "permissions")
		if p == nil {
			p = field(root, "permissions")
		}
		if p == nil {
			return fmt.Errorf("permissions are not explicit")
		}
		var copy yaml.Node
		if err := yaml.Unmarshal([]byte(encode(p)), &copy); err != nil {
			return err
		}
		p = copy.Content[0]
		if p.Kind == yaml.ScalarNode {
			if p.Value != "write-all" {
				return fmt.Errorf("unsupported permission declaration")
			}
			p = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			for _, scope := range []string{"actions", "attestations", "checks", "contents", "deployments", "discussions", "id-token", "issues", "packages", "pages", "pull-requests", "repository-projects", "security-events", "statuses"} {
				put(p, scope, scalar("write"))
			}
		}
		if p.Kind != yaml.MappingNode {
			return fmt.Errorf("unsupported permission mapping")
		}
		if value := field(p, a.Scope); value == nil || value.Value != "write" {
			return fmt.Errorf("selected write scope is unavailable")
		}
		value := "read"
		if a.Scope == "id-token" {
			value = "none"
		}
		put(p, a.Scope, scalar(value))
		put(job, "permissions", p)
	case "withhold_secret":
		if replaceSecret(job, a.Secret) == 0 {
			return fmt.Errorf("secret syntax requires manual transformation")
		}
	case "disable_sink", "pass_numeric_input_as_data":
		step := stepAt(job, a.SinkLine)
		if step == nil {
			return fmt.Errorf("CodeQL sink location does not select a step")
		}
		if a.Kind == "disable_sink" {
			put(step, "if", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "false"})
			return nil
		}
		uses := field(step, "uses")
		if uses == nil || !strings.HasPrefix(uses.Value, "actions/github-script@") {
			return fmt.Errorf("data rewrite supports github-script only")
		}
		script := field(field(step, "with"), "script")
		if script == nil || a.Expression == "" || strings.Count(script.Value, a.Expression) != 1 {
			return fmt.Errorf("CodeQL expression is not unique in script")
		}
		// Bounded numeric input adapter, not a general-purpose JavaScript repair.
		anchor := regexp.MustCompile(`issue_number:\s*` + regexp.QuoteMeta(a.Expression) + `\s*,`)
		if !anchor.MatchString(script.Value) {
			return fmt.Errorf("only the numeric issue_number expression contract is supported")
		}
		env := field(step, "env")
		if env == nil {
			env = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			put(step, "env", env)
		}
		key := "FRITKOT_PR_NUMBER"
		if field(env, key) != nil {
			return fmt.Errorf("generated environment variable already exists")
		}
		put(env, key, scalar(a.Expression))
		script.Value = strings.Replace(script.Value, a.Expression, "Number(process.env.FRITKOT_PR_NUMBER)", 1)
	default:
		return fmt.Errorf("unknown action %s", a.Kind)
	}
	return nil
}
func verify(before, after map[string]*yaml.Node, c Constraints) []string {
	violations := []string{}
	for path, b := range before {
		a := after[path]
		br, ar := b.Content[0], a.Content[0]
		if c.PreserveTriggers && encode(field(br, "on")) != encode(field(ar, "on")) {
			violations = append(violations, path+": trigger declaration changed")
		}
		bj, aj := field(br, "jobs"), field(ar, "jobs")
		if bj == nil {
			continue
		}
		for i := 0; i < len(bj.Content); i += 2 {
			key := bj.Content[i].Value
			old, new := bj.Content[i+1], field(aj, key)
			if new == nil {
				if c.PreserveJobs {
					violations = append(violations, path+": job removed: "+key)
				}
				continue
			}
			os, ns := field(old, "steps"), field(new, "steps")
			if c.PreserveStepGuards && os != nil {
				if ns == nil || len(os.Content) != len(ns.Content) {
					violations = append(violations, path+": step list changed")
					continue
				}
				for j, s := range os.Content {
					if encode(field(s, "if")) != encode(field(ns.Content[j], "if")) {
						violations = append(violations, path+": step execution guard changed")
					}
				}
			}
			id := path + "#" + key
			for scope, level := range c.RequiredPermissions[id] {
				if permission(ar, new, scope) != level {
					violations = append(violations, id+": required "+scope+"="+level)
				}
			}
			for _, secret := range c.RequiredSecrets[id] {
				if !secretRegexp(secret).MatchString(encode(new)) {
					violations = append(violations, id+": required secret reference "+secret)
				}
			}
		}
	}
	// Reject misspelled requirement targets rather than silently ignoring them.
	for id := range c.RequiredPermissions {
		parts := strings.SplitN(id, "#", 2)
		if len(parts) != 2 || after[parts[0]] == nil || field(field(after[parts[0]].Content[0], "jobs"), parts[1]) == nil {
			violations = append(violations, "unknown required-permission target: "+id)
		}
	}
	for id := range c.RequiredSecrets {
		parts := strings.SplitN(id, "#", 2)
		if len(parts) != 2 || after[parts[0]] == nil || field(field(after[parts[0]].Content[0], "jobs"), parts[1]) == nil {
			violations = append(violations, "unknown required-secret target: "+id)
		}
	}
	return violations
}
func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("usage: yamltool REQUEST.json")
	}
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	var req Request
	if err = json.Unmarshal(raw, &req); err != nil {
		return err
	}
	before, after := map[string]*yaml.Node{}, map[string]*yaml.Node{}
	contents := map[string][]byte{}
	entries, err := os.ReadDir(filepath.Join(req.Root, ".github/workflows"))
	if err != nil {
		return err
	}
	if len(entries) > 250 {
		return fmt.Errorf("too many workflow entries")
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".yml") && !strings.HasSuffix(entry.Name(), ".yaml") {
			continue
		}
		info, err := entry.Info()
		if err != nil || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
			return fmt.Errorf("unsafe workflow input")
		}
		path := ".github/workflows/" + entry.Name()
		data, err := os.ReadFile(filepath.Join(req.Root, path))
		if err != nil {
			return err
		}
		var b, a yaml.Node
		if decodeWorkflow(data, &b) != nil || decodeWorkflow(data, &a) != nil {
			return fmt.Errorf("unsupported YAML: %s", path)
		}
		var check any
		if err := a.Decode(&check); err != nil {
			return err
		}
		before[path], after[path], contents[path] = &b, &a, data
	}
	for _, action := range req.Actions {
		doc := after[action.File]
		if doc == nil {
			return fmt.Errorf("action targets an unavailable workflow")
		}
		if err := apply(doc.Content[0], action); err != nil {
			return err
		}
	}
	result := Result{Changed: []string{}, Violations: verify(before, after, req.Constraints), SyntaxOnly: true}
	if req.Out != "" {
		if _, err := os.Stat(req.Out); !os.IsNotExist(err) {
			return fmt.Errorf("variant output must not exist")
		}
		if len(result.Violations) == 0 {
			for path, doc := range after {
				data := contents[path]
				if encode(before[path]) != encode(doc) {
					data = []byte(encode(doc))
					result.Changed = append(result.Changed, path)
				}
				target := filepath.Join(req.Out, path)
				if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
					return err
				}
				if err := os.WriteFile(target, data, 0644); err != nil {
					return err
				}
			}
		}
	}
	return json.NewEncoder(os.Stdout).Encode(result)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
