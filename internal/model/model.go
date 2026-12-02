package model

const (
	SchemaVersion = "fritkot.dev/v2alpha1"
	ModelVersion  = "github-actions-model-2026-10-v2"
	ToolVersion   = "0.1.1"
)

type SourceRevision struct {
	Kind     string `json:"kind"`
	Revision string `json:"revision,omitempty"`
}

type SourceRef struct {
	File        string `json:"file"`
	StartLine   int    `json:"start_line,omitempty"`
	EndLine     int    `json:"end_line,omitempty"`
	YAMLPath    string `json:"yaml_path,omitempty"`
	SnippetHash string `json:"snippet_hash"`
}

type Value struct {
	Raw        string   `json:"raw"`
	Resolution string   `json:"resolution"`
	Values     []string `json:"values,omitempty"`
}

type PermissionDeclaration struct {
	Scopes map[string]string `json:"scopes,omitempty"`
}

type Step struct {
	ID               string           `json:"id"`
	Index            int              `json:"index"`
	Name             Value            `json:"name"`
	If               Value            `json:"if"`
	Uses             Value            `json:"uses"`
	Run              Value            `json:"run"`
	With             map[string]Value `json:"with,omitempty"`
	Env              map[string]Value `json:"env,omitempty"`
	WorkingDirectory Value            `json:"working_directory"`
	Source           SourceRef        `json:"source"`
}

type Job struct {
	ID          string                `json:"id"`
	Key         string                `json:"key"`
	If          Value                 `json:"if"`
	Permissions PermissionDeclaration `json:"permissions"`
	Environment Value                 `json:"environment"`
	Steps       []Step                `json:"steps"`
	Source      SourceRef             `json:"source"`
}

type Trigger struct {
	Event string `json:"event"`
}

type Workflow struct {
	ID          string                `json:"id"`
	Path        string                `json:"path"`
	Name        Value                 `json:"name"`
	Triggers    []Trigger             `json:"triggers"`
	Permissions PermissionDeclaration `json:"permissions"`
	Jobs        []Job                 `json:"jobs"`
	Source      SourceRef             `json:"source"`
}

type Repository struct {
	ID        string         `json:"id"`
	Root      string         `json:"root"`
	Workflows []Workflow     `json:"workflows"`
	Source    SourceRevision `json:"source"`
}

type Diagnostic struct {
	Severity string     `json:"severity"`
	Code     string     `json:"code"`
	Detail   string     `json:"detail"`
	Source   *SourceRef `json:"source,omitempty"`
}

type Document struct {
	SchemaVersion        string            `json:"schema_version"`
	ToolVersion          string            `json:"tool_version"`
	ModelVersion         string            `json:"model_version"`
	AttackModuleVersions map[string]string `json:"attack_module_versions"`
	InputDigest          string            `json:"input_digest"`
	Repository           Repository        `json:"repository"`
	Assumptions          map[string]any    `json:"assumptions"`
	Diagnostics          []Diagnostic      `json:"diagnostics"`
}
