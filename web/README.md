# FRITKOT V2 attack-path explorer

This interface reuses the previous Electron/React/`vis-network` rendering
approach without importing the previous scanner's package, CVE, or Neo4j
semantics. It reads the authoritative MulVAL `AttackGraph.dot` together with
FRITKOT's `manifest.json` and decodes graph leaves into evidence-backed facts.

The default **Explanation** view folds primitive facts and technical rule nodes
into a compact causal attack graph. Every node states what goes wrong and names
the affected workflow, job, artifact, or source location; labeled arrows explain
how one condition enables the next. Selecting a step reveals the exact MulVAL
rule and repository evidence that support it. The **MulVAL detail** view
preserves the complete derivation DAG for auditing.

The **What-if analysis** panel projects mitigations over that DAG. It removes
the affected primitive conditions and propagates loss of derivability through
the existing rule applications, visually fading the unavailable steps and
reporting whether the reachable proof survives. This is a presentation-layer
simulation: it never mutates the baseline graph or its evidence.

The **+ New analysis** button defaults to **Remote GitHub repository**. Enter
`owner/repository` or `https://github.com/owner/repository`, and optionally a
branch, tag or commit. Public repositories are accessed through the unauthenticated
GitHub API, so its rate limit applies. No credentials are collected or forwarded.
The requested revision (default `HEAD`) is resolved to an immutable commit before
downloading regular `.yml` and `.yaml` files from `.github/workflows`. The
acquisition rejects arbitrary hosts, redirects and unsafe paths; verifies each
Git blob SHA; and records the commit, per-file SHA-256 and Git blob IDs in
`source.json` beside the saved snapshot. Limits: 250 directory entries, 2 MiB per
workflow and 20 MiB total. No repository code, package install, checkout or
workflow execution occurs. The same Fritkot/MulVal pipeline follows acquisition.

Select **Local working tree** instead to supply an
absolute repository path containing `.github/workflows`, its repository identity,
and an optional revision label (defaults to local Git HEAD when available).
Uncommitted changes are included; a revision label does not perform a checkout.
The server extracts facts and runs both MulVal goal queries in the pinned Docker
image (`sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d`).
Docker must be running and the image already installed; there is no automatic
image pull or workflow-code execution. A failed engine run is
reported as an error, not as attack absence. New cases are written to unique
`analysis-*` subdirectories of the selected analysis directory and added to the
menu on completion. They remain available after restart. Existing bundles are
not modified. The local API accepts one analysis at a time and rejects
cross-origin/cross-site POST requests; do not expose this local service publicly.

The **What-if details** tab provides two distinct comparisons:

- **Premise-removal projection:** uncheck individual proof leaves, or apply the
  existing presets. The tab lists the exact removed premise nodes and downstream
  rule/state/goal nodes, alongside retained nodes. Reset restores the baseline.
  AND rule applications require every premise; alternative OR derivations can
  preserve a state. This projection cannot introduce a new control or derivation;
  added-node counts are therefore zero. Loss of the existing proof is labeled
  unsupported, not a positive blocked proof or a safety verdict.
- **Saved-case comparison:** select another analyzed case to list added,
  removed, and retained nodes in the displayed graphs. Node identity uses decoded
  predicate terms and rule application premises/conclusions, not numeric graph
  IDs. Different repositories or renamed entities can therefore produce many
  additions/removals. A diff alone does not establish a causal intervention;
  candidate graphs are not MulVal derivations. Analyze a modified local workflow
  as a new case to compare actual re-extraction/reasoning results.

The **Evidence** tab is available for every case, including empty MulVal graphs.
It displays all saved non-derived input facts, not just graph leaves, with
search, layer and predicate filters, expandable references, file/line ranges,
YAML paths, snippet hashes, profile/producer IDs and recorded confidence.
Extraction diagnostics are shown separately. Go-oracle derivations and goals
are excluded from this input-evidence view. Older bundles without `model/facts.json`
fall back to their exported manifest facts, labeled unclassified rather than
inventing missing layer information. No proof is required to browse evidence.

The **Workflow YAML** tab lists the exact workflow inputs, recorded revision and
per-file SHA-256. Bytes are verified against the full `model.json` input digest
before viewing or editing. New local analyses retain an isolated workflow
snapshot before extraction, just as remote analyses do. Older local cases can
use their recorded root only if its complete workflow digest still matches.
Cases without recoverable source bytes explicitly ask for re-analysis; the UI
never substitutes a current remote revision for historical inputs.

Choose **Edit a what-if copy**, edit one or more existing workflows, name the
variant, and select **Re-analyze configuration and compare**. This checks YAML
syntax, copies the complete baseline workflow set into a new case, applies only
the submitted file edits, and runs ordinary Fritkot extraction and both MulVal
queries. `variant.json` records the parent case/revision, baseline and variant
input digests, and each changed file's before/after hash. The result has a
synthetic revision label and appears in the case menu; the UI opens the
original-to-variant graph comparison automatically. Original analyses, local
repositories and remote repositories are never overwritten or pushed. Drafts
survive tab changes but are lost on switching analysis or reloading. YAML can
also be downloaded locally.

Alternatively, select what-if controls in **Workflow YAML** and choose **Generate
YAML preview**. Generation targets exact artifact-consumer jobs recorded by the
extractor, not job-name heuristics. The read-only-token control adds job-level
overrides of explicit permissions, replacing write grants with read and
`id-token: write` with `none`, while preserving other jobs. Unknown repository
defaults, dynamic permissions, reusable consumer jobs, YAML anchors/aliases and
merge keys require manual review. The handoff control removes `workflow_run` from
the consumer workflow, preserving other triggers; if none remain it adds
`workflow_dispatch`. This disables automatic processing rather than implementing
a trusted-producer filter. Changes are atomic per control. The report explicitly
identifies generated, unchanged and manual-design-required controls.

Artifact validation and producer trust cannot be safely synthesized from a
premise toggle and remain manual-design tasks. Generation only returns a preview;
it does not launch analysis, change the original files or assert new security
facts. Review each draft against the original, then explicitly re-analyze.
Token restrictions do not constrain other secrets or code execution, and may
break workflow functionality. A generated configuration is not a verified fix.

Editing accepts existing regular UTF-8 YAML workflows only (2 MiB per file,
20 MiB total). Stale baselines, extra files, path traversal, multiple YAML
documents and invalid syntax are rejected. Syntax validation does not establish
GitHub platform validity or support for an action/control; unsupported semantics
can still leave the result unresolved. Re-analysis never executes workflow code.

**Delete analysis** asks for confirmation of the exact selected case. Deletion
is a recoverable explorer removal, not disk erasure: a `.fritkot-deleted.json`
marker hides that case from selection and comparison menus, while preserving
all reports, evidence and workflow snapshots. **Restore deleted analysis**
recovers it, including after restarting the UI. Deleting the last active case
leaves New analysis and restoration available. Neither original repositories nor
saved analysis files are recursively deleted; this feature does not reclaim disk
space. Only registered case IDs are accepted by deletion/restoration endpoints,
with the same local same-origin protections as new analysis.

Checks (the frontend tests use Node's native TypeScript support):

```sh
npm run typecheck
npm test
```

Build the frontend and V2 binary:

```sh
cd web
npm ci
npm run build
cd ..
go build -o .cache/fritkot-ui ./cmd/fritkot
```

Run in a browser:

```sh
./.cache/fritkot-ui ui --analysis-dir /path/to/analyzed-cases
```

For routine use, prefer the project-root launcher, which rebuilds the matching
frontend and backend before serving them:

```sh
./scripts/start-explorer.sh --port 8082
```

Any browser may open the printed URL. An old server started using the frozen
`./fritkot ui` can serve the latest frontend but reject new API routes with
`405 Method Not Allowed`; stop that server and use this launcher on its port.

Run as an Electron application. Pass the analysis directory or select it from
the native directory picker:

```sh
cd web
npm run desktop -- /path/to/mulval-output
```

The selected directory may be one MulVAL output containing `AttackGraph.dot`
and `manifest.json`, or a collection whose immediate subdirectories contain
those files. Collections are exposed through the analyzed-case menu.

Electron prefers `.cache/fritkot-ui` when available; `FRITKOT_BIN` still overrides
the executable. The separate UI build preserves the binary frozen for evaluation.
