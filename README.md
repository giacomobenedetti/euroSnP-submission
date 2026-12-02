# Fritkot

Fritkot checks the GitHub Actions workflows of a repository for one attack:
an external fork pull request makes artifact-derived data reach an execution
sink in a privileged `workflow_run` workflow. For each candidate flow it
explains which conditions an attacker needs and which of them the repository's
settings satisfy, block, or leave unknown.

- **CodeQL** finds the candidate flows in the workflow files.
- **Read-only GitHub API calls** collect the repository's Actions settings.
- **MulVAL** derives the explanation as an attack graph.

Fritkot never executes repository code and never changes anything on GitHub.

## Run it in three commands

```bash
scripts/setup.sh --with-codeql
gh auth login
scripts/analyze.sh spiffe/spire --revision ef8527ec91013c6c1b4741e0f6ac0786576e620e --scope historical
```

1. **`scripts/setup.sh --with-codeql`** runs once, in about 5 minutes plus a
   1 GB download. It builds the tool and pulls the MulVAL Docker image. It also
   installs CodeQL 2.27.3, checked against a pinned SHA-256. Everything goes
   into `.cache/` inside this folder.
2. **`gh auth login`** runs once. Any GitHub account works; Fritkot only reads
   public data.
3. **`scripts/analyze.sh`** analyses SPIFFE/SPIRE at the revision of GitHub
   Security Lab advisory GHSL-2026-204, in about 2 minutes. The expected
   result is under [Expected result for the example](#expected-result-for-the-example).

To analyse any other public repository:

```bash
scripts/analyze.sh OWNER/NAME                                 # tip of the default branch
scripts/analyze.sh OWNER/NAME --revision COMMIT_SHA           # a specific commit
scripts/analyze.sh OWNER/NAME --out out/my-run                # another output folder (must not exist)
```

| Option | Meaning |
|---|---|
| `--revision SHA` | commit to analyse (default: tip of the default branch) |
| `--scope prospective` | default: treat today's repository settings as the settings that apply |
| `--scope historical` | for a past commit: today's settings are not taken as proof of past settings, so conclusions that depend on them stay unknown |
| `--out DIR` | output folder (default `out/OWNER-NAME`) |

The script downloads only the repository's `.github/` folder.

## What to check after a run

All results are in `out/OWNER-NAME/`. At the end of a run, `analyze.sh` prints
the paths below for each flow, with its context state. Open the files in this
order.

**1. `analysis/assessment-summary.txt`: the overview.**
It shows the analysed revision, the number of GitHub API requests and the
number of CodeQL flows. Each flow becomes one case.

With 0 flows, Fritkot found nothing to explain. That is not a statement that
the repository is safe.

**2. `analysis/cases/<flow-id>/assessment-summary.txt`: one per flow.**
This is the main result. It shows:

- **`Flow:`** the workflow file, job and kind of flow, e.g. `artifact_poisoning`
  or `code_injection`.
- **`Source line … -> sink line …`** where the attacker-controlled data enters
  and where it is executed, in that workflow file.
- **`Requirements:`** every condition the attack needs, each marked `[holds]`,
  `[fails]` or `[unknown]`, with the reason. This list is the core of the
  result: it shows what the repository's settings establish and what remains
  open.

  For example, `environment_gate` asks whether a deployment environment
  requires approval. `workflow_enabled` asks whether GitHub reports the
  workflow as enabled. `execution_protection` asks whether GitHub's workflow
  execution protections allow the `workflow_run` event.
- **`Context state:`** the summary of the requirements:
  - `blocked_current_context` when a requirement fails, meaning a current
    setting blocks the path;
  - otherwise `unresolved`.

  Three requirements are always `[unknown]`, because neither CodeQL nor the
  GitHub API can establish them: `producer_eligibility`, `flow_feasibility`
  and `effective_sensitive_capability`. Fritkot reports them as open instead of
  assuming them. So `unresolved` is the normal state of a flow that no setting
  blocks; it is not an error.

**3. `analysis/cases/<flow-id>/case.json`: the same result as JSON.**
`goal` is `context_blocked` or `context_unresolved`. `details.requirements`
lists each requirement's `state` and `reason`.

**4. The attack graph.**
`analysis/context/platform-lag/<flow-id>/proof/AttackGraph.pdf` is MulVAL's
rendering. Its root is `platform_explanation(<flow-id>)`, and the leaves are
the facts and open requirements it rests on. The intermediate conclusions are
listed per flow in `analysis/context/platform-lag/proof-results.json`, such as
the artifact handoff between producer and consumer workflows and the token
permissions.

The same graph is in `analysis/cases/<flow-id>/AttackGraph.dot`. Next to it,
`manifest.json` maps each graph symbol to the fact it stands for and to the
workflow file and line it comes from.

**5. The evidence behind the result (optional).**
Every fact can be traced to a CodeQL row or an API response:

| File | Content |
|---|---|
| `analysis/context/static/*.csv` | the CodeQL query results: platform context, workflow relations, flow endpoints |
| `analysis/context/api-index.json`, `analysis/context/api/` | every GitHub API request: endpoint, HTTP status, time, and the saved response |
| `analysis/context/model.json` | the normalised facts, each with its provenance (query row or API response) |
| `analysis/context/platform-lag/proof-results.json` | per flow: the MulVAL goal and every conclusion it derived |
| `analysis/context/platform-lag/<flow-id>/input.P` | the exact MulVAL input |
| `analysis/evidence/` | the CodeQL database and the extracted workflow model |
| `repository/.github/` | the workflow files that were analysed |
| `analysis.log` | the run log |

## Expected result for the example

`out/spiffe-spire/analysis/assessment-summary.txt` reports 3 CodeQL flows.
The flow ids are stable, so you can compare case by case:

| Case (`cases/…`) | Workflow · job | Kind | Source → sink line | Context state |
|---|---|---|---|---|
| `f_310ec8ad63d2121cf803` | `assign_reviewer_review_apply.yaml` · `apply` | artifact_poisoning | 67 → 72 | unresolved |
| `f_392a0178ba945304fc71` | `pr_build.yaml` · `milestone-check` | code_injection | 625 → 625 | unresolved |
| `f_b31abb789dcb9ff8b466` | `pr_build.yaml` · `milestone-check` | code_injection | 623 → 623 | unresolved |

In each case `environment_gate` and `goal_effect` hold, nothing fails, and the
other requirements are unknown.

Case `f_310ec8ad63d2121cf803` is the flow of GHSL-2026-204:
`assign_reviewer_review_apply.yaml` runs through `workflow_run`. It downloads
the artifact uploaded by a pull-request review workflow and then loads a
script from it. Its attack graph derives 8 conclusions, including the artifact
handoff (`candidate_artifact_handoff`) and the token's declared write
permission (`credential_context(…,declared_token_write)`).

Because the scope is historical, the settings-dependent requirements also
stay unknown. Examples are `workflow_enabled` and `current_workflow_alignment`,
which checks the commit's workflow files against the current default branch.

The number of API requests (31 when this README was written) can change as
the repository's live data changes. The list of CodeQL flows does not.

## Browse the results

Run this from this folder:

```bash
.cache/fritkot-ui ui --analysis-dir out/spiffe-spire/analysis/cases
```

Then open http://127.0.0.1:8082 in a browser (`--port` changes the port).

- **Case menu:** switches between the flows.
- **Graph view:** collapses each MulVAL derivation into readable steps; the
  **MulVAL detail** toggle shows the full graph.
- **What-if panel:** removes a precondition and shows which paths it blocks.
- **New analysis:** runs `analyze` from the browser.

The front end is prebuilt in `web/build/client`; its source is in `web/`.

## Requirements

- Linux x86-64 or macOS.
- Go 1.22 or newer. All Go dependencies are vendored, so the build needs no
  network.
- Docker, for MulVAL: the `wilbercui/mulval` image (MulVAL 1.1, 2.6 GB,
  linux/amd64), pinned by content digest. It runs with networking disabled.
  On Apple silicon it runs under emulation, which is slower.
- `git`, `curl`, `unzip`.
- The GitHub CLI (`gh`), logged in.

## Other commands

`.cache/fritkot-research` runs the pipeline stages individually; run it with no
arguments for the list. `scripts/analyze.sh` calls
`fritkot-research context gui`.

To analyse a checkout you already have:

```bash
FRITKOT_PROJECT_ROOT=$PWD .cache/fritkot-research context gui \
  --root /path/to/checkout --repository OWNER/NAME --revision COMMIT_SHA --out out/run
```

To redo the reasoning of a finished run offline, from its saved CodeQL rows
and API responses:

```bash
FRITKOT_PROJECT_ROOT=$PWD .cache/fritkot-research context replay \
  --context out/spiffe-spire/analysis/context --evidence out/spiffe-spire/analysis/evidence \
  --source out/spiffe-spire/repository --out out/replay
```

`.cache/fritkot-ui` needs neither CodeQL nor GitHub access. It builds a
workflow model with Fritkot's own extractor and reasons over it with MulVAL:

```bash
.cache/fritkot-ui model scenario --input fixtures/scenario/reachable.json --out out/scenario
.cache/fritkot-ui export mulval --repository-root /path/to/checkout --repository-id OWNER/NAME --out out/mulval
.cache/fritkot-ui reason mulval --input out/mulval/input-reachable.P --out out/graph \
  --docker-image sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d
```

`examples/` holds two GitHub Security Lab advisories (`ghsl-2024-178-rsshub`,
`ghsl-2026-204-spiffe-spire`) reconstructed as scenarios from the pinned
workflow files. Each folder's README explains how to run it.

## Layout

```
scripts/               setup.sh, analyze.sh
cmd/fritkot            fritkot-ui: extractor, MulVAL export and reasoning, explorer server
cmd/fritkot-research   fritkot-research: the analysis pipeline
internal/              evidence, model, mulval, reasoner, report, explorer: the Fritkot core
                       platformctx, planner, authz: the pipeline (platform context,
                       CodeQL planner, authorization analysis)
                       jsonval, support: the pipeline's JSON values and runtime helpers
rules/, schemas/       MulVAL interaction rules and the fact schemas
prototypes/            CodeQL queries, query-pack locks and policies, and two small YAML helper tools
web/                   explorer front end (source and prebuilt build/client)
fixtures/, examples/   test scenarios and example advisories
data/                  CodeQL query packs pinned by codeql-pack.lock.yml
```

To run the tests:

```bash
go test ./...
```
