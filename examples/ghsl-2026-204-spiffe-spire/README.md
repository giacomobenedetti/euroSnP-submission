# GHSL-2026-204 — SPIFFE/SPIRE artifact poisoning

This example is a source-anchored reconstruction of SPIFFE/SPIRE revision
`ef8527ec91013c6c1b4741e0f6ac0786576e620e`. The exact workflow files are
vendored under `repository/.github/workflows/` and locked by SHA-256 in
`workflow-lock.json`.

The modeled path is:

1. A fork PR can supply a modified `pull_request_review` workflow and choose
   the files uploaded as `assign-reviewer-review`.
2. `assign_reviewer_review_apply.yaml` runs through `workflow_run` and
   downloads that artifact into its workspace.
3. The extraction can overwrite the trusted checkout's
   `.github/workflows/scripts/assign_reviewer_lib.js`.
4. `actions/github-script` loads that path with `require()` before validating
   `review.json`, giving attacker bytes a code-execution transition.
5. The consumer job has `issues: write` and `pull-requests: write`.

Generate and run the MulVAL model:

```sh
go run ./cmd/fritkot export mulval \
  --input examples/ghsl-2026-204-spiffe-spire/scenario.json \
  --out /tmp/spire-mulval

docker run --rm --pull=never --network none \
  -v /tmp/spire-mulval:/output -w /output \
  sha256:7bc050763812b53a02d8ff4547f5a1ee9c63ca6ffa2c1549ea772ad1f3bed96d \
  graph_gen.sh input-reachable.P -v -p
```

The pinned container run is recorded in [`VERIFICATION.md`](VERIFICATION.md).
Its generated graph is also available as
[`output/pdf/spiffe-spire-ghsl-2026-204-attack-graph.pdf`](../../output/pdf/spiffe-spire-ghsl-2026-204-attack-graph.pdf).

This is a pinned, hand-authored historical reconstruction, not yet a claim of
fully automatic repository extraction. Structural facts are tied to exact YAML
lines. The GitHub event semantics, attacker control, workspace-overlay effect,
and local-module execution contract are explicit semantic annotations that a
future extractor must establish automatically.

Ground truth: <https://securitylab.github.com/advisories/GHSL-2026-204_spiffe_spire_repository/>
